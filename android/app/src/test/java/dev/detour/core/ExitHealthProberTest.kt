package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class ExitHealthProberTest {
    @Test
    fun probeFailureCodesAreStableAndDoNotRetainExceptionText() {
        val cases = listOf(
            SocketTimeoutException("secret-timeout-detail") to "timeout",
            UnknownHostException("secret-dns-detail") to "dns_failed",
            NoRouteToHostException("secret-route-detail") to "unreachable",
            ConnectException("secret-connect-detail") to "connect_failed",
            SecurityException("secret-protect-detail") to "protect_failed",
            IOException("secret-io-detail") to "io_failed",
            IllegalStateException("secret-other-detail") to "probe_failed",
        )
        cases.forEach { (error, expected) ->
            val code = exitProbeFailureCode(error)
            assertEquals(expected, code)
            assertFalse(code.contains("secret"))
        }
    }

    @Test
    fun probeRegistryPublishesPerExitAndInvalidatesOldSessions() {
        val registry = ExitProbeRegistry()
        val first = registry.begin()
        assertTrue(registry.statuses.value.isEmpty())
        assertTrue(registry.publish(first, ExitProbeStatus(0, true, 1_000L, 42L)))
        assertTrue(registry.publish(first, ExitProbeStatus(1, false, 1_010L, 3_500L, "timeout")))
        assertEquals(setOf(0, 1), registry.statuses.value.keys)
        assertEquals(42L, registry.statuses.value.getValue(0).latencyMs)
        assertEquals("timeout", registry.statuses.value.getValue(1).failure)

        // A fresh result replaces only its own exit.
        assertTrue(registry.publish(first, ExitProbeStatus(0, false, 2_000L, 17L, "rejected")))
        assertEquals("rejected", registry.statuses.value.getValue(0).failure)
        assertEquals("timeout", registry.statuses.value.getValue(1).failure)

        // A plan change clears visible results without ending this sweep session.
        registry.clear(first)
        assertTrue(registry.statuses.value.isEmpty())
        assertTrue(registry.publish(first, ExitProbeStatus(0, true, 3_000L, 25L)))
        registry.finish(first)
        assertTrue(registry.statuses.value.isEmpty())
        assertFalse(registry.publish(first, ExitProbeStatus(0, true, 4_000L, 20L)))

        val second = registry.begin()
        assertTrue(second > first)
        assertFalse(registry.publish(first, ExitProbeStatus(0, true, 4_000L, 20L)))
        assertTrue(registry.publish(second, ExitProbeStatus(2, true, 5_000L, 33L)))
        // A canceled older session finishing late must not clear its replacement.
        registry.finish(first)
        assertEquals(33L, registry.statuses.value.getValue(2).latencyMs)
        registry.finish(second)
        assertTrue(registry.statuses.value.isEmpty())
    }

    @Test
    fun planMatchesNativeOrderingAndSkipsDisabledOrInvalidExits() {
        val backups = listOf(
            BackupExit(kind = "unknown", address = "10.0.0.9:1080", id = "bad-kind"),
            BackupExit(address = "not-an-endpoint", id = "bad-address"),
            BackupExit(address = "10.0.0.2:1081", username = "b", password = "p", id = "good"),
            BackupExit(kind = Prefs.PROXY_KIND_HTTP_CONNECT, address = "[2001:db8::3]:8080", id = "six"),
        )
        val planned = exitProbeTargets(
            active = true,
            primaryKind = Prefs.PROXY_KIND_SOCKS5,
            primaryAddress = "10.0.0.1:1080",
            primaryUsername = "a",
            primaryPassword = "q",
            backups = backups,
        )
        assertEquals(listOf(0, 1, 2), planned.map { it.index })
        assertEquals(listOf("10.0.0.1", "10.0.0.2", "2001:db8::3"), planned.map { it.host })
        assertEquals(listOf(1080, 1081, 8080), planned.map { it.port })
        assertEquals(Prefs.PROXY_KIND_HTTP_CONNECT, planned.last().kind)
        assertTrue(
            exitProbeTargets(
                false, Prefs.PROXY_KIND_SOCKS5, "10.0.0.1:1080", "", "", backups,
            ).isEmpty(),
        )
        assertTrue(exitProbeTargets(true, Prefs.PROXY_KIND_SOCKS5, "bad", "", "", backups).isEmpty())
    }

    @Test
    fun socks5ProbeCompletesAuthenticatedConnectHandshake() {
        exchange(Prefs.PROXY_KIND_SOCKS5, "alice", "secret", true, ::socksServer)
    }

    @Test
    fun socks5ProbeRejectsRefusedAuthentication() {
        exchange(Prefs.PROXY_KIND_SOCKS5, "alice", "wrong", false, ::socksServer)
    }

    @Test
    fun httpConnectProbeSendsBasicAuthAndAcceptsTunnel() {
        val auth = "Basic " + Base64.getEncoder().encodeToString("alice:secret".toByteArray())
        exchange(Prefs.PROXY_KIND_HTTP_CONNECT, "alice", "secret", true) { socket ->
            httpServer(socket, 200, auth)
        }
    }

    @Test
    fun httpConnectProbeDoesNotTreatProxyAuthChallengeAsHealthy() {
        exchange(Prefs.PROXY_KIND_HTTP_CONNECT, "", "", false) { socket ->
            httpServer(socket, 407, null)
        }
    }

    private fun exchange(
        kind: String,
        username: String,
        password: String,
        expected: Boolean,
        server: (Socket) -> Unit,
    ) {
        val failure = AtomicReference<Throwable?>(null)
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { listener ->
            val worker = thread(start = true) {
                try {
                    listener.accept().use(server)
                } catch (error: Throwable) {
                    failure.set(error)
                }
            }
            try {
                Socket().use { client ->
                    client.soTimeout = 3_000
                    client.connect(InetSocketAddress("127.0.0.1", listener.localPort), 3_000)
                    val target = ExitProbeTarget(0, kind, "example.com", 443, username, password)
                    assertEquals(expected, ExitProbeHandshake.negotiate(client, target))
                }
            } finally {
                worker.join(3_000)
            }
        }
        failure.get()?.let { throw AssertionError("fake proxy failed", it) }
        assertFalse("fake proxy thread did not finish", failure.get() != null)
    }

    private fun socksServer(socket: Socket) {
        val input = DataInputStream(socket.getInputStream())
        val output = socket.getOutputStream()
        val greeting = ByteArray(2)
        input.readFully(greeting)
        assertEquals(5, greeting[0].toInt())
        assertEquals(1, greeting[1].toInt())
        val methods = ByteArray(greeting[1].toInt())
        input.readFully(methods)
        val authenticated = methods.any { it.toInt() == 2 }
        val chosen = if (authenticated) 2 else 0
        output.write(byteArrayOf(5, chosen.toByte()))
        output.flush()
        if (authenticated) {
            assertEquals(1, input.read())
            val user = ByteArray(input.read()).also(input::readFully)
            val pass = ByteArray(input.read()).also(input::readFully)
            val accepted = String(user, Charsets.UTF_8) == "alice" && String(pass, Charsets.UTF_8) == "secret"
            output.write(byteArrayOf(1, if (accepted) 0 else 1))
            output.flush()
            if (!accepted) return
        }
        val header = ByteArray(5)
        input.readFully(header)
        assertEquals(listOf(5, 1, 0, 3), header.take(4).map { it.toInt() and 0xff })
        val host = ByteArray(header[4].toInt() and 0xff).also(input::readFully)
        val port = (input.read() shl 8) or input.read()
        assertEquals("example.com", String(host, Charsets.UTF_8))
        assertEquals(443, port)
        output.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 80))
        output.flush()
    }

    private fun httpServer(socket: Socket, status: Int, expectedAuth: String?) {
        val input = socket.getInputStream()
        val headers = mutableListOf<String>()
        val line = StringBuilder()
        while (true) {
            val byte = input.read()
            if (byte < 0) break
            if (byte == '\n'.code) {
                headers += line.toString().trimEnd('\r')
                line.clear()
                if (headers.last().isEmpty()) break
            } else {
                line.append(byte.toChar())
            }
        }
        assertEquals("CONNECT example.com:443 HTTP/1.1", headers.first())
        assertEquals(expectedAuth, headers.firstOrNull { it.startsWith("Proxy-Authorization:") }
            ?.substringAfter("Proxy-Authorization:" )?.trim())
        val reason = if (status == 200) "Connection established" else "Proxy Authentication Required"
        socket.getOutputStream().write("HTTP/1.1 $status $reason\r\nContent-Length: 0\r\n\r\n".toByteArray())
        socket.getOutputStream().flush()
    }
}
