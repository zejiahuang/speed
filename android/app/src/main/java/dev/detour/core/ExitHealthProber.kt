package dev.detour.core

import android.net.VpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.DataInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64

/**
 * One configured upstream exit in the same order as the native EgressPool:
 * the primary at zero, then usable backups in their persisted order.
 */
internal data class ExitProbeTarget(
    val index: Int,
    val kind: String,
    val host: String,
    val port: Int,
    val username: String,
    val password: String,
)

private val recognizedExitKinds = setOf(
    Prefs.PROXY_KIND_SOCKS5,
    Prefs.PROXY_KIND_HTTP_CONNECT,
)

/** Parse the numeric host:port forms accepted by [Prefs.isProxyEndpoint]. */
internal fun parseExitEndpoint(raw: String): Pair<String, Int>? {
    val text = raw.trim()
    if (text.isEmpty() || text.any { it.code <= 32 || it.code == 127 }) return null
    val host: String
    val portText: String
    if (text.startsWith("[")) {
        val close = text.indexOf(']')
        if (close <= 1) return null
        host = text.substring(1, close)
        if (!text.startsWith(":", close + 1)) return null
        portText = text.substring(close + 2)
    } else {
        val colon = text.lastIndexOf(':')
        if (colon <= 0) return null
        host = text.substring(0, colon)
        portText = text.substring(colon + 1)
    }
    val port = portText.toIntOrNull() ?: return null
    if (port !in 1..65535) return null
    return host to port
}

/**
 * Build the probe plan without inventing exits. Disabled proxies and malformed
 * entries are absent from the native pool and therefore absent here too.
 * Invalid backup entries are skipped individually, exactly as the FFI parser
 * does, so later indexes stay aligned.
 */
internal fun exitProbeTargets(
    active: Boolean,
    primaryKind: String,
    primaryAddress: String,
    primaryUsername: String,
    primaryPassword: String,
    backups: List<BackupExit>,
): List<ExitProbeTarget> {
    if (!active || primaryKind !in recognizedExitKinds) return emptyList()
    val primary = parseExitEndpoint(primaryAddress) ?: return emptyList()
    val result = mutableListOf(
        ExitProbeTarget(0, primaryKind, primary.first, primary.second, primaryUsername, primaryPassword),
    )
    for (backup in backups) {
        if (backup.kind !in recognizedExitKinds) continue
        val endpoint = parseExitEndpoint(backup.address) ?: continue
        result += ExitProbeTarget(
            result.size,
            backup.kind,
            endpoint.first,
            endpoint.second,
            backup.username,
            backup.password,
        )
    }
    return result
}

/**
 * The wire handshakes used by the health check. Unlike a bare TCP-connect
 * test, these complete the same SOCKS5 / HTTP CONNECT negotiation (including
 * authentication when both credential halves are present) as a real dial.
 * Nothing here logs a credential or sends application payload.
 */
internal object ExitProbeHandshake {
    private const val MAX_STATUS_LINE = 4096

    fun negotiate(socket: Socket, target: ExitProbeTarget): Boolean = when (target.kind) {
        Prefs.PROXY_KIND_SOCKS5 -> socks5(socket, target)
        Prefs.PROXY_KIND_HTTP_CONNECT -> httpConnect(socket, target)
        else -> false
    }

    private fun socks5(socket: Socket, target: ExitProbeTarget): Boolean {
        val output = socket.getOutputStream()
        val input = DataInputStream(socket.getInputStream())
        val user = target.username.takeIf { it.isNotEmpty() }
        val pass = target.password.takeIf { it.isNotEmpty() }
        val method = if (user != null && pass != null) 2 else 0
        output.write(byteArrayOf(5, 1, method.toByte()))
        output.flush()
        val greeting = ByteArray(2)
        input.readFully(greeting)
        if ((greeting[0].toInt() and 0xff) != 5 || (greeting[1].toInt() and 0xff) != method) {
            return false
        }
        if (method == 2) {
            val u = user!!.toByteArray(Charsets.UTF_8)
            val p = pass!!.toByteArray(Charsets.UTF_8)
            if (u.size > 255 || p.size > 255) return false
            output.write(byteArrayOf(1, u.size.toByte()))
            output.write(u)
            output.write(byteArrayOf(p.size.toByte()))
            output.write(p)
            output.flush()
            val auth = ByteArray(2)
            input.readFully(auth)
            if ((auth[0].toInt() and 0xff) != 1 || auth[1].toInt() != 0) return false
        }
        val host = target.host.toByteArray(Charsets.UTF_8)
        if (host.isEmpty() || host.size > 255) return false
        output.write(byteArrayOf(5, 1, 0, 3, host.size.toByte()))
        output.write(host)
        output.write(byteArrayOf((target.port shr 8).toByte(), target.port.toByte()))
        output.flush()
        val reply = ByteArray(4)
        input.readFully(reply)
        if ((reply[0].toInt() and 0xff) != 5 || reply[1].toInt() != 0) return false
        val skip = when (reply[3].toInt() and 0xff) {
            1 -> 4
            4 -> 16
            3 -> {
                val length = input.read()
                if (length < 0) return false
                length
            }
            else -> return false
        }
        if (skip > 0) input.readFully(ByteArray(skip))
        input.readFully(ByteArray(2)) // bound port
        return true
    }

    private fun httpConnect(socket: Socket, target: ExitProbeTarget): Boolean {
        val authority = "${target.host}:${target.port}"
        val request = StringBuilder()
            .append("CONNECT ").append(authority).append(" HTTP/1.1\r\n")
            .append("Host: ").append(authority).append("\r\n")
            .append("Proxy-Connection: Keep-Alive\r\n")
        if (target.username.isNotEmpty() && target.password.isNotEmpty()) {
            val token = Base64.getEncoder().encodeToString(
                "${target.username}:${target.password}".toByteArray(Charsets.UTF_8),
            )
            request.append("Proxy-Authorization: Basic ").append(token).append("\r\n")
        }
        request.append("\r\n")
        val output = socket.getOutputStream()
        output.write(request.toString().toByteArray(Charsets.ISO_8859_1))
        output.flush()
        val input = socket.getInputStream()
        val line = StringBuilder()
        while (true) {
            val byte = input.read()
            if (byte < 0 || byte == '\n'.code) break
            if (line.length >= MAX_STATUS_LINE) return false
            if (byte != '\r'.code) line.append(byte.toChar())
        }
        val parts = line.toString().split(' ', limit = 3)
        if (parts.size < 2 || !parts[0].startsWith("HTTP/")) return false
        val status = parts[1].toIntOrNull() ?: return false
        return status in 200..299
    }
}

/**
 * Actively checks each configured exit through its own proxy handshake. Sockets
 * are protected before connecting, so probes never re-enter the tunnel. Results
 * are posted to the native run loop; only it changes circuits or emits events.
 * At most four probes run at once and one sweep starts per [SWEEP_INTERVAL_MS].
 */
internal object ExitHealthProber {
    const val SWEEP_INTERVAL_MS = 20_000L
    const val PROBE_TIMEOUT_MS = 3_500
    const val MAX_CONCURRENT = 4
    const val PROBE_HOST = "example.com"
    const val PROBE_PORT = 443

    suspend fun run(vpn: VpnService, prefs: Prefs, engine: Kernel.Engine) {
        while (currentCoroutineContext().isActive) {
            val targets = exitProbeTargets(
                active = prefs.upstreamProxyActive,
                primaryKind = prefs.upstreamProxyKind,
                primaryAddress = prefs.upstreamProxyAddress,
                primaryUsername = prefs.upstreamProxyUsername,
                primaryPassword = prefs.upstreamProxyPassword,
                backups = prefs.upstreamBackups,
            )
            if (targets.isNotEmpty() && engine.isOpen) {
                val gate = Semaphore(MAX_CONCURRENT)
                coroutineScope {
                    targets.map { target ->
                        async(Dispatchers.IO) {
                            gate.withPermit {
                                val healthy = probe(vpn, target)
                                // A closed engine silently refuses the hint. A
                                // canceled sweep must not report into a new engine.
                                if (engine.isOpen) engine.noteExitProbe(target.index, healthy)
                            }
                        }
                    }.awaitAll()
                }
            }
            // Disabled proxies sleep without touching the network. A live sweep
            // is followed by a full interval before the next one.
            delay(if (targets.isEmpty()) 5_000L else SWEEP_INTERVAL_MS)
        }
    }

    internal fun probe(vpn: VpnService, target: ExitProbeTarget): Boolean {
        val socket = Socket()
        return try {
            if (!vpn.protect(socket)) return false
            socket.soTimeout = PROBE_TIMEOUT_MS
            socket.connect(
                InetSocketAddress.createUnresolved(target.host, target.port),
                PROBE_TIMEOUT_MS,
            )
            val check = ExitProbeTarget(
                target.index,
                target.kind,
                PROBE_HOST,
                PROBE_PORT,
                target.username,
                target.password,
            )
            ExitProbeHandshake.negotiate(socket, check)
        } catch (_: Exception) {
            false
        } finally {
            runCatching { socket.close() }
        }
    }
}
