package dev.detour.core

import android.net.VpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.io.DataInputStream
import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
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

/** A credential-free result for one active handshake probe. */
internal data class ExitProbeObservation(
    val healthy: Boolean,
    val latencyMs: Long,
    val failure: String?,
)

/**
 * The latest active-probe result for one native exit index. This is UI
 * telemetry only: the native circuit breaker remains the routing authority.
 */
internal data class ExitProbeStatus(
    val index: Int,
    val healthy: Boolean,
    val checkedAtMs: Long,
    val latencyMs: Long,
    val failure: String? = null,
)

/**
 * Session-scoped storage for live probe telemetry. Starting or finishing a
 * sweep session invalidates older results, so a late probe from a canceled
 * tunnel or an older plan cannot relabel the current exit at the same index.
 */
internal class ExitProbeRegistry {
    private val lock = Any()
    private var generation = 0L
    private val mutableStatuses = MutableStateFlow<Map<Int, ExitProbeStatus>>(emptyMap())
    val statuses: StateFlow<Map<Int, ExitProbeStatus>> = mutableStatuses.asStateFlow()

    fun begin(): Long = synchronized(lock) {
        generation += 1
        mutableStatuses.value = emptyMap()
        generation
    }

    fun publish(session: Long, status: ExitProbeStatus): Boolean = synchronized(lock) {
        if (session != generation) return@synchronized false
        mutableStatuses.value = mutableStatuses.value + (status.index to status)
        true
    }

    /** Drop old plan results without invalidating probes still running in this session. */
    fun clear(session: Long) {
        synchronized(lock) {
            if (session == generation) mutableStatuses.value = emptyMap()
        }
    }

    /** The tunnel loop has ended; reject any late completion from this session. */
    fun finish(session: Long) {
        synchronized(lock) {
            if (session == generation) {
                generation += 1
                mutableStatuses.value = emptyMap()
            }
        }
    }
}

/** Map probe failures to stable UI codes without retaining exception text or endpoints. */
internal fun exitProbeFailureCode(error: Throwable): String = when (error) {
    is SocketTimeoutException -> "timeout"
    is UnknownHostException -> "dns_failed"
    is NoRouteToHostException -> "unreachable"
    is ConnectException -> "connect_failed"
    is SecurityException -> "protect_failed"
    is IOException -> "io_failed"
    else -> "probe_failed"
}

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

    private val registry = ExitProbeRegistry()
    val statuses: StateFlow<Map<Int, ExitProbeStatus>> = registry.statuses

    suspend fun run(vpn: VpnService, prefs: Prefs, engine: Kernel.Engine) {
        val session = registry.begin()
        var lastPlan: List<ExitProbeTarget>? = null
        try {
            while (currentCoroutineContext().isActive) {
                val targets = exitProbeTargets(
                    active = prefs.upstreamProxyActive,
                    primaryKind = prefs.upstreamProxyKind,
                    primaryAddress = prefs.upstreamProxyAddress,
                    primaryUsername = prefs.upstreamProxyUsername,
                    primaryPassword = prefs.upstreamProxyPassword,
                    backups = prefs.upstreamBackups,
                )
                if (targets != lastPlan) {
                    // Endpoint, credentials or ordering changed. Results for the
                    // previous plan must not be shown against its replacement.
                    lastPlan = targets
                    registry.clear(session)
                }
                if (targets.isNotEmpty() && engine.isOpen) {
                    val gate = Semaphore(MAX_CONCURRENT)
                    coroutineScope {
                        targets.map { target ->
                            async(Dispatchers.IO) {
                                gate.withPermit {
                                    val observation = probe(vpn, target)
                                    // A closed engine silently refuses the hint. A
                                    // canceled sweep must not report into a new engine.
                                    if (currentCoroutineContext().isActive &&
                                        engine.isOpen &&
                                        engine.noteExitProbe(target.index, observation.healthy)
                                    ) {
                                        registry.publish(
                                            session,
                                            ExitProbeStatus(
                                                index = target.index,
                                                healthy = observation.healthy,
                                                checkedAtMs = System.currentTimeMillis(),
                                                latencyMs = observation.latencyMs,
                                                failure = observation.failure,
                                            ),
                                        )
                                    }
                                }
                            }
                        }.awaitAll()
                    }
                } else if (!engine.isOpen) {
                    registry.clear(session)
                }
                // Disabled proxies sleep without touching the network. A live sweep
                // is followed by a full interval before the next one.
                delay(if (targets.isEmpty()) 5_000L else SWEEP_INTERVAL_MS)
            }
        } finally {
            registry.finish(session)
        }
    }

    internal fun probe(vpn: VpnService, target: ExitProbeTarget): ExitProbeObservation {
        val socket = Socket()
        val startedAt = System.nanoTime()
        return try {
            if (!vpn.protect(socket)) {
                return ExitProbeObservation(false, elapsedMillis(startedAt), "protect_failed")
            }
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
            if (ExitProbeHandshake.negotiate(socket, check)) {
                ExitProbeObservation(true, elapsedMillis(startedAt), null)
            } else {
                ExitProbeObservation(false, elapsedMillis(startedAt), "rejected")
            }
        } catch (error: Exception) {
            ExitProbeObservation(false, elapsedMillis(startedAt), exitProbeFailureCode(error))
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun elapsedMillis(startedAt: Long): Long =
        ((System.nanoTime() - startedAt) / 1_000_000L).coerceAtLeast(0L)
}
