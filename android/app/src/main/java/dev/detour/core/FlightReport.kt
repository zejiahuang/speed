package dev.detour.core

/**
 * Exportable, redacted view of one completed connection.
 *
 * The in-memory flight record already excludes payloads, URLs and credentials.
 * An exported report goes one step further: the visited hostname and every
 * network address are omitted, leaving only routing decisions, timings, byte
 * counts and stable outcome codes. Sharing a report therefore cannot reveal
 * which site was visited or which server IPs were tried.
 */
object FlightReport {
    fun redacted(flight: Kernel.ConnectionFlight): String = buildString {
        appendLine("Detour connection flight (redacted)")
        appendLine("id=${flight.id}")
        appendLine("opened_ms=${flight.openedMs}")
        appendLine("duration_ms=${flight.durationMs}")
        appendLine("host=[redacted]")
        appendLine("source=[redacted]")
        appendLine("destination=[redacted]")
        appendLine("reason=${flight.reason}")
        appendLine("steered=${flight.steered}")
        appendLine("candidates=${flight.candidates}")
        appendLine("winner=[redacted]")
        appendLine("exit=${flight.exitLabel ?: "direct"}")
        appendLine("bytes_up=${flight.bytesUp}")
        appendLine("bytes_down=${flight.bytesDown}")
        appendLine("outcome=${flight.outcome}")
        appendLine("events_truncated=${flight.eventsTruncated}")
        appendLine("timeline:")
        flight.events.forEach { event ->
            append("+")
            append(event.atMs)
            append("ms ")
            append(event.stage)
            append(" ")
            append(event.detail)
            if (event.address != null) append(" address=[redacted]")
            event.exitLabel?.let { append(" exit=$it") }
            appendLine()
        }
    }
}
