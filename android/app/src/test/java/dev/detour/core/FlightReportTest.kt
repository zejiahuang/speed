package dev.detour.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FlightReportTest {
    @Test
    fun redactedExportKeepsDiagnosisButRemovesVisitedHostAndAddresses() {
        val flight = Kernel.ConnectionFlight(
            id = 7,
            openedMs = 100,
            durationMs = 420,
            host = "private.example.test",
            source = "10.0.0.2",
            destination = "203.0.113.9",
            reason = "rule",
            steered = true,
            candidates = 2,
            winner = "198.51.100.8",
            exitIndex = 1,
            exitLabel = "backup",
            bytesUp = 120,
            bytesDown = 4096,
            outcome = "sent_no_response",
            events = listOf(
                Kernel.FlightEvent(0, "opened", "rule", "203.0.113.9", null),
                Kernel.FlightEvent(35, "dial", "proxied", "198.51.100.8", "backup"),
                Kernel.FlightEvent(420, "closed", "sent_no_response", "198.51.100.8", "backup"),
            ),
            eventsTruncated = false,
        )

        val report = FlightReport.redacted(flight)

        assertTrue(report.contains("outcome=sent_no_response"))
        assertTrue(report.contains("+35ms dial proxied address=[redacted] exit=backup"))
        assertTrue(report.contains("events_truncated=false"))
        listOf(
            "private.example.test", "10.0.0.2", "203.0.113.9", "198.51.100.8",
        ).forEach { secret -> assertFalse("export leaked $secret", report.contains(secret)) }
    }
}
