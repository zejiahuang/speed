package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosticToolsTest {
    private fun finding(code: DiagnosticCode, evidence: String = "host=secret.example token=abc123") =
        DiagnosticFinding(code, DiagnosticSeverity.WARN, evidence)

    @Test fun plannerDeduplicatesAndIgnoresInformationalFindings() {
        val report = DiagnosisReport(
            DiagnosticSeverity.WARN,
            listOf(
                finding(DiagnosticCode.RULE_CACHE_MISSING),
                finding(DiagnosticCode.PRIVATE_DNS_ACTIVE),
                finding(DiagnosticCode.RULE_CACHE_STALE),
                finding(DiagnosticCode.NO_TRAFFIC_CAPTURED),
                finding(DiagnosticCode.NO_ACTIVE_NETWORK),
            ),
            123L,
        )
        val plan = RepairPlanner.plan(report)
        assertEquals(listOf(RepairKind.REFRESH_RULES, RepairKind.OPEN_PRIVATE_DNS, RepairKind.OPEN_NETWORK_SETTINGS), plan.map { it.kind })
        assertEquals(listOf(DiagnosticCode.RULE_CACHE_MISSING, DiagnosticCode.RULE_CACHE_STALE), plan.first().codes)
    }

    @Test fun plannerOffersVpnConsentForBothPermissionStates() {
        val report = DiagnosisReport(DiagnosticSeverity.ERROR, listOf(finding(DiagnosticCode.START_FAILED_PERMISSION)), 1L)
        assertEquals(listOf(RepairKind.GRANT_VPN), RepairPlanner.plan(report).map { it.kind })
        assertTrue(RepairPlanner.plan(DiagnosisReport(DiagnosticSeverity.OK, listOf(finding(DiagnosticCode.ALL_CHECKS_PASSED)), 1L)).isEmpty())
    }

    @Test fun sharedReportContainsStableCodesButNeverRawEvidence() {
        val report = DiagnosisReport(
            DiagnosticSeverity.ERROR,
            listOf(
                DiagnosticFinding(DiagnosticCode.PRIVATE_DNS_ACTIVE, DiagnosticSeverity.WARN, "host=private.example password=hunter2"),
                DiagnosticFinding(DiagnosticCode.START_FAILED_OTHER, DiagnosticSeverity.ERROR, "message=https://user:pass@example.org/a?token=xyz 10.0.0.1"),
            ),
            1_700_000_000_000L,
        )
        val text = DiagnosticReportFormatter.format(report, "1.2.3-beta\nsecret", 35)
        assertTrue(text.contains("Overall: ERROR"))
        assertTrue(text.contains("- ERROR START_FAILED_OTHER"))
        assertTrue(text.contains("- WARN PRIVATE_DNS_ACTIVE"))
        assertTrue(text.contains("App version: 1.2.3-beta?secret"))
        assertTrue(text.contains("1970-01-01T00:00:00Z") || text.contains("2023-11-14T22:13:20Z"))
        for (secret in listOf("private.example", "hunter2", "user:pass", "token=xyz", "10.0.0.1", "secret.example", "abc123")) {
            assertFalse("leaked $secret", text.contains(secret))
        }
    }
}
