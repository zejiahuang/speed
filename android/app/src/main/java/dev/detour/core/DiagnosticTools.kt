package dev.detour.core

import java.time.Instant

enum class RepairKind { REFRESH_RULES, GRANT_VPN, OPEN_PRIVATE_DNS, OPEN_NETWORK_SETTINGS }

data class RepairAction(val kind: RepairKind, val codes: List<DiagnosticCode>)

/** Only offers operations the app can actually carry out or hand to the right system screen. */
object RepairPlanner {
    fun plan(report: DiagnosisReport): List<RepairAction> {
        val found = report.findings.map { it.code }.toSet()
        val groups = mapOf(
            RepairKind.REFRESH_RULES to setOf(DiagnosticCode.RULE_CACHE_MISSING, DiagnosticCode.RULE_CACHE_STALE),
            RepairKind.GRANT_VPN to setOf(DiagnosticCode.VPN_PERMISSION_MISSING, DiagnosticCode.START_FAILED_PERMISSION),
            RepairKind.OPEN_PRIVATE_DNS to setOf(DiagnosticCode.PRIVATE_DNS_ACTIVE),
            RepairKind.OPEN_NETWORK_SETTINGS to setOf(DiagnosticCode.NO_ACTIVE_NETWORK, DiagnosticCode.NETWORK_NOT_VALIDATED),
        )
        return RepairKind.entries.mapNotNull { kind ->
            val codes = found.filter { it in groups.getValue(kind) }
            if (codes.isEmpty()) null else RepairAction(kind, codes)
        }
    }
}

/**
 * Share-safe report. Raw finding evidence is intentionally never serialized:
 * it can contain destinations, error text or configuration values. Stable enum
 * codes and severity are enough to triage a report without that data.
 */
object DiagnosticReportFormatter {
    fun format(report: DiagnosisReport, appVersion: String, androidApi: Int): String = buildString {
        appendLine("Detour connection check report")
        appendLine("App version: ${safeVersion(appVersion)}")
        appendLine("Android API: ${androidApi.coerceAtLeast(0)}")
        appendLine("Checked at (UTC): ${Instant.ofEpochMilli(report.checkedAtMillis)}")
        appendLine("Overall: ${report.overall.name}")
        appendLine("Findings (${report.findings.size}):")
        if (report.findings.isEmpty()) appendLine("- NONE")
        report.findings.sortedByDescending { it.severity.ordinal }.forEach {
            appendLine("- ${it.severity.name} ${it.code.name}")
        }
        appendLine("Privacy: codes only; no evidence, domains, IP addresses, logs or error messages are included.")
    }

    private fun safeVersion(value: String): String =
        value.replace(Regex("[^A-Za-z0-9._+() -]"), "?").take(64).ifBlank { "unknown" }
}
