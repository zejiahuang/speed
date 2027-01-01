package dev.detour.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.detour.R
import dev.detour.core.ConnectionDoctor
import dev.detour.core.DiagnosisReport
import dev.detour.core.DiagnosticCode
import dev.detour.core.DiagnosticFinding
import dev.detour.core.DiagnosticSeverity

/**
 * One-tap offline connection doctor. The snapshot is taken when the dialog
 * opens and again only when the user asks for a refresh.
 */
@Composable
fun DiagnosisDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current.applicationContext
    var report by remember { mutableStateOf<DiagnosisReport?>(null) }
    var loading by remember { mutableStateOf(true) }
    var generation by remember { mutableIntStateOf(0) }
    LaunchedEffect(generation) {
        loading = true
        report = runCatching { ConnectionDoctor.snapshot(context) }.getOrNull()
        loading = false
    }
    val current = report
    DetourAlertDialog(
        onDismissRequest = onDismiss,
        title = stringResource(R.string.diag_title),
        confirmButton = {
            DetourButton(onClick = { generation += 1 }, enabled = !loading) {
                Text(stringResource(R.string.diag_refresh))
            }
        },
        dismissButton = {
            DetourButton(onClick = onDismiss, variant = DetourButtonVariant.Text) {
                Text(stringResource(R.string.diag_close))
            }
        },
        text = {
            Column(Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState())) {
                Text(
                    stringResource(R.string.diag_intro),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(10.dp))
                when {
                    loading -> Text(
                        stringResource(R.string.diag_checking),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    current == null -> Text(
                        stringResource(R.string.diag_failed),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                    else -> {
                        Text(
                            stringResource(overallRes(current.overall)),
                            style = MaterialTheme.typography.titleSmall,
                            color = severityColor(current.overall),
                        )
                        Spacer(Modifier.height(6.dp))
                        // Errors first so the actionable cause is visible without scrolling.
                        current.findings
                            .sortedByDescending { it.severity.ordinal }
                            .forEach { finding ->
                                FindingRow(finding)
                                Spacer(Modifier.height(10.dp))
                            }
                    }
                }
            }
        },
    )
}

@Composable
private fun FindingRow(finding: DiagnosticFinding) {
    Column(Modifier.fillMaxWidth()) {
        Text(
            stringResource(severityRes(finding.severity)),
            style = MaterialTheme.typography.labelSmall,
            color = severityColor(finding.severity),
        )
        Text(
            stringResource(codeRes(finding.code)),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
        Text(
            stringResource(R.string.diag_evidence, finding.evidence),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun severityColor(severity: DiagnosticSeverity): Color = when (severity) {
    DiagnosticSeverity.ERROR -> MaterialTheme.colorScheme.error
    DiagnosticSeverity.WARN -> MaterialTheme.colorScheme.tertiary
    DiagnosticSeverity.OK -> MaterialTheme.colorScheme.primary
    DiagnosticSeverity.INFO -> MaterialTheme.colorScheme.onSurfaceVariant
}

private fun overallRes(severity: DiagnosticSeverity): Int = when (severity) {
    DiagnosticSeverity.ERROR -> R.string.diag_overall_error
    DiagnosticSeverity.WARN -> R.string.diag_overall_warn
    DiagnosticSeverity.INFO, DiagnosticSeverity.OK -> R.string.diag_overall_ok
}

private fun severityRes(severity: DiagnosticSeverity): Int = when (severity) {
    DiagnosticSeverity.ERROR -> R.string.diag_level_error
    DiagnosticSeverity.WARN -> R.string.diag_level_warn
    DiagnosticSeverity.OK -> R.string.diag_level_ok
    DiagnosticSeverity.INFO -> R.string.diag_level_info
}

private fun codeRes(code: DiagnosticCode): Int = when (code) {
    DiagnosticCode.NOT_RUNNING -> R.string.diag_not_running
    DiagnosticCode.STARTING -> R.string.diag_starting
    DiagnosticCode.START_FAILED_RULES -> R.string.diag_start_failed_rules
    DiagnosticCode.START_FAILED_PERMISSION -> R.string.diag_start_failed_permission
    DiagnosticCode.START_FAILED_FOREGROUND -> R.string.diag_start_failed_foreground
    DiagnosticCode.START_FAILED_ROOT_UNAVAILABLE -> R.string.diag_start_failed_root_unavailable
    DiagnosticCode.START_FAILED_ROOT_INSTALL -> R.string.diag_start_failed_root_install
    DiagnosticCode.START_FAILED_MITM -> R.string.diag_start_failed_mitm
    DiagnosticCode.START_FAILED_KERNEL -> R.string.diag_start_failed_kernel
    DiagnosticCode.START_FAILED_OTHER -> R.string.diag_start_failed_other
    DiagnosticCode.VPN_PERMISSION_MISSING -> R.string.diag_vpn_permission_missing
    DiagnosticCode.NO_ACTIVE_NETWORK -> R.string.diag_no_active_network
    DiagnosticCode.NETWORK_NOT_VALIDATED -> R.string.diag_network_not_validated
    DiagnosticCode.PRIVATE_DNS_ACTIVE -> R.string.diag_private_dns_active
    DiagnosticCode.RULE_CACHE_MISSING -> R.string.diag_rule_cache_missing
    DiagnosticCode.RULE_CACHE_STALE -> R.string.diag_rule_cache_stale
    DiagnosticCode.NO_TRAFFIC_CAPTURED -> R.string.diag_no_traffic
    DiagnosticCode.NO_RULE_HITS -> R.string.diag_no_rule_hits
    DiagnosticCode.DNS_UPSTREAM_FAILING -> R.string.diag_dns_upstream_failing
    DiagnosticCode.UPSTREAM_EXIT_REFUSING -> R.string.diag_upstream_exit_refusing
    DiagnosticCode.UPSTREAM_EXIT_IDLE -> R.string.diag_upstream_exit_idle
    DiagnosticCode.UPSTREAM_UNREACHABLE -> R.string.diag_upstream_unreachable
    DiagnosticCode.SNI_NOT_RECOVERED -> R.string.diag_sni_not_recovered
    DiagnosticCode.ECH_NAME_UNVERIFIED -> R.string.diag_ech_name_unverified
    DiagnosticCode.PROXY_NO_STATS -> R.string.diag_proxy_no_stats
    DiagnosticCode.PROXY_NO_CLIENTS -> R.string.diag_proxy_no_clients
    DiagnosticCode.PROXY_NO_RULE_HITS -> R.string.diag_proxy_no_rule_hits
    DiagnosticCode.ROOT_NO_STATS -> R.string.diag_root_no_stats
    DiagnosticCode.ROOT_TLS_UNTRUSTED -> R.string.diag_root_tls_untrusted
    DiagnosticCode.ROOT_RULES_REFUSED -> R.string.diag_root_rules_refused
    DiagnosticCode.SPLIT_MAY_EXCLUDE_TARGET -> R.string.diag_split_may_exclude_target
    DiagnosticCode.ALL_CHECKS_PASSED -> R.string.diag_all_checks_passed
}
