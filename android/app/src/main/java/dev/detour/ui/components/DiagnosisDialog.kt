package dev.detour.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import dev.detour.R
import dev.detour.core.ConnectionDoctor
import dev.detour.core.DetourVpnService
import dev.detour.core.SensitiveClipboard
import dev.detour.core.DiagnosisReport
import dev.detour.core.DiagnosticCode
import dev.detour.core.DiagnosticFinding
import dev.detour.core.DiagnosticReportFormatter
import dev.detour.core.DiagnosticSeverity
import dev.detour.core.RepairAction
import dev.detour.core.RepairKind
import dev.detour.core.RepairPlanner
import dev.detour.core.RulesRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Offline connection doctor with a closed repair loop: perform the action the
 * app is allowed to perform, then take a fresh snapshot. System-owned settings
 * return through ON_RESUME and retest automatically.
 */
@Composable
fun DiagnosisDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current.applicationContext
    var report by remember { mutableStateOf<DiagnosisReport?>(null) }
    var loading by remember { mutableStateOf(true) }
    var generation by remember { mutableIntStateOf(0) }
    var repairing by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }
    var copied by remember { mutableStateOf(false) }
    var pendingResume by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val lifecycleOwner = LocalLifecycleOwner.current
    val version = remember {
        runCatching {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0).versionName
        }.getOrNull().orEmpty().ifBlank { "unknown" }
    }
    LaunchedEffect(generation) {
        loading = true
        report = runCatching { ConnectionDoctor.snapshot(context) }.getOrNull()
        loading = false
    }
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME && pendingResume) {
                pendingResume = false
                status = null
                generation += 1
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    val current = report
    val actions = current?.let { RepairPlanner.plan(it) }.orEmpty()
    val shareText = current?.let { DiagnosticReportFormatter.format(it, version, Build.VERSION.SDK_INT) }
    val startRepair: (RepairAction) -> Unit = { action ->
        if (action.kind == RepairKind.REFRESH_RULES) {
            repairing = true
            status = null
            scope.launch {
                val result = runCatching {
                    withContext(Dispatchers.IO) { RulesRepository.load(context, forceRefresh = true) }
                    withContext(Dispatchers.Main) { DetourVpnService.reloadRulesIfRunning() }
                }
                status = context.getString(
                    if (result.isSuccess) R.string.diag_repair_rules_ok else R.string.diag_repair_rules_failed,
                )
                repairing = false
                generation += 1
            }
        } else {
            val intent = repairIntent(context, action.kind)
            if (intent == null) {
                if (action.kind == RepairKind.GRANT_VPN) {
                    status = context.getString(R.string.diag_repair_permission_ready)
                    generation += 1
                } else {
                    status = context.getString(R.string.diag_repair_open_failed)
                }
            } else {
                val opened = runCatching {
                    context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                }.isSuccess
                if (opened) {
                    pendingResume = true
                    status = context.getString(R.string.diag_repair_return_hint)
                } else {
                    status = context.getString(R.string.diag_repair_open_failed)
                }
            }
        }
    }
    DetourAlertDialog(
        onDismissRequest = onDismiss,
        title = stringResource(R.string.diag_title),
        confirmButton = {
            DetourButton(onClick = {
                status = null
                copied = false
                generation += 1
            }, enabled = !loading && !repairing) {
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
                        if (actions.isNotEmpty()) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                stringResource(R.string.diag_repair_title),
                                style = MaterialTheme.typography.titleSmall,
                            )
                            Spacer(Modifier.height(6.dp))
                            actions.forEach { action ->
                                DetourButton(
                                    onClick = { startRepair(action) },
                                    modifier = Modifier.fillMaxWidth(),
                                    enabled = !repairing,
                                    variant = DetourButtonVariant.Tonal,
                                ) {
                                    Text(stringResource(repairLabel(action.kind)))
                                }
                                Spacer(Modifier.height(6.dp))
                            }
                        }
                        status?.let {
                            Text(
                                it,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Spacer(Modifier.height(8.dp))
                        }
                        if (shareText != null) {
                            Spacer(Modifier.height(4.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                DetourButton(
                                    onClick = {
                                        copied = copyReport(context, shareText)
                                        status = context.getString(
                                            if (copied) R.string.diag_report_copied_status else R.string.diag_report_action_failed,
                                        )
                                    },
                                    modifier = Modifier.weight(1f),
                                    variant = DetourButtonVariant.Outlined,
                                ) {
                                    Text(stringResource(if (copied) R.string.diag_report_copied else R.string.diag_report_copy))
                                }
                                DetourButton(
                                    onClick = {
                                        val opened = shareReport(context, shareText, context.getString(R.string.diag_share_chooser))
                                        if (!opened) status = context.getString(R.string.diag_report_action_failed)
                                    },
                                    modifier = Modifier.weight(1f),
                                    variant = DetourButtonVariant.Outlined,
                                ) {
                                    Text(stringResource(R.string.diag_report_share))
                                }
                            }
                            Spacer(Modifier.height(6.dp))
                            Text(
                                stringResource(R.string.diag_report_privacy),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        },
    )
}

private fun repairIntent(context: Context, kind: RepairKind): Intent? = when (kind) {
    RepairKind.GRANT_VPN -> VpnService.prepare(context)
    RepairKind.OPEN_PRIVATE_DNS -> if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        Intent("android.settings.PRIVATE_DNS_SETTINGS")
    } else {
        Intent(Settings.ACTION_WIRELESS_SETTINGS)
    }
    RepairKind.OPEN_NETWORK_SETTINGS -> Intent(Settings.ACTION_WIRELESS_SETTINGS)
    RepairKind.REFRESH_RULES -> null
}

private fun copyReport(context: Context, text: String): Boolean = runCatching {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    clipboard.setPrimaryClip(SensitiveClipboard.newSensitivePlainText("Detour connection report", text))
}.isSuccess

private fun shareReport(context: Context, text: String, chooserTitle: String): Boolean = runCatching {
    val send = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(send, chooserTitle).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
}.isSuccess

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

private fun repairLabel(kind: RepairKind): Int = when (kind) {
    RepairKind.REFRESH_RULES -> R.string.diag_repair_refresh_rules
    RepairKind.GRANT_VPN -> R.string.diag_repair_grant_vpn
    RepairKind.OPEN_PRIVATE_DNS -> R.string.diag_repair_private_dns
    RepairKind.OPEN_NETWORK_SETTINGS -> R.string.diag_repair_network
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
