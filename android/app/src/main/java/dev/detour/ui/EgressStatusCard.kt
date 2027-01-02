package dev.detour.ui

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.detour.R
import dev.detour.core.ExitHealthProber
import dev.detour.core.Kernel
import dev.detour.core.KernelState
import dev.detour.core.Prefs
import dev.detour.core.FlightReport
import dev.detour.core.SystemVpnGuard
import dev.detour.core.SystemVpnPosture
import dev.detour.ui.components.DetourCard
import kotlinx.coroutines.delay

/**
 * Read-only circuit health for the configured upstream exits.
 *
 * The kernel is the single writer. This card only samples its credential-free
 * snapshot while visible, so it cannot alter routing or keep a background poll
 * alive after the settings page is closed. An empty list means no upstream
 * exit is configured (or a non-tunnel mode is active), not that an exit failed.
 */
@Composable
fun EgressStatusCard(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val prefs = Prefs.of(context)
    val strict = prefs.strictTunnel
    val status by KernelState.status.collectAsState()
    val kernelStats by KernelState.stats.collectAsState()
    val probeStatuses by ExitHealthProber.statuses.collectAsState()
    var stats by remember { mutableStateOf<Kernel.IpStats?>(null) }
    var nowMs by remember { mutableStateOf(System.currentTimeMillis()) }
    var systemVpnPosture by remember { mutableStateOf(SystemVpnGuard.read(context)) }
    var selectedFlightId by remember { mutableStateOf<Long?>(null) }
    LaunchedEffect(Unit) {
        while (true) {
            stats = KernelState.ipStats?.invoke()
            nowMs = System.currentTimeMillis()
            systemVpnPosture = SystemVpnGuard.read(context)
            delay(1_000L)
        }
    }
    val exits = stats?.egress.orEmpty()
    if (!strict && exits.isEmpty()) return
    val events = stats?.egressEvents.orEmpty()
    val usable = exits.count { it.state == "closed" }
    val protectedNow = strict &&
        status.phase == KernelState.Phase.ON &&
        status.mode == KernelState.Mode.VPN &&
        usable > 0

    DetourCard(modifier = modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = stringResource(if (strict) R.string.strict_title else R.string.egress_title),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            if (strict) {
                val stateText = when {
                    status.mode != KernelState.Mode.VPN -> R.string.strict_status_inactive
                    status.phase == KernelState.Phase.STARTING -> R.string.strict_status_starting
                    status.phase != KernelState.Phase.ON -> R.string.strict_status_inactive
                    usable > 0 -> R.string.strict_status_protected
                    else -> R.string.strict_status_blocked
                }
                Text(
                    text = stringResource(stateText),
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (protectedNow) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.error
                    },
                )
                Text(
                    text = stringResource(
                        R.string.strict_counters,
                        kernelStats.strictTcpBlocked,
                        kernelStats.strictUdpBlocked,
                    ),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (exits.isNotEmpty()) {
                Text(
                    text = stringResource(R.string.egress_summary, exits.size, usable),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (usable == 0) {
                Text(
                    text = stringResource(
                        if (exits.isEmpty()) R.string.strict_no_exit_configured
                        else R.string.egress_none_available
                    ),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            if (strict) {
                Text(
                    text = stringResource(R.string.strict_allowances),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = stringResource(R.string.strict_boundary),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = stringResource(
                        when (systemVpnPosture) {
                            SystemVpnPosture.NOT_ALWAYS_ON -> R.string.strict_system_vpn_not_always_on
                            SystemVpnPosture.ALWAYS_ON_WITHOUT_LOCKDOWN -> R.string.strict_system_vpn_no_lockdown
                            SystemVpnPosture.LOCKED_DOWN -> R.string.strict_system_vpn_locked_down
                        },
                    ),
                    style = MaterialTheme.typography.labelMedium,
                    color = if (systemVpnPosture == SystemVpnPosture.LOCKED_DOWN) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.error
                    },
                )
                if (systemVpnPosture != SystemVpnPosture.LOCKED_DOWN) {
                    TextButton(
                        onClick = {
                            runCatching {
                                context.startActivity(
                                    Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                                )
                            }
                        },
                    ) {
                        Text(stringResource(R.string.strict_system_vpn_open_settings))
                    }
                }
            }
            exits.forEach { exit ->
                val role = when (exit.label) {
                    "primary" -> stringResource(R.string.egress_primary)
                    "backup" -> stringResource(R.string.egress_backup)
                    else -> stringResource(R.string.egress_exit_number, exit.index + 1)
                }
                val state = when (exit.state) {
                    "closed" -> stringResource(R.string.egress_state_closed)
                    "open" -> stringResource(R.string.egress_state_open)
                    "half_open" -> stringResource(R.string.egress_state_half_open)
                    else -> exit.state
                }
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = "$role · ${exit.address}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = state,
                        style = MaterialTheme.typography.labelMedium,
                        color = if (exit.state == "closed") {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        } else {
                            MaterialTheme.colorScheme.error
                        },
                    )
                    if (exit.consecutiveFailures > 0) {
                        Text(
                            text = stringResource(R.string.egress_failures, exit.consecutiveFailures),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    exit.lastFailure?.let { reason ->
                        Text(
                            text = stringResource(R.string.egress_last_failure, reason),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    val retry = exit.retryInMs
                    if (exit.state == "open" && retry != null) {
                        Text(
                            text = stringResource(R.string.egress_retry_seconds, (retry + 999L) / 1000L),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    val probe = probeStatuses[exit.index]
                    if (probe == null) {
                        Text(
                            text = stringResource(R.string.egress_probe_waiting),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        val probeText = if (probe.healthy) {
                            stringResource(R.string.egress_probe_ok, probe.latencyMs)
                        } else {
                            stringResource(
                                R.string.egress_probe_failed,
                                exitProbeFailureLabel(probe.failure),
                                probe.latencyMs,
                            )
                        }
                        Text(
                            text = probeText,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (probe.healthy) {
                                MaterialTheme.colorScheme.onSurfaceVariant
                            } else {
                                MaterialTheme.colorScheme.error
                            },
                        )
                        val ageSeconds = ((nowMs - probe.checkedAtMs).coerceAtLeast(0L) / 1000L)
                            .coerceAtMost(Int.MAX_VALUE.toLong())
                            .toInt()
                        Text(
                            text = if (ageSeconds == 0) {
                                stringResource(R.string.egress_probe_age_now)
                            } else {
                                stringResource(R.string.egress_probe_age_seconds, ageSeconds)
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
            if (events.isNotEmpty()) {
                Text(
                    text = stringResource(R.string.egress_events_title),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                events.takeLast(3).asReversed().forEach { event ->
                    val role = when (event.label) {
                        "primary" -> stringResource(R.string.egress_primary)
                        "backup" -> stringResource(R.string.egress_backup)
                        else -> stringResource(R.string.egress_exit_number, event.index + 1)
                    }
                    val action = when (event.kind) {
                        "open" -> stringResource(R.string.egress_event_open)
                        "closed" -> stringResource(R.string.egress_event_closed)
                        "half-open" -> stringResource(R.string.egress_event_half_open)
                        else -> event.kind
                    }
                    Text(
                        text = "$role · $action" + (event.reason?.let { " · $it" } ?: ""),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            val flights = stats?.connections.orEmpty()
            if (flights.isNotEmpty()) {
                Text(
                    text = stringResource(R.string.flight_title),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = stringResource(
                        R.string.flight_summary,
                        Kernel.MAX_FLIGHT_RECORDS,
                        stats?.connectionsDropped ?: 0L,
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                flights.takeLast(3).asReversed().forEach { flight ->
                    val outcome = flightOutcomeLabel(flight.outcome)
                    val route = when (flight.exitLabel) {
                        "primary" -> stringResource(R.string.egress_primary)
                        "backup" -> stringResource(R.string.egress_backup)
                        else -> flight.exitLabel ?: "direct"
                    }
                    val selected = selectedFlightId == flight.id
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                selectedFlightId = if (selected) null else flight.id
                            },
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Text(
                            text = "${flight.host ?: flight.destination} · $outcome",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = "$route · ${flight.durationMs} ms · ↑${flight.bytesUp} B · ↓${flight.bytesDown} B",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (selected) {
                            if (flight.events.isEmpty()) {
                                Text(
                                    text = stringResource(R.string.flight_no_events),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            } else {
                                flight.events.forEach { event ->
                                    val address = event.address?.let { " · $it" }.orEmpty()
                                    val exit = event.exitLabel?.let { " · $it" }.orEmpty()
                                    Text(
                                        text = "+${event.atMs} ms · ${flightStageLabel(event.stage)} · " +
                                            flightDetailLabel(event.detail) + address + exit,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            if (flight.eventsTruncated) {
                                Text(
                                    text = stringResource(R.string.flight_events_truncated, Kernel.MAX_FLIGHT_EVENTS),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                            val exportSubject = stringResource(R.string.flight_export_subject)
                            val exportChooser = stringResource(R.string.flight_export_chooser)
                            TextButton(onClick = {
                                val send = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_SUBJECT, exportSubject)
                                    putExtra(Intent.EXTRA_TEXT, FlightReport.redacted(flight))
                                }
                                context.startActivity(
                                    Intent.createChooser(send, exportChooser)
                                )
                            }) {
                                Text(stringResource(R.string.flight_export))
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun flightOutcomeLabel(outcome: String): String = when (outcome) {
    "response_received" -> stringResource(R.string.flight_response)
    "sent_no_response" -> stringResource(R.string.flight_sent_no_response)
    "connected_no_data" -> stringResource(R.string.flight_connected_no_data)
    "connect_failed" -> stringResource(R.string.flight_connect_failed)
    "closed_early" -> stringResource(R.string.flight_closed_early)
    else -> outcome
}

@Composable
private fun exitProbeFailureLabel(code: String?): String = stringResource(
    when (code) {
        "protect_failed" -> R.string.egress_probe_protect_failed
        "timeout" -> R.string.egress_probe_timeout
        "dns_failed" -> R.string.egress_probe_dns_failed
        "unreachable" -> R.string.egress_probe_unreachable
        "connect_failed" -> R.string.egress_probe_connect_failed
        "io_failed" -> R.string.egress_probe_io_failed
        "rejected" -> R.string.egress_probe_rejected
        else -> R.string.egress_probe_unknown
    },
)

@Composable
private fun flightStageLabel(stage: String): String = when (stage) {
    "opened" -> stringResource(R.string.flight_stage_opened)
    "name" -> stringResource(R.string.flight_stage_name)
    "certificate" -> stringResource(R.string.flight_stage_certificate)
    "dial" -> stringResource(R.string.flight_stage_dial)
    "dial_failed" -> stringResource(R.string.flight_stage_dial_failed)
    "race_won" -> stringResource(R.string.flight_stage_race_won)
    "request" -> stringResource(R.string.flight_stage_request)
    "response" -> stringResource(R.string.flight_stage_response)
    "cut" -> stringResource(R.string.flight_stage_cut)
    "failed" -> stringResource(R.string.flight_stage_failed)
    "route_failed" -> stringResource(R.string.flight_stage_route_failed)
    "closed" -> stringResource(R.string.flight_stage_closed)
    else -> stage
}

@Composable
private fun flightDetailLabel(detail: String): String = when (detail) {
    "observed" -> stringResource(R.string.flight_detail_observed)
    "sni" -> stringResource(R.string.flight_detail_sni)
    "blind" -> stringResource(R.string.flight_detail_blind)
    "disabled" -> stringResource(R.string.flight_detail_certificate_disabled)
    "accepted" -> stringResource(R.string.flight_detail_certificate_accepted)
    "rejected" -> stringResource(R.string.flight_detail_certificate_rejected)
    "pending" -> stringResource(R.string.flight_detail_certificate_pending)
    "proxied" -> stringResource(R.string.flight_detail_proxied)
    "direct" -> stringResource(R.string.flight_detail_direct)
    "local_start" -> stringResource(R.string.flight_detail_local_start)
    "all_exits_unavailable" -> stringResource(R.string.flight_detail_all_exits_unavailable)
    "strict_no_exit" -> stringResource(R.string.flight_detail_strict_no_exit)
    "candidates_exhausted" -> stringResource(R.string.flight_detail_candidates_exhausted)
    "first_client_bytes" -> stringResource(R.string.flight_detail_first_client_bytes)
    "first_upstream_bytes" -> stringResource(R.string.flight_detail_first_upstream_bytes)
    "first_client_delivery" -> stringResource(R.string.flight_detail_first_client_delivery)
    "response_received", "sent_no_response", "connected_no_data",
    "connect_failed", "closed_early" -> flightOutcomeLabel(detail)
    else -> detail
}
