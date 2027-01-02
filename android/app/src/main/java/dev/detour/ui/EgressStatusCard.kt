package dev.detour.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.detour.R
import dev.detour.core.Kernel
import dev.detour.core.KernelState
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
    var stats by remember { mutableStateOf<Kernel.IpStats?>(null) }
    LaunchedEffect(Unit) {
        while (true) {
            stats = KernelState.ipStats?.invoke()
            delay(1_000L)
        }
    }
    val exits = stats?.egress.orEmpty()
    if (exits.isEmpty()) return
    val events = stats?.egressEvents.orEmpty()
    val usable = exits.count { it.state == "closed" }

    DetourCard(modifier = modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = stringResource(R.string.egress_title),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = stringResource(R.string.egress_summary, exits.size, usable),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (usable == 0) {
                Text(
                    text = stringResource(R.string.egress_none_available),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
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
                        dev.detour.core.MAX_FLIGHT_RECORDS,
                        stats?.connectionsDropped ?: 0L,
                    ),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                flights.takeLast(3).asReversed().forEach { flight ->
                    val outcome = when (flight.outcome) {
                        "response_received" -> stringResource(R.string.flight_response)
                        "sent_no_response" -> stringResource(R.string.flight_sent_no_response)
                        "connected_no_data" -> stringResource(R.string.flight_connected_no_data)
                        "connect_failed" -> stringResource(R.string.flight_connect_failed)
                        "closed_early" -> stringResource(R.string.flight_closed_early)
                        else -> flight.outcome
                    }
                    val route = when (flight.exitLabel) {
                        "primary" -> stringResource(R.string.egress_primary)
                        "backup" -> stringResource(R.string.egress_backup)
                        else -> flight.exitLabel ?: "direct"
                    }
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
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
                    }
                }
            }
        }
    }
}
