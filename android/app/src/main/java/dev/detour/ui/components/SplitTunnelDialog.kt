package dev.detour.ui.components

import android.content.Intent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.detour.R
import dev.detour.core.SplitTunnelMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class LaunchableApp(val packageName: String, val label: String)

private fun loadLaunchableApps(context: android.content.Context): List<LaunchableApp> {
    val pm = context.packageManager
    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    return runCatching {
        pm.queryIntentActivities(intent, 0).mapNotNull { info ->
            val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
            if (pkg == context.packageName) return@mapNotNull null
            val label = runCatching { info.loadLabel(pm).toString() }.getOrDefault(pkg)
            LaunchableApp(pkg, label.ifBlank { pkg })
        }.distinctBy { it.packageName }.sortedBy { it.label.lowercase() }
    }.getOrDefault(emptyList())
}

/**
 * Choose apps that bypass the VPN, or choose the only apps allowed to use it.
 * The caller persists the result; this dialog only edits a draft and therefore
 * dismisses without changing the active tunnel.
 */
@Composable
fun SplitTunnelDialog(
    initialMode: SplitTunnelMode,
    initialPackages: Set<String>,
    onDismiss: () -> Unit,
    onApply: (SplitTunnelMode, Set<String>) -> Unit,
) {
    val context = LocalContext.current.applicationContext
    var mode by remember { mutableStateOf(initialMode) }
    var selected by remember { mutableStateOf(initialPackages) }
    var query by remember { mutableStateOf("") }
    val apps by produceState<List<LaunchableApp>?>(initialValue = null, context) {
        value = withContext(Dispatchers.IO) { loadLaunchableApps(context) }
    }
    val visible = remember(apps, query) {
        val all = apps.orEmpty()
        val q = query.trim().lowercase()
        if (q.isEmpty()) all else all.filter { it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
    }
    val invalidInclude = mode == SplitTunnelMode.INCLUDE && selected.isEmpty()

    DetourAlertDialog(
        onDismissRequest = onDismiss,
        title = stringResource(R.string.split_tunnel_dialog_title),
        confirmButton = {
            DetourButton(onClick = { onApply(mode, selected) }, enabled = !invalidInclude) {
                Text(stringResource(R.string.split_tunnel_apply))
            }
        },
        dismissButton = {
            DetourButton(onClick = onDismiss, variant = DetourButtonVariant.Text) {
                Text(stringResource(R.string.split_tunnel_cancel))
            }
        },
        text = {
            Column(Modifier.heightIn(max = 480.dp)) {
                Text(
                    stringResource(R.string.split_tunnel_intro),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(8.dp))
                SplitTunnelMode.entries.forEach { candidate ->
                    val label = when (candidate) {
                        SplitTunnelMode.OFF -> R.string.split_tunnel_mode_off
                        SplitTunnelMode.EXCLUDE -> R.string.split_tunnel_mode_exclude
                        SplitTunnelMode.INCLUDE -> R.string.split_tunnel_mode_include
                    }
                    Row(
                        Modifier.fillMaxWidth().clickable { mode = candidate }.padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = mode == candidate, onClick = null)
                        Text(stringResource(label), style = MaterialTheme.typography.bodyMedium)
                    }
                }
                if (mode != SplitTunnelMode.OFF) {
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        label = { Text(stringResource(R.string.split_tunnel_search)) },
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            stringResource(R.string.split_tunnel_selected_count, selected.size),
                            modifier = Modifier.weight(1f),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        DetourButton(
                            onClick = { selected = emptySet() },
                            enabled = selected.isNotEmpty(),
                            variant = DetourButtonVariant.Text,
                        ) {
                            Text(stringResource(R.string.split_tunnel_clear))
                        }
                    }
                    Box(Modifier.fillMaxWidth().heightIn(min = 96.dp, max = 220.dp)) {
                        when {
                            apps == null -> Text(
                                stringResource(R.string.split_tunnel_loading),
                                modifier = Modifier.align(Alignment.Center),
                                style = MaterialTheme.typography.bodySmall,
                            )
                            visible.isEmpty() -> Text(
                                stringResource(R.string.split_tunnel_empty),
                                modifier = Modifier.align(Alignment.Center),
                                style = MaterialTheme.typography.bodySmall,
                            )
                            else -> LazyColumn {
                                items(visible, key = { it.packageName }) { app ->
                                    val checked = app.packageName in selected
                                    Row(
                                        Modifier.fillMaxWidth().clickable {
                                            selected = if (checked) selected - app.packageName else selected + app.packageName
                                        }.padding(vertical = 2.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Checkbox(checked = checked, onCheckedChange = null)
                                        Column(Modifier.padding(start = 8.dp)) {
                                            Text(
                                                app.label,
                                                style = MaterialTheme.typography.bodyMedium,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Text(
                                                app.packageName,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if (invalidInclude) {
                        Text(
                            stringResource(R.string.split_tunnel_include_needs_selection),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    stringResource(R.string.split_tunnel_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
    )
}
