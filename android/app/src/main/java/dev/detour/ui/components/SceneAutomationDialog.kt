package dev.detour.ui.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import dev.detour.R
import dev.detour.core.AutomationRule
import dev.detour.core.SceneAutomationStore

/** Opt-in local automation. Each change takes effect immediately and survives restarts. */
@Composable
fun SceneAutomationDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current.applicationContext
    var enabled by remember { mutableStateOf(SceneAutomationStore.read(context).enabled) }
    DetourAlertDialog(
        onDismissRequest = onDismiss,
        title = stringResource(R.string.auto_title),
        confirmButton = {
            DetourButton(onClick = onDismiss) { Text(stringResource(R.string.auto_close)) }
        },
        text = {
            Column(Modifier.heightIn(max = 500.dp).verticalScroll(rememberScrollState())) {
                Text(
                    stringResource(R.string.auto_intro),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(10.dp))
                AutomationRule.entries.forEach { rule ->
                    DetourToggleRow(
                        label = stringResource(rule.titleRes),
                        hint = stringResource(rule.summaryRes),
                        checked = rule in enabled,
                        onChange = { on ->
                            SceneAutomationStore.setRuleEnabled(context, rule, on)
                            enabled = if (on) enabled + rule else enabled - rule
                        },
                    )
                }
            }
        },
    )
}
