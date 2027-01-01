package dev.detour.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Manifest entry for charger changes so automation also works after process death. */
class SceneAutomationReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action == Intent.ACTION_POWER_CONNECTED || intent?.action == Intent.ACTION_POWER_DISCONNECTED) {
            SceneAutomationEngine.evaluate(context.applicationContext)
        }
    }
}
