package dev.detour.core

import android.content.Context
import androidx.annotation.StringRes
import dev.detour.R

/** One-tap combinations of the existing connection, rules and power settings. */
enum class SceneProfile(
    val id: String,
    @StringRes val titleRes: Int,
    @StringRes val summaryRes: Int,
    val powerMode: PowerMode,
    val offlineRules: Boolean,
    val autoRecoverNetwork: Boolean,
) {
    BALANCED("balanced", R.string.scene_balanced_title, R.string.scene_balanced_summary, PowerMode.SMART, false, true),
    PERFORMANCE("performance", R.string.scene_performance_title, R.string.scene_performance_summary, PowerMode.PERFORMANCE, false, true),
    BATTERY("battery", R.string.scene_battery_title, R.string.scene_battery_summary, PowerMode.SAVER, false, false),
    MOBILE("mobile", R.string.scene_mobile_title, R.string.scene_mobile_summary, PowerMode.SAVER, false, true),
    OFFLINE("offline", R.string.scene_offline_title, R.string.scene_offline_summary, PowerMode.SMART, true, false);

    companion object {
        fun fromId(id: String?): SceneProfile? = entries.firstOrNull { it.id == id }
    }
}

/** Applies a scene to real stored settings; no scene is a separate hidden mode. */
object ScenePresets {
    fun apply(context: Context, scene: SceneProfile) {
        val prefs = Prefs.of(context.applicationContext)
        PowerStore.set(context, scene.powerMode)
        prefs.updateOffline(scene.offlineRules)
        prefs.updateAutoRecoverNetwork(scene.autoRecoverNetwork)
    }

    /** Null means the user has customised settings so they no longer match a preset. */
    fun matching(prefs: Prefs, powerMode: PowerMode): SceneProfile? =
        SceneProfile.entries.firstOrNull {
            it.powerMode == powerMode &&
                it.offlineRules == prefs.offline &&
                it.autoRecoverNetwork == prefs.autoRecoverNetwork
        }
}
