package dev.detour.core

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import androidx.annotation.StringRes
import androidx.core.content.ContextCompat
import dev.detour.R

/**
 * Opt-in scene rules. These are deliberately small, local rules: no location,
 * notification access, accounts or background network requests are involved.
 */
enum class AutomationRule(
    val id: String,
    @StringRes val titleRes: Int,
    @StringRes val summaryRes: Int,
    val target: SceneProfile,
) {
    CHARGING("charging", R.string.auto_rule_charging, R.string.auto_rule_charging_hint, SceneProfile.PERFORMANCE),
    LOW_BATTERY("low_battery", R.string.auto_rule_low_battery, R.string.auto_rule_low_battery_hint, SceneProfile.BATTERY),
    WIFI("wifi", R.string.auto_rule_wifi, R.string.auto_rule_wifi_hint, SceneProfile.BALANCED),
    MOBILE("mobile", R.string.auto_rule_mobile, R.string.auto_rule_mobile_hint, SceneProfile.MOBILE);

    companion object {
        fun fromId(id: String?): AutomationRule? = entries.firstOrNull { it.id == id }
    }
}

/** A snapshot of the conditions the rules care about. Unknown battery is null, never zero. */
data class AutomationConditions(
    val charging: Boolean,
    val batteryPercent: Int?,
    val wifi: Boolean,
    val mobile: Boolean,
    val systemPowerSave: Boolean = false,
)

/** The last settings the user chose, captured before automation changes anything. */
data class AutomationBaseline(
    val powerMode: PowerMode,
    val offlineRules: Boolean,
    val autoRecoverNetwork: Boolean,
)

data class AutomationState(
    val enabled: Set<AutomationRule> = emptySet(),
    val activeRule: AutomationRule? = null,
    val overriddenRule: AutomationRule? = null,
    val baseline: AutomationBaseline? = null,
)

enum class AutomationActionType { NONE, APPLY, RESTORE }

data class AutomationAction(
    val type: AutomationActionType,
    val scene: SceneProfile? = null,
    val baseline: AutomationBaseline? = null,
)

data class AutomationDecision(val state: AutomationState, val action: AutomationAction)

object SceneAutomationPolicy {
    const val LOW_BATTERY_PERCENT = 20

    /** Charging wins over every saving rule; Wi-Fi wins over mobile. */
    fun decide(conditions: AutomationConditions, enabled: Set<AutomationRule>): AutomationRule? {
        val low = !conditions.charging &&
            (conditions.systemPowerSave || conditions.batteryPercent?.let { it in 0..LOW_BATTERY_PERCENT } == true)
        return when {
            conditions.charging && AutomationRule.CHARGING in enabled -> AutomationRule.CHARGING
            low && AutomationRule.LOW_BATTERY in enabled -> AutomationRule.LOW_BATTERY
            conditions.wifi && AutomationRule.WIFI in enabled -> AutomationRule.WIFI
            conditions.mobile && AutomationRule.MOBILE in enabled -> AutomationRule.MOBILE
            else -> null
        }
    }
}

/**
 * Pure state machine behind automatic scenes. Keeping the decision here makes
 * restore, override and priority behaviour testable without an Android device.
 */
object SceneAutomationReducer {
    fun reduce(
        state: AutomationState,
        conditions: AutomationConditions,
        current: AutomationBaseline,
    ): AutomationDecision {
        val target = SceneAutomationPolicy.decide(conditions, state.enabled)
        if (target == null) {
            if (state.activeRule == null && state.overriddenRule == null) {
                return AutomationDecision(state, AutomationAction(AutomationActionType.NONE))
            }
            val restore = state.activeRule?.let { state.baseline }
            val next = state.copy(activeRule = null, overriddenRule = null, baseline = null)
            val action = if (restore != null) {
                AutomationAction(AutomationActionType.RESTORE, baseline = restore)
            } else {
                AutomationAction(AutomationActionType.NONE)
            }
            return AutomationDecision(next, action)
        }
        if (state.overriddenRule == target) return AutomationDecision(state, AutomationAction(AutomationActionType.NONE))
        val baseline = state.baseline ?: current
        val next = state.copy(activeRule = target, overriddenRule = null, baseline = baseline)
        if (state.activeRule == target && state.overriddenRule == null) {
            return AutomationDecision(next, AutomationAction(AutomationActionType.NONE))
        }
        return AutomationDecision(next, AutomationAction(AutomationActionType.APPLY, scene = target.target))
    }

    /** A manual scene choice wins until the condition that triggered automation clears. */
    fun manualOverride(state: AutomationState, current: AutomationBaseline): AutomationState {
        val active = state.activeRule ?: return state.copy(baseline = null)
        return state.copy(activeRule = null, overriddenRule = active, baseline = current)
    }
}

/** Dedicated preferences: this is device-local automation history, not a scene preset. */
object SceneAutomationStore {
    private const val STORE = "detour.scene_automation"
    private const val KEY_ENABLED = "enabled_rules"
    private const val KEY_ACTIVE = "active_rule"
    private const val KEY_OVERRIDDEN = "overridden_rule"
    private const val KEY_BASELINE_VALID = "baseline_valid"
    private const val KEY_BASELINE_POWER = "baseline_power"
    private const val KEY_BASELINE_OFFLINE = "baseline_offline"
    private const val KEY_BASELINE_RECOVER = "baseline_recover"

    fun read(context: Context): AutomationState {
        val p = context.applicationContext.getSharedPreferences(STORE, Context.MODE_PRIVATE)
        val enabled = runCatching { p.getStringSet(KEY_ENABLED, emptySet()) ?: emptySet<String>() }
            .getOrDefault(emptySet<String>()).mapNotNull { AutomationRule.fromId(it) }.toSet()
        val baseline = if (p.getBoolean(KEY_BASELINE_VALID, false)) {
            AutomationBaseline(
                PowerMode.fromId(p.getString(KEY_BASELINE_POWER, null)),
                p.getBoolean(KEY_BASELINE_OFFLINE, false),
                p.getBoolean(KEY_BASELINE_RECOVER, true),
            )
        } else null
        return AutomationState(
            enabled = enabled,
            activeRule = AutomationRule.fromId(p.getString(KEY_ACTIVE, null)),
            overriddenRule = AutomationRule.fromId(p.getString(KEY_OVERRIDDEN, null)),
            baseline = baseline,
        )
    }

    fun write(context: Context, state: AutomationState) {
        val editor = context.applicationContext.getSharedPreferences(STORE, Context.MODE_PRIVATE).edit()
            .putStringSet(KEY_ENABLED, state.enabled.map { it.id }.toSet())
            .putString(KEY_ACTIVE, state.activeRule?.id)
            .putString(KEY_OVERRIDDEN, state.overriddenRule?.id)
            .putBoolean(KEY_BASELINE_VALID, state.baseline != null)
        state.baseline?.let {
            editor.putString(KEY_BASELINE_POWER, it.powerMode.id)
                .putBoolean(KEY_BASELINE_OFFLINE, it.offlineRules)
                .putBoolean(KEY_BASELINE_RECOVER, it.autoRecoverNetwork)
        }
        editor.apply()
    }

    fun setRuleEnabled(context: Context, rule: AutomationRule, enabled: Boolean) {
        val state = read(context)
        val next = state.copy(enabled = if (enabled) state.enabled + rule else state.enabled - rule)
        write(context, next)
        SceneAutomationEngine.evaluate(context)
    }
}

object SceneAutomationEngine {
    fun currentBaseline(context: Context): AutomationBaseline {
        val prefs = Prefs.of(context.applicationContext)
        return AutomationBaseline(PowerStore.get(context), prefs.offline, prefs.autoRecoverNetwork)
    }

    /** Called from any thread; storage and preference writes are thread-safe. */
    fun evaluate(context: Context, conditions: AutomationConditions = SceneAutomationRuntime.readConditions(context)) {
        val app = context.applicationContext
        val state = SceneAutomationStore.read(app)
        val decision = SceneAutomationReducer.reduce(state, conditions, currentBaseline(app))
        when (decision.action.type) {
            AutomationActionType.APPLY -> decision.action.scene?.let { ScenePresets.apply(app, it) }
            AutomationActionType.RESTORE -> decision.action.baseline?.let { restore(app, it) }
            AutomationActionType.NONE -> Unit
        }
        if (decision.state != state) SceneAutomationStore.write(app, decision.state)
    }

    fun manualSceneChosen(context: Context, scene: SceneProfile) {
        val app = context.applicationContext
        ScenePresets.apply(app, scene)
        val state = SceneAutomationStore.read(app)
        val next = SceneAutomationReducer.manualOverride(state, currentBaseline(app))
        if (next != state) SceneAutomationStore.write(app, next)
    }

    private fun restore(context: Context, baseline: AutomationBaseline) {
        PowerStore.set(context, baseline.powerMode)
        val prefs = Prefs.of(context)
        prefs.updateOffline(baseline.offlineRules)
        prefs.updateAutoRecoverNetwork(baseline.autoRecoverNetwork)
    }
}

/** Process-local observers. Power broadcasts can also start a dead process via the manifest receiver. */
object SceneAutomationRuntime {
    private var installed = false
    private val main = Handler(Looper.getMainLooper())
    private var pending = false

    fun install(app: Application) {
        if (installed) return
        installed = true
        val battery = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) = SceneAutomationEngine.evaluate(app)
        }
        runCatching {
            ContextCompat.registerReceiver(app, battery, IntentFilter(Intent.ACTION_BATTERY_CHANGED), ContextCompat.RECEIVER_NOT_EXPORTED)
        }
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = schedule(app)
            override fun onLost(network: Network) = schedule(app)
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = schedule(app)
        }
        runCatching {
            (app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager).registerDefaultNetworkCallback(callback)
        }
        SceneAutomationEngine.evaluate(app)
    }

    private fun schedule(app: Application) {
        main.post {
            if (pending) return@post
            pending = true
            main.postDelayed({ pending = false; SceneAutomationEngine.evaluate(app) }, 250L)
        }
    }

    fun readConditions(context: Context): AutomationConditions {
        val app = context.applicationContext
        val battery = runCatching {
            app.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        }.getOrNull()
        val plugged = battery?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        val level = battery?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = battery?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
        val percent = if (level >= 0 && scale > 0) (level * 100 / scale).coerceIn(0, 100) else null
        val powerSave = runCatching {
            (app.getSystemService(Context.POWER_SERVICE) as PowerManager).isPowerSaveMode
        }.getOrDefault(false)
        var wifi = false
        var mobile = false
        runCatching {
            val cm = app.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.allNetworks.forEach { network ->
                val caps = cm.getNetworkCapabilities(network) ?: return@forEach
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                    !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@forEach
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) wifi = true
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) mobile = true
            }
        }
        return AutomationConditions(plugged != 0, percent, wifi, mobile, powerSave)
    }
}
