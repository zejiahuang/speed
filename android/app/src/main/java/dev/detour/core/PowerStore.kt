package dev.detour.core

import android.content.Context
import android.content.SharedPreferences
import android.os.BatteryManager
import android.os.PowerManager

/**
 * Persistence for the user's chosen [PowerMode].
 *
 * The mode is stored as its stable [PowerMode.id] under [KEY] in the app's
 * existing preferences file, so it sits beside every other user setting and is
 * covered by the same backup rules. The key and the file name are spelled out
 * here because they are a storage contract: if [Prefs] later grows a
 * `powerMode` property it must read and write exactly this key, or a user's
 * choice would silently reset on upgrade.
 *
 * ## Reading never throws and never guesses
 *
 * The stored value is disk state that may come from another build, an older
 * backup, or a partially written file. [read] treats every one of those the same
 * way: an unknown id, a differently-cased id, an absent key, or even a value of
 * the wrong type all resolve to [PowerMode.DEFAULT]. Reads are side-effect free;
 * they do not rewrite the bad value. The next [write] stores a valid id and
 * repairs it. A wrong-typed value is caught rather than allowed to crash the
 * service that reads the mode on a background broadcast.
 *
 * ## Writes use `apply`
 *
 * A mode change is a UI choice that takes effect immediately in memory; losing
 * the disk write to a process death would only mean the previous mode is used
 * next launch. `apply` is the same asynchronous commit the rest of [Prefs] uses
 * for settings, so it does not block the main thread while the user taps.
 */
object PowerStore {

    /** The `SharedPreferences` key holding the chosen mode's [PowerMode.id]. */
    const val KEY = "power_mode"

    /**
     * The preferences file the key lives in. Matches `Prefs.STORE`; both point at
     * the same file, so a future `Prefs.powerMode` property shares this value.
     */
    private const val STORE = "detour.prefs"

    /**
     * The mode stored in [store], or [PowerMode.DEFAULT] when the key is absent,
     * holds an id this build does not know, or cannot be read as a string.
     */
    fun read(store: SharedPreferences): PowerMode = runCatching {
        PowerMode.fromId(store.getString(KEY, null))
    }.getOrDefault(PowerMode.DEFAULT)

    /**
     * Stores [mode]'s stable id in [store]. Asynchronous (`apply`), like the
     * other user settings; the in-memory value is visible to [read] immediately.
     */
    fun write(store: SharedPreferences, mode: PowerMode) {
        store.edit().putString(KEY, mode.id).apply()
    }

    /** [read] against the app's shared preferences file. */
    fun get(context: Context): PowerMode =
        read(context.applicationContext.getSharedPreferences(STORE, Context.MODE_PRIVATE))

    /** [write] against the app's shared preferences file. */
    fun set(context: Context, mode: PowerMode) {
        write(context.applicationContext.getSharedPreferences(STORE, Context.MODE_PRIVATE), mode)
    }
}

/**
 * Reads the live device conditions that turn the stored [PowerMode] into a
 * [PowerProfile]. Nothing is cached: the screen may switch off, or the charger
 * may be unplugged, while a tunnel is already running.
 */
object PowerRuntime {
    fun profile(context: Context): PowerProfile {
        val app = context.applicationContext
        val power = app.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val battery = app.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val running = KernelState.status.value.phase == KernelState.Phase.ON
        return PowerPolicy.profile(
            mode = PowerStore.get(app),
            screenOn = power?.isInteractive ?: true,
            charging = battery?.isCharging ?: false,
            running = running,
        )
    }

    /** Automatic network work must yield to an active call or a depleted battery. */
    fun backgroundMaintenanceAllowed(context: Context): Boolean =
        profile(context).backgroundMaintenanceAllowed
}
