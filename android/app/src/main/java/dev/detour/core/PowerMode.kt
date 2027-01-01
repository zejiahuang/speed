package dev.detour.core

import androidx.annotation.StringRes
import dev.detour.R

/**
 * How much of the device's battery the app is allowed to spend on its own
 * housekeeping.
 *
 * ## Why this is a user choice and not a hidden heuristic
 *
 * Every cadence in the running app is a trade: sampling the rate more often makes
 * the home screen feel live, and waking the CPU more often costs battery. There is
 * no single right point on that curve — someone plugged in and watching the graph
 * wants the fastest one, someone travelling on a locked phone wants the slowest —
 * so the choice is exposed as three named modes and the numbers behind each live
 * in [PowerPolicy].
 *
 * ## Why [id] is separate from [name]
 *
 * The enum constant's `name` is a Kotlin implementation detail: renaming or
 * reordering it is a refactor, and its uppercase spelling is not what should end
 * up in `SharedPreferences` or a backup. [id] is the persisted, stable spelling,
 * lowercase like the app's other stored identifiers (mode names, rule-source ids).
 * Changing one of these strings would silently reset every user's choice on
 * upgrade, so the unit tests pin all three.
 *
 * ## Why the strings live on the enum
 *
 * The settings row and any explanatory note need a title, a summary and a battery
 * note per mode. Keeping the three resource ids beside the constants means adding
 * a mode cannot compile without deciding what to call it; a `when` in the UI would
 * only fail at runtime. The resources themselves are in `strings_power.xml`.
 */
enum class PowerMode(
    /** Stable, lowercase identifier used in storage. Never derive this from [name]. */
    val id: String,
    /** Short label for the mode picker. */
    @StringRes val titleRes: Int,
    /** One or two sentences on what the mode does. */
    @StringRes val summaryRes: Int,
    /** What the mode costs or saves in battery terms, shown beneath the summary. */
    @StringRes val batteryNoteRes: Int,
) {
    /**
     * Fastest cadence the policy offers, at every screen and charging state.
     * Costs the most battery; meant for charging or for someone who wants the
     * live rate and counters as fresh as the app can make them.
     */
    PERFORMANCE(
        id = "performance",
        titleRes = R.string.power_mode_performance_title,
        summaryRes = R.string.power_mode_performance_summary,
        batteryNoteRes = R.string.power_mode_performance_battery,
    ),

    /**
     * The default. Keeps the app's established foreground cadence while the
     * screen is on or the device is charging, and slows down only when the
     * screen is off on battery. Optional background network work is deferred
     * only while a running tunnel is in that state.
     */
    SMART(
        id = "smart",
        titleRes = R.string.power_mode_smart_title,
        summaryRes = R.string.power_mode_smart_summary,
        batteryNoteRes = R.string.power_mode_smart_battery,
    ),

    /**
     * Longer intervals than [SMART] in every power state, deepest when the
     * screen is off on battery, and optional background network work is paused
     * on battery entirely. Charging lifts the deepest restrictions: the cadence
     * quickens and background maintenance is allowed again.
     */
    SAVER(
        id = "saver",
        titleRes = R.string.power_mode_saver_title,
        summaryRes = R.string.power_mode_saver_summary,
        batteryNoteRes = R.string.power_mode_saver_battery,
    );

    companion object {
        /**
         * What a fresh install uses, and what an unreadable or unrecognised
         * stored value falls back to.
         *
         * [SMART] rather than [PERFORMANCE] because it is the only mode that
         * needs no decision from the user: it behaves exactly like the app did
         * before power modes existed while the screen is on, and asks for
         * nothing extra until the phone is in the state where saving matters.
         */
        val DEFAULT: PowerMode = SMART

        /**
         * The mode [id] names, or [DEFAULT] when nothing valid is stored.
         *
         * Total on purpose: the stored value comes from disk, may have been
         * written by a newer or older build, and may be absent on first run. A
         * mode picker that cannot resolve its own stored value would either
         * crash or show nothing selected; falling back to the default keeps the
         * app running with a documented, safe choice. Matching is exact and
         * case-sensitive — the ids are stable, and a near miss is treated as
         * unknown rather than guessed at.
         */
        fun fromId(id: String?): PowerMode = PowerMode.entries.firstOrNull { it.id == id } ?: DEFAULT
    }
}
