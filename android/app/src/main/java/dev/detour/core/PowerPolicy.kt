package dev.detour.core

/**
 * One snapshot of the conditions the power policy reacts to.
 *
 * Every field is something the system can change without the app doing anything:
 * the user can press the power button, plug in a charger, or connect/disconnect
 * the tunnel at any moment. Callers therefore build a fresh input whenever they
 * need a decision rather than caching a [PowerProfile] across a state change.
 *
 * @property mode the user's chosen [PowerMode].
 * @property screenOn whether the display is interactive. `false` covers screen
 *   off, including doze; the app does not distinguish deeper idle states.
 * @property charging whether the device is connected to any charger, regardless
 *   of battery percentage.
 * @property running whether a tunnel or proxy is actually up (the ON phase).
 *   Only optional background maintenance reacts to this; see
 *   [PowerPolicy.backgroundMaintenanceAllowed]. The cadence fields do not depend
 *   on it — they describe what a running loop should do, and a loop that is not
 *   running has nothing to pace.
 */
data class PowerInput(
    val mode: PowerMode = PowerMode.DEFAULT,
    val screenOn: Boolean = true,
    val charging: Boolean = false,
    val running: Boolean = false,
)

/**
 * What the app should do under one [PowerInput].
 *
 * All durations are milliseconds and are floors, not exact wake-up times: a
 * loop that sleeps for [proxyPollMs] may wake later, and a socket that becomes
 * ready wakes the kernel's poll before [rustMaxWaitMs] expires. The values are
 * bounded by the `MIN_*` / `MAX_*` constants on [PowerPolicy], and every value
 * produced by [PowerPolicy.profile] lies within them.
 *
 * @property uiSampleMs how often the UI-facing rate is sampled and published.
 *   This is the old fixed `RATE_SAMPLE_INTERVAL_MS` (500 ms) made power-aware.
 * @property statsSampleMs the shortest interval between full statistics
 *   snapshots published to the UI. It is a floor for the report cadence, not a
 *   replacement for the user's "统计输出间隔" setting: combine the two with
 *   [PowerPolicy.effectiveStatsIntervalMs] so a slower user setting is honoured
 *   while a faster one cannot undercut the power mode.
 * @property proxyPollMs how long the root-mode and no-root proxy counter loops
 *   sleep between polls. Those loops only read atomics, so without a sleep they
 *   would spin a core; this is the old `PROXY_POLL_INTERVAL_MS` (200 ms).
 * @property rustMaxWaitMs the longest a single native step may block waiting for
 *   readiness. The kernel's built-in poll timeout is 20 ms; active sockets wake
 *   the wait immediately, so a larger budget only removes idle wake-ups. It is a
 *   bound to pass to the kernel when a step budget is configurable, not a delay
 *   to add on every step.
 * @property backgroundMaintenanceAllowed whether *optional* background network
 *   work may start now: the automatic update check, automatic rule refresh or
 *   prefetch, and the daily optimisation pass. It never gates the tunnel's own
 *   traffic, nor something the user asked for explicitly (tapping refresh,
 *   "check now", "optimise now"), which is always allowed.
 * @property rootHostsCheckMs how often root mode checks that its `/etc/hosts`
 *   block is still present. This is the old `HOSTS_CHECK_INTERVAL_MS` (5 s). It
 *   is slower in the saving modes, which means a block removed by another app
 *   can go unnoticed for up to this long; the check itself is a free
 *   world-readable file read, the cost being the wake-up that performs it.
 */
data class PowerProfile(
    val uiSampleMs: Long,
    val statsSampleMs: Long,
    val proxyPollMs: Long,
    val rustMaxWaitMs: Long,
    val backgroundMaintenanceAllowed: Boolean,
    val rootHostsCheckMs: Long,
)

/**
 * The power modes' single source of truth: what each [PowerMode] asks a running
 * tunnel and the optional background jobs to do, given the device's power state.
 *
 * ## Why a pure function
 *
 * Battery state changes without the app doing anything, so the service has to
 * re-evaluate the policy on every tick and on every screen/charger broadcast, and
 * the settings screen has to explain it. Keeping the whole table in one pure
 * function means the numbers the service runs with and the numbers the tests pin
 * are the same numbers. Nothing here reads a clock, a `Context` or a
 * `SharedPreferences`, so every combination of mode, screen, charger and tunnel
 * state is reachable from a plain JVM test — which is the only way the screen-off
 * and charging rows get exercised at all without a device.
 *
 * ## The ladder
 *
 * The values are chosen against the cadences the app already used with no power
 * mode at all: rate sampling every 500 ms, the kernel's 20 ms poll timeout, the
 * proxy loops' 200 ms sleep, the hosts check every 5 s, and a default stats
 * report every 5 s. Those are the **SMART foreground** row.
 *
 * | row | ui | stats | proxy poll | rust wait | hosts check | background |
 * |---|---|---|---|---|---|---|
 * | PERFORMANCE, any state | 250 ms | 1 s | 100 ms | 10 ms | 3 s | allowed |
 * | SMART, screen on or charging | 500 ms | 5 s | 200 ms | 20 ms | 5 s | allowed |
 * | SMART, screen off on battery | 2 s | 15 s | 500 ms | 50 ms | 15 s | deferred while running |
 * | SAVER, charging | 1 s | 5 s | 250 ms | 25 ms | 5 s | allowed |
 * | SAVER, screen on, on battery | 1 s | 10 s | 500 ms | 50 ms | 10 s | paused |
 * | SAVER, screen off, on battery | 3 s | 30 s | 1 s | 100 ms | 30 s | paused |
 *
 * Three rules order the table, and the tests assert each across every
 * combination rather than only on the rows above:
 *
 * 1. **PERFORMANCE is never slower than SMART, and SMART is never slower than
 *    SAVER**, for the same power state.
 * 2. **Turning the screen off never makes an interval shorter**, and
 *    **plugging in never makes an interval longer**.
 * 3. **Charging always allows optional background work**; SAVER on battery
 *    never does.
 *
 * ## What "charging" means for SMART
 *
 * SMART treats a charger as a reason to stop throttling: with the screen off but
 * the cable in, it keeps the foreground cadence and allows background work. The
 * battery is no longer the constraint, and an overnight charge is exactly when
 * deferred rule refreshes and optimisation passes are free to run. SAVER still
 * keeps a slower rhythm while charging — the user asked for the saving mode, and
 * the cable can be pulled at any moment — but it lifts the deepest restrictions
 * so a plugged-in phone is not stuck at the screen-off-on-battery row.
 *
 * ## Why `running` matters only for SMART's background gate
 *
 * SAVER is an explicit instruction to minimise background activity on battery,
 * so it pauses optional background work whether or not a tunnel is up. SMART is
 * adaptive, and what it protects is a tunnel that is actually costing battery:
 * deferring an update check while a screen-off tunnel runs on battery keeps the
 * radio idle for the session, while a phone with no tunnel up loses nothing by
 * letting the once-a-day check proceed. PERFORMANCE never defers anything.
 * Cadences are unaffected by `running` because a loop that is not running does
 * not sample at all.
 */
object PowerPolicy {

    // --- bounds ---------------------------------------------------------------
    //
    // Every profile value lies in the range below. They are public so callers
    // that combine a profile with another setting can clamp to the same limits
    // the tests hold the table to, and so a future edit that pushes a value out
    // of range fails a test rather than shipping an accidental hot loop.

    /** Fastest UI sampling any mode asks for (PERFORMANCE). */
    const val MIN_UI_SAMPLE_MS = 250L

    /** Slowest UI sampling any mode asks for (SAVER, screen off on battery). */
    const val MAX_UI_SAMPLE_MS = 5_000L

    /** Fastest full-stats report floor (PERFORMANCE). */
    const val MIN_STATS_SAMPLE_MS = 1_000L

    /** Slowest full-stats report floor (SAVER, screen off on battery). */
    const val MAX_STATS_SAMPLE_MS = 60_000L

    /** Shortest proxy loop sleep (PERFORMANCE). */
    const val MIN_PROXY_POLL_MS = 100L

    /** Longest proxy loop sleep (SAVER, screen off on battery). */
    const val MAX_PROXY_POLL_MS = 2_000L

    /** Shortest native wait budget (PERFORMANCE). */
    const val MIN_RUST_MAX_WAIT_MS = 5L

    /** Longest native wait budget (SAVER, screen off on battery). */
    const val MAX_RUST_MAX_WAIT_MS = 250L

    /** Shortest root hosts check interval (PERFORMANCE). */
    const val MIN_ROOT_HOSTS_CHECK_MS = 1_000L

    /** Longest root hosts check interval (SAVER, screen off on battery). */
    const val MAX_ROOT_HOSTS_CHECK_MS = 60_000L

    /** The user's "统计输出间隔" row is clamped to this range in `Prefs`. */
    const val MIN_USER_STATS_INTERVAL_SECONDS = 1
    const val MAX_USER_STATS_INTERVAL_SECONDS = 60

    // --- the table ------------------------------------------------------------

    /**
     * PERFORMANCE: faster than the app's historical cadence in every dimension,
     * at every screen and charging state. Roughly doubles the rate and proxy
     * polling frequency and halves the kernel's idle wait and hosts check.
     */
    private val PERFORMANCE_PROFILE = PowerProfile(
        uiSampleMs = 250L,
        statsSampleMs = 1_000L,
        proxyPollMs = 100L,
        rustMaxWaitMs = 10L,
        backgroundMaintenanceAllowed = true,
        rootHostsCheckMs = 3_000L,
    )

    /**
     * SMART foreground, and SMART with the charger in: the app's established
     * cadence. A phone that is being used, or is charging, behaves exactly as it
     * did before power modes existed.
     */
    private val SMART_FULL_PROFILE = PowerProfile(
        uiSampleMs = 500L,
        statsSampleMs = 5_000L,
        proxyPollMs = 200L,
        rustMaxWaitMs = 20L,
        backgroundMaintenanceAllowed = true,
        rootHostsCheckMs = 5_000L,
    )

    /**
     * SMART, screen off, on battery: 4x slower UI sampling, 3x slower stats and
     * hosts checks, 2.5x slower proxy polling, 2.5x longer kernel wait. Still
     * responsive enough that a download in progress keeps moving; the tunnel's
     * data path is not paused, only its housekeeping slows.
     *
     * `backgroundMaintenanceAllowed` here is the running-tunnel answer; [profile]
     * recomputes it from the full input so the idle case can differ.
     */
    private val SMART_BACKGROUND_PROFILE = PowerProfile(
        uiSampleMs = 2_000L,
        statsSampleMs = 15_000L,
        proxyPollMs = 500L,
        rustMaxWaitMs = 50L,
        backgroundMaintenanceAllowed = false,
        rootHostsCheckMs = 15_000L,
    )

    /**
     * SAVER while charging: still slower than SMART's foreground row, but off
     * the battery floor — UI sampling at 1 s, stats back to the default 5 s
     * report, and optional background work allowed again.
     */
    private val SAVER_CHARGING_PROFILE = PowerProfile(
        uiSampleMs = 1_000L,
        statsSampleMs = 5_000L,
        proxyPollMs = 250L,
        rustMaxWaitMs = 25L,
        backgroundMaintenanceAllowed = true,
        rootHostsCheckMs = 5_000L,
    )

    /**
     * SAVER, screen on, on battery: half the UI sampling rate of SMART, twice
     * the stats and hosts-check spacing, 2.5x the proxy sleep and kernel wait.
     */
    private val SAVER_SCREEN_ON_PROFILE = PowerProfile(
        uiSampleMs = 1_000L,
        statsSampleMs = 10_000L,
        proxyPollMs = 500L,
        rustMaxWaitMs = 50L,
        backgroundMaintenanceAllowed = false,
        rootHostsCheckMs = 10_000L,
    )

    /**
     * SAVER, screen off, on battery: the deepest row. UI sampling at 3 s, stats
     * every 30 s, proxy loops asleep for 1 s at a time, a 100 ms kernel wait and
     * a hosts check every 30 s. Every value stays inside the declared bounds —
     * nothing here stops the tunnel or stretches a wait without limit.
     */
    private val SAVER_SCREEN_OFF_PROFILE = PowerProfile(
        uiSampleMs = 3_000L,
        statsSampleMs = 30_000L,
        proxyPollMs = 1_000L,
        rustMaxWaitMs = 100L,
        backgroundMaintenanceAllowed = false,
        rootHostsCheckMs = 30_000L,
    )

    // --- public API -----------------------------------------------------------

    /**
     * The profile for [input]. Total: every combination of the four fields
     * returns a bounded profile, so callers never need to handle "no policy".
     */
    fun profile(input: PowerInput): PowerProfile {
        val cadence = when (input.mode) {
            // PERFORMANCE ignores the screen, the charger and the tunnel state.
            PowerMode.PERFORMANCE -> PERFORMANCE_PROFILE
            // SMART only throttles when neither a screen nor a charger is keeping
            // the device awake; either one restores the foreground row.
            PowerMode.SMART -> if (input.screenOn || input.charging) {
                SMART_FULL_PROFILE
            } else {
                SMART_BACKGROUND_PROFILE
            }
            // SAVER: a charger lifts the battery restrictions first, then the
            // screen selects between the two battery rows.
            PowerMode.SAVER -> when {
                input.charging -> SAVER_CHARGING_PROFILE
                input.screenOn -> SAVER_SCREEN_ON_PROFILE
                else -> SAVER_SCREEN_OFF_PROFILE
            }
        }
        // The gate is always derived from the full input, including `running`,
        // rather than trusted from the cadence row's default.
        return cadence.copy(backgroundMaintenanceAllowed = backgroundMaintenanceAllowed(input))
    }

    /**
     * [profile] taking the four fields directly, for call sites that already
     * hold them separately (the service's loops, a broadcast receiver).
     */
    fun profile(
        mode: PowerMode,
        screenOn: Boolean,
        charging: Boolean,
        running: Boolean,
    ): PowerProfile = profile(
        PowerInput(mode = mode, screenOn = screenOn, charging = charging, running = running),
    )

    /**
     * Whether optional background network work may start under [input].
     *
     * - **PERFORMANCE:** always.
     * - **SMART:** whenever the screen is on, the charger is in, or no tunnel is
     *   running. Only a running tunnel that is on battery with the screen off
     *   defers the work.
     * - **SAVER:** only while charging. On battery the automatic update check,
     *   rule refresh and daily optimisation pass are paused, whether or not a
     *   tunnel is up. User-initiated actions are not background maintenance and
     *   are never blocked by this gate.
     *
     * This is the same value [PowerProfile.backgroundMaintenanceAllowed] carries,
     * exposed separately for callers that only need the yes/no answer and have no
     * use for the cadence table.
     */
    fun backgroundMaintenanceAllowed(input: PowerInput): Boolean = when (input.mode) {
        PowerMode.PERFORMANCE -> true
        PowerMode.SMART -> input.screenOn || input.charging || !input.running
        PowerMode.SAVER -> input.charging
    }

    /**
     * The report cadence a loop should use, given the user's "统计输出间隔"
     * setting in seconds and the active [profile].
     *
     * The two settings answer different questions: the user says how often they
     * want to see the counters, the power mode says how often the app is willing
     * to wake for them. Taking the larger of the two means a user who asks for a
     * *slower* report than the profile's floor gets exactly what they asked for,
     * while a faster one cannot undercut the power mode. [userIntervalSeconds] is
     * clamped to 1–60 the same way `Prefs` clamps it, so a corrupt stored value
     * cannot produce a zero or negative delay.
     */
    fun effectiveStatsIntervalMs(userIntervalSeconds: Int, profile: PowerProfile): Long {
        val userMs = userIntervalSeconds.coerceIn(
            MIN_USER_STATS_INTERVAL_SECONDS,
            MAX_USER_STATS_INTERVAL_SECONDS,
        ) * 1_000L
        return maxOf(userMs, profile.statsSampleMs)
    }
}
