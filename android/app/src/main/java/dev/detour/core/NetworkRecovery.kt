package dev.detour.core

/**
 * Pure decisions behind automatic VPN recovery after an underlying network
 * change. Android callbacks, debouncing and restart live in DetourVpnService.
 */
object NetworkRecoveryPolicy {
    /** Ignore callbacks from the network already present when we subscribed. */
    const val ARM_GRACE_MS = 1_500L

    /** Let Wi-Fi/mobile handover settle before rebuilding the tunnel. */
    const val SETTLE_MS = 1_200L

    /** Bound restart frequency even if a broken network keeps flapping. */
    const val MIN_RESTART_INTERVAL_MS = 5_000L

    /** Upper bound for exponential recovery backoff. */
    const val MAX_RESTART_INTERVAL_MS = 5 * 60_000L

    /** A quiet tunnel is considered stable and its recovery streak starts over. */
    const val STABLE_RESET_MS = 5 * 60_000L

    /**
     * Minimum gap before the next automatic restart. [previousRestarts] counts
     * automatic rebuilds already made in the current burst: 0 → 5 s, 1 → 10 s,
     * 2 → 20 s, … capped at five minutes.
     */
    fun restartIntervalMillis(previousRestarts: Int): Long {
        val shift = previousRestarts.coerceIn(0, 6)
        return minOf(MAX_RESTART_INTERVAL_MS, MIN_RESTART_INTERVAL_MS shl shift)
    }

    /** Increment a recovery burst, or begin a new one after a stable period. */
    fun nextStreak(lastRestartAtMillis: Long, nowMillis: Long, previousRestarts: Int): Int {
        if (lastRestartAtMillis <= 0L || nowMillis - lastRestartAtMillis >= STABLE_RESET_MS) return 1
        return previousRestarts.coerceAtLeast(0) + 1
    }

    /** A VPN's own network is never an upstream recovery target. */
    fun isUnderlyingInternet(isVpn: Boolean, hasInternet: Boolean): Boolean =
        hasInternet && !isVpn

    /**
     * Only an already connected VPN is rebuilt, never a stopped tunnel, a
     * failed start, or proxy mode. The first recovery is always allowed; later
     * ones are rate limited using a monotonic clock.
     */
    fun mayRestart(
        phase: KernelState.Phase,
        mode: KernelState.Mode,
        enabled: Boolean,
        lastRestartAtMillis: Long,
        nowMillis: Long,
        consecutiveRestarts: Int = 0,
    ): Boolean {
        if (!enabled || phase != KernelState.Phase.ON || mode != KernelState.Mode.VPN) return false
        if (lastRestartAtMillis <= 0L) return true
        return nowMillis - lastRestartAtMillis >= restartIntervalMillis(consecutiveRestarts)
    }
}
