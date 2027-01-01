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
    ): Boolean {
        if (!enabled || phase != KernelState.Phase.ON || mode != KernelState.Mode.VPN) return false
        if (lastRestartAtMillis <= 0L) return true
        return nowMillis - lastRestartAtMillis >= MIN_RESTART_INTERVAL_MS
    }
}
