package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkRecoveryTest {
    @Test fun vpnNetworkIsNeverAnUpstreamTarget() {
        assertFalse(NetworkRecoveryPolicy.isUnderlyingInternet(isVpn = true, hasInternet = true))
    }

    @Test fun onlyInternetCapablePhysicalOrMeteredNetworksQualify() {
        assertTrue(NetworkRecoveryPolicy.isUnderlyingInternet(isVpn = false, hasInternet = true))
        assertFalse(NetworkRecoveryPolicy.isUnderlyingInternet(isVpn = false, hasInternet = false))
    }

    @Test fun runningVpnWithConsentMayRecover() {
        assertTrue(mayRestart(KernelState.Phase.ON, KernelState.Mode.VPN, true, 0L, 10_000L))
    }

    @Test fun disabledStoppedFailedOrOtherModesNeverRestart() {
        assertFalse(mayRestart(KernelState.Phase.ON, KernelState.Mode.VPN, false, 0L, 10_000L))
        assertFalse(mayRestart(KernelState.Phase.OFF, KernelState.Mode.VPN, true, 0L, 10_000L))
        assertFalse(mayRestart(KernelState.Phase.ERROR, KernelState.Mode.VPN, true, 0L, 10_000L))
        assertFalse(mayRestart(KernelState.Phase.ON, KernelState.Mode.PROXY, true, 0L, 10_000L))
    }

    @Test fun flappingNetworksCannotRestartInATightLoop() {
        assertFalse(mayRestart(KernelState.Phase.ON, KernelState.Mode.VPN, true, 20_000L, 21_000L))
        assertTrue(mayRestart(KernelState.Phase.ON, KernelState.Mode.VPN, true, 20_000L, 25_000L))
    }

    @Test fun consecutiveRecoveriesBackOffExponentiallyAndCap() {
        // One rebuild already made: the next gap is 10 seconds.
        assertTrue(mayRestart(KernelState.Phase.ON, KernelState.Mode.VPN, true, 20_000L, 30_000L, 1))
        assertFalse(mayRestart(KernelState.Phase.ON, KernelState.Mode.VPN, true, 20_000L, 29_999L, 1))
        // Two rebuilds: 20 seconds; a third failure must wait for the full gap.
        assertFalse(mayRestart(KernelState.Phase.ON, KernelState.Mode.VPN, true, 20_000L, 39_999L, 2))
        assertTrue(mayRestart(KernelState.Phase.ON, KernelState.Mode.VPN, true, 20_000L, 40_000L, 2))
        assertEquals(300_000L, NetworkRecoveryPolicy.restartIntervalMillis(20))
    }

    @Test fun quietPeriodStartsANewRecoveryStreak() {
        assertEquals(4, NetworkRecoveryPolicy.nextStreak(10_000L, 15_000L, 3))
        assertEquals(1, NetworkRecoveryPolicy.nextStreak(10_000L, 310_000L, 3))
        assertEquals(1, NetworkRecoveryPolicy.nextStreak(0L, 10_000L, 8))
    }

    private fun mayRestart(
        phase: KernelState.Phase,
        mode: KernelState.Mode,
        enabled: Boolean,
        last: Long,
        now: Long,
        consecutiveRestarts: Int = 0,
    ) = NetworkRecoveryPolicy.mayRestart(phase, mode, enabled, last, now, consecutiveRestarts)
}
