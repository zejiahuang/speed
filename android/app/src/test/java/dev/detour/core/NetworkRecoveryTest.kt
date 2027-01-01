package dev.detour.core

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

    private fun mayRestart(
        phase: KernelState.Phase,
        mode: KernelState.Mode,
        enabled: Boolean,
        last: Long,
        now: Long,
    ) = NetworkRecoveryPolicy.mayRestart(phase, mode, enabled, last, now)
}
