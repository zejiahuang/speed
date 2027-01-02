package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Test

class SystemVpnGuardTest {
    @Test fun anotherAppsAlwaysOnVpnIsNotProtectionForDetour() {
        assertEquals(
            SystemVpnPosture.NOT_ALWAYS_ON,
            SystemVpnGuard.classify("com.example.other", true, "dev.detour"),
        )
    }

    @Test fun unsetOrRestrictedSettingIsNotReportedAsProtected() {
        assertEquals(SystemVpnPosture.NOT_ALWAYS_ON, SystemVpnGuard.classify(null, false, "dev.detour"))
        assertEquals(SystemVpnPosture.NOT_ALWAYS_ON, SystemVpnGuard.classify("", true, "dev.detour"))
    }

    @Test fun alwaysOnWithoutLockdownLeavesTheReconnectGap() {
        assertEquals(
            SystemVpnPosture.ALWAYS_ON_WITHOUT_LOCKDOWN,
            SystemVpnGuard.classify("dev.detour", false, "dev.detour"),
        )
    }

    @Test fun ownAlwaysOnWithLockdownIsTheStrongestPlatformPosture() {
        assertEquals(
            SystemVpnPosture.LOCKED_DOWN,
            SystemVpnGuard.classify("dev.detour", true, "dev.detour"),
        )
    }
}
