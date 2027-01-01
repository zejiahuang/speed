package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SceneProfilesTest {
    @Test fun everySceneHasAUniqueStableId() {
        assertEquals(SceneProfile.entries.size, SceneProfile.entries.map { it.id }.toSet().size)
        assertEquals(SceneProfile.BALANCED, SceneProfile.fromId("balanced"))
        assertNull(SceneProfile.fromId("BALANCED"))
        assertNull(SceneProfile.fromId(null))
    }

    @Test fun balancedAndPerformanceRecoverButOfflineAndBatteryDoNot() {
        assertTrue(SceneProfile.BALANCED.autoRecoverNetwork)
        assertTrue(SceneProfile.PERFORMANCE.autoRecoverNetwork)
        assertFalse(SceneProfile.BATTERY.autoRecoverNetwork)
        assertFalse(SceneProfile.OFFLINE.autoRecoverNetwork)
    }

    @Test fun offlineSceneIsTheOnlyOneThatPinsOfflineRules() {
        assertEquals(listOf(SceneProfile.OFFLINE), SceneProfile.entries.filter { it.offlineRules })
    }

    @Test fun powerIntentMapsToExistingModes() {
        assertEquals(PowerMode.PERFORMANCE, SceneProfile.PERFORMANCE.powerMode)
        assertEquals(PowerMode.SAVER, SceneProfile.BATTERY.powerMode)
        assertEquals(PowerMode.SMART, SceneProfile.OFFLINE.powerMode)
    }
}
