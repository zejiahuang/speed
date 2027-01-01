package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SceneAutomationTest {
    private val original = AutomationBaseline(PowerMode.SMART, false, true)
    private val all = AutomationRule.entries.toSet()

    @Test fun nothingHappensUntilARuleIsEnabled() {
        val conditions = AutomationConditions(charging = true, batteryPercent = 100, wifi = true, mobile = false)
        assertNull(SceneAutomationPolicy.decide(conditions, emptySet()))
        val state = AutomationState(enabled = emptySet())
        assertEquals(AutomationActionType.NONE, SceneAutomationReducer.reduce(state, conditions, original).action.type)
    }

    @Test fun priorityIsChargerThenLowBatteryThenWifiThenMobile() {
        val plugged = AutomationConditions(true, 5, true, true)
        assertEquals(AutomationRule.CHARGING, SceneAutomationPolicy.decide(plugged, all))
        assertEquals(SceneProfile.PERFORMANCE, AutomationRule.CHARGING.target)
        val low = plugged.copy(charging = false)
        assertEquals(AutomationRule.LOW_BATTERY, SceneAutomationPolicy.decide(low, all))
        assertEquals(SceneProfile.BATTERY, AutomationRule.LOW_BATTERY.target)
        val wifi = low.copy(batteryPercent = 80)
        assertEquals(AutomationRule.WIFI, SceneAutomationPolicy.decide(wifi, all))
        assertEquals(SceneProfile.BALANCED, AutomationRule.WIFI.target)
        val mobile = wifi.copy(wifi = false)
        assertEquals(AutomationRule.MOBILE, SceneAutomationPolicy.decide(mobile, all))
        assertEquals(SceneProfile.MOBILE, AutomationRule.MOBILE.target)
    }

    @Test fun lowBatteryBoundaryAndUnknownLevel() {
        val off = AutomationConditions(false, null, false, false)
        assertEquals(AutomationRule.LOW_BATTERY, SceneAutomationPolicy.decide(off.copy(batteryPercent = 20), all))
        assertNull(SceneAutomationPolicy.decide(off.copy(batteryPercent = 21), all))
        assertNull(SceneAutomationPolicy.decide(off.copy(batteryPercent = null), all))
        assertEquals(AutomationRule.LOW_BATTERY, SceneAutomationPolicy.decide(off.copy(batteryPercent = 90, systemPowerSave = true), all))
    }

    @Test fun capturesManualBaselineAppliesAndRestoresIt() {
        // All enabled rule conditions are false, so charging must restore the captured baseline.
        val off = AutomationConditions(false, 80, false, false)
        val on = off.copy(charging = true)
        val start = AutomationState(enabled = all)
        val applied = SceneAutomationReducer.reduce(start, on, original)
        assertEquals(AutomationActionType.APPLY, applied.action.type)
        assertEquals(SceneProfile.PERFORMANCE, applied.action.scene)
        assertEquals(original, applied.state.baseline)
        val restored = SceneAutomationReducer.reduce(applied.state, off, AutomationBaseline(PowerMode.PERFORMANCE, false, true))
        assertEquals(AutomationActionType.RESTORE, restored.action.type)
        assertEquals(original, restored.action.baseline)
        assertNull(restored.state.baseline)
        assertNull(restored.state.activeRule)
    }

    @Test fun repeatedEvaluationDoesNotReapplyOrOverwriteBaseline() {
        val on = AutomationConditions(true, 100, true, false)
        val first = SceneAutomationReducer.reduce(AutomationState(enabled = all), on, original)
        val second = SceneAutomationReducer.reduce(first.state, on, AutomationBaseline(PowerMode.PERFORMANCE, false, true))
        assertEquals(AutomationActionType.NONE, second.action.type)
        assertEquals(original, second.state.baseline)
    }

    @Test fun manualChoiceOverridesOnlyWhileConditionRemains() {
        val on = AutomationConditions(true, 100, true, false)
        val first = SceneAutomationReducer.reduce(AutomationState(enabled = all), on, original)
        val chosen = AutomationBaseline(PowerMode.SAVER, true, false)
        val overridden = SceneAutomationReducer.manualOverride(first.state, chosen)
        assertEquals(AutomationRule.CHARGING, overridden.overriddenRule)
        val held = SceneAutomationReducer.reduce(overridden, on, chosen)
        assertEquals(AutomationActionType.NONE, held.action.type)
        val off = on.copy(charging = false, wifi = false, mobile = false)
        val cleared = SceneAutomationReducer.reduce(held.state, off, chosen)
        assertEquals(AutomationActionType.NONE, cleared.action.type)
        assertNull(cleared.state.baseline)
        assertNull(cleared.state.overriddenRule)
    }

    @Test fun disablingRulesRestoresBaseline() {
        val on = AutomationConditions(true, 100, false, false)
        val first = SceneAutomationReducer.reduce(AutomationState(enabled = all), on, original)
        val disabled = first.state.copy(enabled = emptySet())
        val restored = SceneAutomationReducer.reduce(disabled, on, AutomationBaseline(PowerMode.PERFORMANCE, false, true))
        assertEquals(AutomationActionType.RESTORE, restored.action.type)
        assertEquals(original, restored.action.baseline)
    }
}
