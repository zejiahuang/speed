package dev.detour.core

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pins the power-mode table and the storage contract around it.
 *
 * The policy is a pure function of four booleans and an enum, so the tests walk
 * every combination rather than sampling a few rows: a mode that accidentally
 * reacts to the charger when it should not, or a screen-off row that is faster
 * than its screen-on row, shows up as a failing combination even if the
 * hand-written examples still pass. Exact rows are asserted first so a change
 * to any number is a deliberate edit to the table here, then the ordering rules
 * from [PowerPolicy] are checked across all 24 states.
 *
 * [PowerStore] is exercised against an in-memory [SharedPreferences] whose
 * `getString` casts like the real implementation, so the wrong-type fallback is
 * tested through the same `ClassCastException` path the service would hit.
 */
class PowerPolicyTest {

    // --- mode identity and resources -----------------------------------------

    @Test
    fun `mode ids are the stable lowercase strings that get persisted`() {
        assertEquals(listOf("performance", "smart", "saver"), PowerMode.entries.map { it.id })
        assertEquals("performance", PowerMode.PERFORMANCE.id)
        assertEquals("smart", PowerMode.SMART.id)
        assertEquals("saver", PowerMode.SAVER.id)
        // Storage sees the id, never the enum constant name; the two differ.
        PowerMode.entries.forEach { mode ->
            assertTrue("${mode.name} id must not be its enum name", mode.name != mode.id)
        }
        assertEquals(3, PowerMode.entries.map { it.id }.toSet().size)
    }

    @Test
    fun `every mode id round trips through fromId`() {
        PowerMode.entries.forEach { mode ->
            assertEquals(mode, PowerMode.fromId(mode.id))
        }
    }

    @Test
    fun `the default mode is smart`() {
        assertEquals(PowerMode.SMART, PowerMode.DEFAULT)
        assertEquals(PowerMode.SMART, PowerMode.fromId(null))
        assertEquals(PowerMode.SMART, PowerMode.fromId(PowerMode.DEFAULT.id))
    }

    @Test
    fun `unknown or differently spelled stored ids fall back to the default`() {
        val unknown = listOf(
            "", " ", "turbo", "power", "auto", "default", "off", "0", "2",
            "SMART", "Smart", "PERFORMANCE", "Performance", "SAVER", "Saver",
            "performance ", " performance", "smart\n", "saver\t", "smart-mode", "smart_mode",
            "performance2", "saver_plus", "balanced", "省电",
        )
        unknown.forEach { id ->
            assertEquals(
                "stored id '$id' should read as the default",
                PowerMode.DEFAULT,
                PowerMode.fromId(id),
            )
        }
    }

    @Test
    fun `every mode has its own title summary and battery note resources`() {
        PowerMode.entries.forEach { mode ->
            assertTrue("${mode.id} title resource", mode.titleRes != 0)
            assertTrue("${mode.id} summary resource", mode.summaryRes != 0)
            assertTrue("${mode.id} battery note resource", mode.batteryNoteRes != 0)
        }
        assertEquals(3, PowerMode.entries.map { it.titleRes }.toSet().size)
        assertEquals(3, PowerMode.entries.map { it.summaryRes }.toSet().size)
        assertEquals(3, PowerMode.entries.map { it.batteryNoteRes }.toSet().size)
        // All nine ids are distinct across categories too, so no mode can
        // accidentally show another mode's title, summary or note.
        val all = PowerMode.entries.flatMap { listOf(it.titleRes, it.summaryRes, it.batteryNoteRes) }
        assertEquals(9, all.toSet().size)
    }

    // --- exact rows of the table ----------------------------------------------

    @Test
    fun `performance keeps the fastest cadence in every power state`() {
        for (screenOn in listOf(true, false)) {
            for (charging in listOf(true, false)) {
                for (running in listOf(true, false)) {
                    val input = PowerInput(PowerMode.PERFORMANCE, screenOn, charging, running)
                    assertEquals(
                        "PERFORMANCE screenOn=$screenOn charging=$charging running=$running",
                        PERFORMANCE_EXPECTED,
                        PowerPolicy.profile(input),
                    )
                }
            }
        }
    }

    @Test
    fun `smart keeps the established foreground cadence while the screen is on or charging`() {
        var states = 0
        for (screenOn in listOf(true, false)) {
            for (charging in listOf(true, false)) {
                if (!screenOn && !charging) continue
                for (running in listOf(true, false)) {
                    val input = PowerInput(PowerMode.SMART, screenOn, charging, running)
                    assertEquals(
                        "SMART screenOn=$screenOn charging=$charging running=$running",
                        SMART_FOREGROUND_EXPECTED,
                        PowerPolicy.profile(input),
                    )
                    states++
                }
            }
        }
        // Screen on unplugged (x2 running), screen on charging (x2), screen off charging (x2).
        assertEquals(6, states)
    }

    @Test
    fun `smart slows down when the screen is off on battery whether or not a tunnel is running`() {
        assertEquals(
            "running tunnel on battery with screen off defers optional background work",
            SMART_BACKGROUND_DEFERRED,
            policy(PowerMode.SMART, screenOn = false, charging = false, running = true),
        )
        assertEquals(
            "no tunnel running: same cadence, but optional background work is not deferred",
            SMART_BACKGROUND_IDLE,
            policy(PowerMode.SMART, screenOn = false, charging = false, running = false),
        )
        // The two background rows differ only in the maintenance gate.
        assertEquals(
            SMART_BACKGROUND_DEFERRED.copy(backgroundMaintenanceAllowed = true),
            SMART_BACKGROUND_IDLE,
        )
    }

    @Test
    fun `smart defers optional background work only for a running tunnel on battery with the screen off`() {
        // screenOn, charging, running -> allowed
        val expected = mapOf(
            Triple(true, false, true) to true,
            Triple(true, false, false) to true,
            Triple(true, true, true) to true,
            Triple(true, true, false) to true,
            Triple(false, true, true) to true,
            Triple(false, true, false) to true,
            Triple(false, false, false) to true,
            Triple(false, false, true) to false,
        )
        expected.forEach { (state, allowed) ->
            val (screenOn, charging, running) = state
            val input = PowerInput(PowerMode.SMART, screenOn, charging, running)
            val label = "SMART screenOn=$screenOn charging=$charging running=$running"
            assertEquals("$label gate", allowed, PowerPolicy.backgroundMaintenanceAllowed(input))
            assertEquals("$label profile gate", allowed, PowerPolicy.profile(input).backgroundMaintenanceAllowed)
        }
        assertEquals(8, expected.size)
    }

    @Test
    fun `saver charging uses the charger cadence and allows background work`() {
        for (screenOn in listOf(true, false)) {
            for (running in listOf(true, false)) {
                val input = PowerInput(PowerMode.SAVER, screenOn, charging = true, running = running)
                val label = "SAVER charging screenOn=$screenOn running=$running"
                assertEquals(label, SAVER_CHARGING_EXPECTED, PowerPolicy.profile(input))
                assertTrue("$label gate", PowerPolicy.backgroundMaintenanceAllowed(input))
            }
        }
    }

    @Test
    fun `saver on battery pauses optional background work in every screen and tunnel state`() {
        for (screenOn in listOf(true, false)) {
            for (running in listOf(true, false)) {
                val input = PowerInput(PowerMode.SAVER, screenOn, charging = false, running = running)
                val label = "SAVER battery screenOn=$screenOn running=$running"
                assertFalse("$label gate", PowerPolicy.backgroundMaintenanceAllowed(input))
                assertFalse("$label profile gate", PowerPolicy.profile(input).backgroundMaintenanceAllowed)
            }
        }
    }

    @Test
    fun `saver on battery is slower with the screen off than with it on`() {
        for (running in listOf(true, false)) {
            assertEquals(
                "SAVER battery screen on running=$running",
                SAVER_BATTERY_ON_EXPECTED,
                policy(PowerMode.SAVER, screenOn = true, charging = false, running = running),
            )
            assertEquals(
                "SAVER battery screen off running=$running",
                SAVER_BATTERY_OFF_EXPECTED,
                policy(PowerMode.SAVER, screenOn = false, charging = false, running = running),
            )
        }
        assertTrue(SAVER_BATTERY_OFF_EXPECTED.uiSampleMs > SAVER_BATTERY_ON_EXPECTED.uiSampleMs)
        assertTrue(SAVER_BATTERY_OFF_EXPECTED.statsSampleMs > SAVER_BATTERY_ON_EXPECTED.statsSampleMs)
        assertTrue(SAVER_BATTERY_OFF_EXPECTED.proxyPollMs > SAVER_BATTERY_ON_EXPECTED.proxyPollMs)
        assertTrue(SAVER_BATTERY_OFF_EXPECTED.rustMaxWaitMs > SAVER_BATTERY_ON_EXPECTED.rustMaxWaitMs)
        assertTrue(SAVER_BATTERY_OFF_EXPECTED.rootHostsCheckMs > SAVER_BATTERY_ON_EXPECTED.rootHostsCheckMs)
    }

    // --- ordering rules across every combination ------------------------------

    @Test
    fun `performance is never slower than smart and smart is never slower than saver`() {
        for (screenOn in listOf(true, false)) {
            for (charging in listOf(true, false)) {
                for (running in listOf(true, false)) {
                    val label = "screenOn=$screenOn charging=$charging running=$running"
                    val performance = policy(PowerMode.PERFORMANCE, screenOn, charging, running)
                    val smart = policy(PowerMode.SMART, screenOn, charging, running)
                    val saver = policy(PowerMode.SAVER, screenOn, charging, running)
                    assertAtLeastAsFast("PERFORMANCE vs SMART $label", performance, smart)
                    assertAtLeastAsFast("SMART vs SAVER $label", smart, saver)
                    // Background work: whatever SMART defers or SAVER pauses,
                    // PERFORMANCE still allows.
                    if (!smart.backgroundMaintenanceAllowed) {
                        assertTrue("PERFORMANCE must allow what SMART defers: $label", performance.backgroundMaintenanceAllowed)
                    }
                    if (!saver.backgroundMaintenanceAllowed) {
                        assertTrue("PERFORMANCE must allow what SAVER pauses: $label", performance.backgroundMaintenanceAllowed)
                    }
                }
            }
        }
    }

    @Test
    fun `each mode is measurably faster than the next on ui sampling and proxy polling`() {
        for (screenOn in listOf(true, false)) {
            for (charging in listOf(true, false)) {
                for (running in listOf(true, false)) {
                    val label = "screenOn=$screenOn charging=$charging running=$running"
                    val performance = policy(PowerMode.PERFORMANCE, screenOn, charging, running)
                    val smart = policy(PowerMode.SMART, screenOn, charging, running)
                    val saver = policy(PowerMode.SAVER, screenOn, charging, running)
                    assertTrue("PERFORMANCE ui < SMART ui: $label", performance.uiSampleMs < smart.uiSampleMs)
                    assertTrue("SMART ui < SAVER ui: $label", smart.uiSampleMs < saver.uiSampleMs)
                    assertTrue("PERFORMANCE proxy < SMART proxy: $label", performance.proxyPollMs < smart.proxyPollMs)
                    assertTrue("SMART proxy < SAVER proxy: $label", smart.proxyPollMs < saver.proxyPollMs)
                    // Kernel wait and hosts check are also strictly ordered between
                    // PERFORMANCE and SMART; stats and hosts may tie only where
                    // SAVER while charging keeps the foreground floor.
                    assertTrue("PERFORMANCE rust < SMART rust: $label", performance.rustMaxWaitMs < smart.rustMaxWaitMs)
                    assertTrue("PERFORMANCE hosts < SMART hosts: $label", performance.rootHostsCheckMs < smart.rootHostsCheckMs)
                    assertTrue("PERFORMANCE stats < SMART stats: $label", performance.statsSampleMs < smart.statsSampleMs)
                    assertTrue("SMART rust < SAVER rust: $label", smart.rustMaxWaitMs < saver.rustMaxWaitMs)
                }
            }
        }
    }

    @Test
    fun `turning the screen off never speeds any interval up`() {
        for (mode in PowerMode.entries) {
            for (charging in listOf(true, false)) {
                for (running in listOf(true, false)) {
                    val label = "${mode.id} charging=$charging running=$running"
                    val on = policy(mode, screenOn = true, charging = charging, running = running)
                    val off = policy(mode, screenOn = false, charging = charging, running = running)
                    assertTrue("$label uiSampleMs", off.uiSampleMs >= on.uiSampleMs)
                    assertTrue("$label statsSampleMs", off.statsSampleMs >= on.statsSampleMs)
                    assertTrue("$label proxyPollMs", off.proxyPollMs >= on.proxyPollMs)
                    assertTrue("$label rustMaxWaitMs", off.rustMaxWaitMs >= on.rustMaxWaitMs)
                    assertTrue("$label rootHostsCheckMs", off.rootHostsCheckMs >= on.rootHostsCheckMs)
                    // PERFORMANCE ignores the screen entirely; every other mode
                    // must actually slow at least one interval when the screen
                    // goes off on battery.
                    if (mode != PowerMode.PERFORMANCE && !charging) {
                        assertTrue("$label must slow down on battery", off != on)
                    }
                }
            }
        }
    }

    @Test
    fun `plugging in the charger never slows any interval down`() {
        for (mode in PowerMode.entries) {
            for (screenOn in listOf(true, false)) {
                for (running in listOf(true, false)) {
                    val label = "${mode.id} screenOn=$screenOn running=$running"
                    val battery = policy(mode, screenOn = screenOn, charging = false, running = running)
                    val charging = policy(mode, screenOn = screenOn, charging = true, running = running)
                    assertTrue("$label uiSampleMs", charging.uiSampleMs <= battery.uiSampleMs)
                    assertTrue("$label statsSampleMs", charging.statsSampleMs <= battery.statsSampleMs)
                    assertTrue("$label proxyPollMs", charging.proxyPollMs <= battery.proxyPollMs)
                    assertTrue("$label rustMaxWaitMs", charging.rustMaxWaitMs <= battery.rustMaxWaitMs)
                    assertTrue("$label rootHostsCheckMs", charging.rootHostsCheckMs <= battery.rootHostsCheckMs)
                }
            }
        }
    }

    @Test
    fun `charging always allows optional background work in every mode`() {
        for (mode in PowerMode.entries) {
            for (screenOn in listOf(true, false)) {
                for (running in listOf(true, false)) {
                    val input = PowerInput(mode, screenOn, charging = true, running = running)
                    val label = "${mode.id} screenOn=$screenOn running=$running"
                    assertTrue("$label gate", PowerPolicy.backgroundMaintenanceAllowed(input))
                    assertTrue("$label profile gate", PowerPolicy.profile(input).backgroundMaintenanceAllowed)
                }
            }
        }
    }

    @Test
    fun `performance never defers optional background work`() {
        for (screenOn in listOf(true, false)) {
            for (charging in listOf(true, false)) {
                for (running in listOf(true, false)) {
                    val input = PowerInput(PowerMode.PERFORMANCE, screenOn, charging, running)
                    val label = "PERFORMANCE screenOn=$screenOn charging=$charging running=$running"
                    assertTrue("$label gate", PowerPolicy.backgroundMaintenanceAllowed(input))
                    assertTrue("$label profile gate", PowerPolicy.profile(input).backgroundMaintenanceAllowed)
                }
            }
        }
    }

    @Test
    fun `every profile in every state stays inside the declared bounds`() {
        assertTrue(PowerPolicy.MIN_UI_SAMPLE_MS <= PowerPolicy.MAX_UI_SAMPLE_MS)
        assertTrue(PowerPolicy.MIN_STATS_SAMPLE_MS <= PowerPolicy.MAX_STATS_SAMPLE_MS)
        assertTrue(PowerPolicy.MIN_PROXY_POLL_MS <= PowerPolicy.MAX_PROXY_POLL_MS)
        assertTrue(PowerPolicy.MIN_RUST_MAX_WAIT_MS <= PowerPolicy.MAX_RUST_MAX_WAIT_MS)
        assertTrue(PowerPolicy.MIN_ROOT_HOSTS_CHECK_MS <= PowerPolicy.MAX_ROOT_HOSTS_CHECK_MS)

        for (mode in PowerMode.entries) {
            for (screenOn in listOf(true, false)) {
                for (charging in listOf(true, false)) {
                    for (running in listOf(true, false)) {
                        val profile = policy(mode, screenOn, charging, running)
                        val label = "${mode.id} screenOn=$screenOn charging=$charging running=$running"
                        assertTrue(
                            "$label uiSampleMs=${profile.uiSampleMs}",
                            profile.uiSampleMs in PowerPolicy.MIN_UI_SAMPLE_MS..PowerPolicy.MAX_UI_SAMPLE_MS,
                        )
                        assertTrue(
                            "$label statsSampleMs=${profile.statsSampleMs}",
                            profile.statsSampleMs in PowerPolicy.MIN_STATS_SAMPLE_MS..PowerPolicy.MAX_STATS_SAMPLE_MS,
                        )
                        assertTrue(
                            "$label proxyPollMs=${profile.proxyPollMs}",
                            profile.proxyPollMs in PowerPolicy.MIN_PROXY_POLL_MS..PowerPolicy.MAX_PROXY_POLL_MS,
                        )
                        assertTrue(
                            "$label rustMaxWaitMs=${profile.rustMaxWaitMs}",
                            profile.rustMaxWaitMs in PowerPolicy.MIN_RUST_MAX_WAIT_MS..PowerPolicy.MAX_RUST_MAX_WAIT_MS,
                        )
                        assertTrue(
                            "$label rootHostsCheckMs=${profile.rootHostsCheckMs}",
                            profile.rootHostsCheckMs in PowerPolicy.MIN_ROOT_HOSTS_CHECK_MS..PowerPolicy.MAX_ROOT_HOSTS_CHECK_MS,
                        )
                    }
                }
            }
        }
    }

    // --- inputs, overloads and the stats setting ------------------------------

    @Test
    fun `a bare input describes a foreground app on smart with no tunnel running`() {
        val input = PowerInput()
        assertEquals(PowerMode.SMART, input.mode)
        assertTrue(input.screenOn)
        assertFalse(input.charging)
        assertFalse(input.running)
        assertEquals(
            policy(PowerMode.SMART, screenOn = true, charging = false, running = false),
            PowerPolicy.profile(input),
        )
    }

    @Test
    fun `the four argument overload agrees with the input data class in every state`() {
        for (mode in PowerMode.entries) {
            for (screenOn in listOf(true, false)) {
                for (charging in listOf(true, false)) {
                    for (running in listOf(true, false)) {
                        assertEquals(
                            "${mode.id} screenOn=$screenOn charging=$charging running=$running",
                            PowerPolicy.profile(PowerInput(mode, screenOn, charging, running)),
                            PowerPolicy.profile(mode, screenOn, charging, running),
                        )
                    }
                }
            }
        }
    }

    @Test
    fun `the stats report never outruns the profile but a slower user setting is honoured`() {
        val performance = policy(PowerMode.PERFORMANCE)
        val smartForeground = policy(PowerMode.SMART, screenOn = true, charging = false)
        val smartBackground = policy(PowerMode.SMART, screenOn = false, charging = false, running = true)
        val saverBackground = policy(PowerMode.SAVER, screenOn = false, charging = false, running = true)

        assertEquals(1_000L, performance.statsSampleMs)
        assertEquals(5_000L, smartForeground.statsSampleMs)
        assertEquals(15_000L, smartBackground.statsSampleMs)
        assertEquals(30_000L, saverBackground.statsSampleMs)

        // User asks for the fastest report the setting allows: the profile floor wins.
        assertEquals(1_000L, PowerPolicy.effectiveStatsIntervalMs(1, performance))
        assertEquals(5_000L, PowerPolicy.effectiveStatsIntervalMs(1, smartForeground))
        assertEquals(15_000L, PowerPolicy.effectiveStatsIntervalMs(1, smartBackground))
        assertEquals(30_000L, PowerPolicy.effectiveStatsIntervalMs(1, saverBackground))

        // User asks for a slower report than the floor: the user wins.
        assertEquals(10_000L, PowerPolicy.effectiveStatsIntervalMs(10, performance))
        assertEquals(12_000L, PowerPolicy.effectiveStatsIntervalMs(12, smartForeground))
        assertEquals(20_000L, PowerPolicy.effectiveStatsIntervalMs(20, smartBackground))
        assertEquals(45_000L, PowerPolicy.effectiveStatsIntervalMs(45, saverBackground))

        // Exactly at the floor: unchanged.
        assertEquals(1_000L, PowerPolicy.effectiveStatsIntervalMs(1, performance))
        assertEquals(5_000L, PowerPolicy.effectiveStatsIntervalMs(5, smartForeground))
        assertEquals(15_000L, PowerPolicy.effectiveStatsIntervalMs(15, smartBackground))
        assertEquals(30_000L, PowerPolicy.effectiveStatsIntervalMs(30, saverBackground))
    }

    @Test
    fun `the user stats setting is clamped to one through sixty seconds`() {
        val performance = policy(PowerMode.PERFORMANCE)
        val smartForeground = policy(PowerMode.SMART)
        val saverBackground = policy(PowerMode.SAVER, screenOn = false, charging = false, running = true)

        // Below the range behaves as 1 second, so the profile floor still applies.
        assertEquals(5_000L, PowerPolicy.effectiveStatsIntervalMs(0, smartForeground))
        assertEquals(5_000L, PowerPolicy.effectiveStatsIntervalMs(-30, smartForeground))
        assertEquals(30_000L, PowerPolicy.effectiveStatsIntervalMs(0, saverBackground))
        assertEquals(1_000L, PowerPolicy.effectiveStatsIntervalMs(Int.MIN_VALUE, performance))

        // Above the range behaves as 60 seconds.
        assertEquals(60_000L, PowerPolicy.effectiveStatsIntervalMs(61, smartForeground))
        assertEquals(60_000L, PowerPolicy.effectiveStatsIntervalMs(999, saverBackground))
        assertEquals(60_000L, PowerPolicy.effectiveStatsIntervalMs(Int.MAX_VALUE, performance))
        assertEquals(60_000L, PowerPolicy.effectiveStatsIntervalMs(60, performance))
    }

    // --- PowerStore -----------------------------------------------------------

    @Test
    fun `a fresh store reads as smart without writing anything`() {
        val store = PowerFakeSharedPreferences()
        assertEquals(PowerMode.SMART, PowerStore.read(store))
        assertFalse(store.contains(PowerStore.KEY))
        assertEquals(0, store.applyCalls)
        assertEquals(0, store.commitCalls)
    }

    @Test
    fun `every mode round trips through the power mode key using apply`() {
        assertEquals("power_mode", PowerStore.KEY)
        for (mode in PowerMode.entries) {
            val store = PowerFakeSharedPreferences()
            PowerStore.write(store, mode)
            assertEquals(mode.id, store.getString(PowerStore.KEY, null))
            assertEquals(mode, PowerStore.read(store))
            assertEquals(1, store.applyCalls)
            assertEquals(0, store.commitCalls)
        }
    }

    @Test
    fun `only stable mode ids are ever written`() {
        val allowed = setOf("performance", "smart", "saver")
        for (mode in PowerMode.entries) {
            val store = PowerFakeSharedPreferences()
            PowerStore.write(store, mode)
            val stored = store.getString(PowerStore.KEY, null)
            assertTrue("stored '$stored' for ${mode.name}", stored != null && stored in allowed)
            assertEquals(mode.id, stored)
        }
    }

    @Test
    fun `writing a second mode replaces the first under the same key`() {
        val store = PowerFakeSharedPreferences()
        PowerStore.write(store, PowerMode.SAVER)
        PowerStore.write(store, PowerMode.PERFORMANCE)
        assertEquals("performance", store.getString(PowerStore.KEY, null))
        assertEquals(PowerMode.PERFORMANCE, PowerStore.read(store))
        assertEquals(1, store.values.size)
        assertEquals(2, store.applyCalls)
        assertEquals(0, store.commitCalls)
    }

    @Test
    fun `unknown stored ids are read as smart without being rewritten`() {
        val unknown = listOf("turbo", "", " ", "SMART", "Smart", "Performance", "SAVER", "saver ", "power", "off")
        for (id in unknown) {
            val store = PowerFakeSharedPreferences(mapOf(PowerStore.KEY to id))
            assertEquals("stored '$id'", PowerMode.SMART, PowerStore.read(store))
            assertEquals("a read must not rewrite storage", id, store.getString(PowerStore.KEY, null))
            assertEquals("a read must not apply", 0, store.applyCalls)
            assertEquals("a read must not commit", 0, store.commitCalls)
        }
    }

    @Test
    fun `a wrongly typed stored value is read as smart instead of throwing`() {
        // The fake's getString casts like the real SharedPreferences, so this
        // reaches PowerStore.read as a ClassCastException.
        val store = PowerFakeSharedPreferences(mapOf(PowerStore.KEY to 42))
        assertEquals(PowerMode.SMART, PowerStore.read(store))
        assertEquals(0, store.applyCalls)
        assertEquals(0, store.commitCalls)
    }

    @Test
    fun `a later write repairs an unknown stored id`() {
        val store = PowerFakeSharedPreferences(mapOf(PowerStore.KEY to "turbo"))
        assertEquals(PowerMode.SMART, PowerStore.read(store))
        PowerStore.write(store, PowerMode.SAVER)
        assertEquals("saver", store.getString(PowerStore.KEY, null))
        assertEquals(PowerMode.SAVER, PowerStore.read(store))
    }

    @Test
    fun `other preferences in the same store are left alone`() {
        val store = PowerFakeSharedPreferences(mapOf("stats_interval" to 5, "mode" to "smart"))
        PowerStore.write(store, PowerMode.PERFORMANCE)
        assertEquals(PowerMode.PERFORMANCE, PowerStore.read(store))
        assertEquals(5, store.getInt("stats_interval", 0))
        assertEquals("smart", store.getString("mode", null))
        assertEquals(3, store.values.size)
    }

    // --- helpers --------------------------------------------------------------

    private fun policy(
        mode: PowerMode,
        screenOn: Boolean = true,
        charging: Boolean = false,
        running: Boolean = true,
    ): PowerProfile = PowerPolicy.profile(mode, screenOn, charging, running)

    /** Asserts every cadence interval of [faster] is no longer than [slower]'s. */
    private fun assertAtLeastAsFast(label: String, faster: PowerProfile, slower: PowerProfile) {
        assertTrue("$label uiSampleMs ${faster.uiSampleMs} vs ${slower.uiSampleMs}", faster.uiSampleMs <= slower.uiSampleMs)
        assertTrue("$label statsSampleMs ${faster.statsSampleMs} vs ${slower.statsSampleMs}", faster.statsSampleMs <= slower.statsSampleMs)
        assertTrue("$label proxyPollMs ${faster.proxyPollMs} vs ${slower.proxyPollMs}", faster.proxyPollMs <= slower.proxyPollMs)
        assertTrue("$label rustMaxWaitMs ${faster.rustMaxWaitMs} vs ${slower.rustMaxWaitMs}", faster.rustMaxWaitMs <= slower.rustMaxWaitMs)
        assertTrue("$label rootHostsCheckMs ${faster.rootHostsCheckMs} vs ${slower.rootHostsCheckMs}", faster.rootHostsCheckMs <= slower.rootHostsCheckMs)
    }

    private companion object {
        // Expected rows written out as literals, not derived from PowerPolicy's
        // constants, so editing a number in the policy is caught here.

        /**
         * PERFORMANCE, any state: twice the historical sampling rate, half the
         * kernel wait and hosts-check spacing, double the proxy poll rate.
         */
        val PERFORMANCE_EXPECTED = PowerProfile(
            uiSampleMs = 250L,
            statsSampleMs = 1_000L,
            proxyPollMs = 100L,
            rustMaxWaitMs = 10L,
            backgroundMaintenanceAllowed = true,
            rootHostsCheckMs = 3_000L,
        )

        /**
         * SMART with the screen on or charging: the app's established cadence —
         * the old RATE_SAMPLE_INTERVAL_MS (500), the kernel poll timeout (20),
         * PROXY_POLL_INTERVAL_MS (200), HOSTS_CHECK_INTERVAL_MS (5 s), and the
         * default stats report interval (5 s).
         */
        val SMART_FOREGROUND_EXPECTED = PowerProfile(
            uiSampleMs = 500L,
            statsSampleMs = 5_000L,
            proxyPollMs = 200L,
            rustMaxWaitMs = 20L,
            backgroundMaintenanceAllowed = true,
            rootHostsCheckMs = 5_000L,
        )

        /** SMART, screen off, on battery, tunnel running: slower, background deferred. */
        val SMART_BACKGROUND_DEFERRED = PowerProfile(
            uiSampleMs = 2_000L,
            statsSampleMs = 15_000L,
            proxyPollMs = 500L,
            rustMaxWaitMs = 50L,
            backgroundMaintenanceAllowed = false,
            rootHostsCheckMs = 15_000L,
        )

        /** SMART, screen off, on battery, no tunnel running: same cadence, background allowed. */
        val SMART_BACKGROUND_IDLE = PowerProfile(
            uiSampleMs = 2_000L,
            statsSampleMs = 15_000L,
            proxyPollMs = 500L,
            rustMaxWaitMs = 50L,
            backgroundMaintenanceAllowed = true,
            rootHostsCheckMs = 15_000L,
        )

        /** SAVER while charging: slower than SMART foreground, background allowed. */
        val SAVER_CHARGING_EXPECTED = PowerProfile(
            uiSampleMs = 1_000L,
            statsSampleMs = 5_000L,
            proxyPollMs = 250L,
            rustMaxWaitMs = 25L,
            backgroundMaintenanceAllowed = true,
            rootHostsCheckMs = 5_000L,
        )

        /** SAVER, screen on, on battery: background paused. */
        val SAVER_BATTERY_ON_EXPECTED = PowerProfile(
            uiSampleMs = 1_000L,
            statsSampleMs = 10_000L,
            proxyPollMs = 500L,
            rustMaxWaitMs = 50L,
            backgroundMaintenanceAllowed = false,
            rootHostsCheckMs = 10_000L,
        )

        /** SAVER, screen off, on battery: the deepest row, background paused. */
        val SAVER_BATTERY_OFF_EXPECTED = PowerProfile(
            uiSampleMs = 3_000L,
            statsSampleMs = 30_000L,
            proxyPollMs = 1_000L,
            rustMaxWaitMs = 100L,
            backgroundMaintenanceAllowed = false,
            rootHostsCheckMs = 30_000L,
        )
    }
}

/**
 * In-memory [SharedPreferences] that behaves like the real one where
 * [PowerStore] can observe it: [getString] casts the stored value (so a
 * wrong-typed entry throws `ClassCastException` as it does on a device), `apply`
 * and `commit` both reach the backing map, and the two are counted separately
 * so tests can pin that mode changes use asynchronous `apply`.
 *
 * File-private and named distinctly from the fake in `PrefsTest.kt`, which is
 * private to that file.
 */
private class PowerFakeSharedPreferences(
    initial: Map<String, Any> = emptyMap(),
) : SharedPreferences {

    val values: MutableMap<String, Any> = HashMap(initial)
    var applyCalls: Int = 0
    var commitCalls: Int = 0

    override fun getAll(): MutableMap<String, *> = HashMap(values)

    override fun getString(key: String, defValue: String?): String? =
        if (values.containsKey(key)) values[key] as String else defValue

    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String, defValues: Set<String>?): Set<String>? =
        if (values.containsKey(key)) values[key] as Set<String> else defValues

    override fun getInt(key: String, defValue: Int): Int = values[key] as? Int ?: defValue

    override fun getLong(key: String, defValue: Long): Long = values[key] as? Long ?: defValue

    override fun getFloat(key: String, defValue: Float): Float = values[key] as? Float ?: defValue

    override fun getBoolean(key: String, defValue: Boolean): Boolean = values[key] as? Boolean ?: defValue

    override fun contains(key: String): Boolean = values.containsKey(key)

    override fun edit(): SharedPreferences.Editor = PowerFakeEditor()

    override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener) = Unit

    override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener) = Unit

    private inner class PowerFakeEditor : SharedPreferences.Editor {
        private val pending = HashMap<String, Any>()
        private val removals = HashSet<String>()
        private var clearAll = false

        override fun putString(key: String, value: String?): SharedPreferences.Editor {
            if (value == null) removePending(key) else put(key, value)
            return this
        }

        override fun putStringSet(key: String, values: Set<String>?): SharedPreferences.Editor {
            if (values == null) removePending(key) else put(key, HashSet(values))
            return this
        }

        override fun putInt(key: String, value: Int): SharedPreferences.Editor = put(key, value)

        override fun putLong(key: String, value: Long): SharedPreferences.Editor = put(key, value)

        override fun putFloat(key: String, value: Float): SharedPreferences.Editor = put(key, value)

        override fun putBoolean(key: String, value: Boolean): SharedPreferences.Editor = put(key, value)

        private fun put(key: String, value: Any): SharedPreferences.Editor {
            pending[key] = value
            removals.remove(key)
            return this
        }

        private fun removePending(key: String) {
            pending.remove(key)
            removals.add(key)
        }

        override fun remove(key: String): SharedPreferences.Editor {
            removePending(key)
            return this
        }

        override fun clear(): SharedPreferences.Editor {
            pending.clear()
            removals.clear()
            clearAll = true
            return this
        }

        override fun commit(): Boolean {
            commitCalls++
            write()
            return true
        }

        override fun apply() {
            applyCalls++
            write()
        }

        private fun write() {
            if (clearAll) values.clear()
            for (key in removals) values.remove(key)
            values.putAll(pending)
            clearAll = false
            pending.clear()
            removals.clear()
        }
    }
}
