package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SplitTunnelTest {
    private val own = "dev.detour"

    @Test
    fun offOnlyExcludesOwnPackage() {
        val routing = SplitTunnelPlan(SplitTunnelMode.OFF, setOf("com.example.browser")).routing(own)
        assertTrue(routing.allowed.isEmpty())
        assertEquals(listOf(own), routing.disallowed)
    }

    @Test
    fun excludeAddsSelectedAppsButNeverDuplicatesOwn() {
        val routing = SplitTunnelPlan(
            SplitTunnelMode.EXCLUDE,
            setOf("com.example.browser", own, " com.example.bank "),
        ).routing(own)
        assertTrue(routing.allowed.isEmpty())
        assertEquals(listOf(own, "com.example.bank", "com.example.browser"), routing.disallowed)
    }

    @Test
    fun includeUsesOnlyTheAllowListAndLeavesOwnOutOfBothLists() {
        val routing = SplitTunnelPlan(
            SplitTunnelMode.INCLUDE,
            setOf("com.example.browser", "com.example.chat", own),
        ).routing(own)
        assertEquals(listOf("com.example.browser", "com.example.chat"), routing.allowed)
        assertTrue(routing.disallowed.isEmpty())
    }

    @Test
    fun includeWithNothingSelectedFallsBackToNormalTunnel() {
        val routing = SplitTunnelPlan(SplitTunnelMode.INCLUDE, setOf(own)).routing(own)
        assertTrue(routing.allowed.isEmpty())
        assertEquals(listOf(own), routing.disallowed)
    }

    @Test
    fun staleSelectedPackageIsKeptForServiceToResolve() {
        val routing = SplitTunnelPlan(
            SplitTunnelMode.EXCLUDE,
            setOf("com.example.uninstalled"),
        ).routing(own)
        assertEquals(listOf(own, "com.example.uninstalled"), routing.disallowed)
    }
}
