package dev.detour.core

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The stop path's fail-open ordering.
 *
 * A whole-device DNS outage happens when the UDP/53 jump outlives the app's
 * responder. The privileged commands themselves are exercised on a rooted device;
 * these checks pin the part a JVM test can prove: routing is removed first in its
 * own batch, and only Detour's own rules count as still present.
 */
class RootHelperCleanupTest {

    @Test
    fun dnsAndTcpRedirectsAreRemovedBeforeAnyFilesystemCleanup() {
        val network = RootHelper.networkUndoCommands()
        val filesystem = RootHelper.systemUndoCommands()
        val all = RootHelper.undoCommands()

        assertTrue("the DNS jump must be the first thing removed", network.first().contains("-D OUTPUT -j DETOUR_DNS"))
        assertTrue(network.any { it.contains("-j REDIRECT") && it.contains("127.0.0.2") })
        assertFalse("a slow unmount must not share the routing batch", network.any { it.contains("umount") })
        assertFalse("the filesystem batch must not run iptables", filesystem.any { it.contains("iptables") })
        assertTrue(all.take(network.size) == network)
        assertTrue(all.drop(network.size) == filesystem)
    }

    @Test
    fun everyOwnedOutputRuleIsDetected() {
        assertTrue(
            RootHelper.hasDetourOutputRule(
                "-P OUTPUT ACCEPT\n-A OUTPUT -j DETOUR_DNS\n__rc_0=0",
            ),
        )
        assertTrue(
            RootHelper.hasDetourOutputRule(
                "-A OUTPUT -d 127.0.0.2/32 -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 45141",
            ),
        )
    }

    @Test
    fun unrelatedOrEmptyOutputIsNotMistakenForARedirect() {
        assertFalse(RootHelper.hasDetourOutputRule("-P OUTPUT ACCEPT\n"))
        assertFalse(RootHelper.hasDetourOutputRule(""))
        assertFalse(RootHelper.hasDetourOutputRule("-A OUTPUT -j OTHER_CHAIN"))
        assertFalse(RootHelper.hasDetourOutputRule("-A PREROUTING -j DETOUR_DNS"))
        assertFalse(
            RootHelper.hasDetourOutputRule(
                "-A OUTPUT -d 127.0.0.2/32 -p tcp -m tcp --dport 443 -j ACCEPT",
            ),
        )
    }
}
