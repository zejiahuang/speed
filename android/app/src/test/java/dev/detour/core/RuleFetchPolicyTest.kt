package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class RuleFetchPolicyTest {

    private fun rejected(current: String, location: String?): RuleFetchPolicy.Rejected {
        try {
            RuleFetchPolicy.next(current, location)
        } catch (err: RuleFetchPolicy.Rejected) {
            return err
        }
        fail("expected redirect to be rejected")
        throw AssertionError("unreachable")
    }

    @Test fun followsSameOriginRelativeAndAbsoluteLocations() {
        assertEquals(
            "https://rules.example.test/mirror/list.txt",
            RuleFetchPolicy.next("https://rules.example.test/rules/list.txt", "/mirror/list.txt"),
        )
        assertEquals(
            "https://rules.example.test/v2/list.txt",
            RuleFetchPolicy.next("https://rules.example.test/rules/list.txt", "https://rules.example.test/v2/list.txt"),
        )
    }

    @Test fun explicitDefaultPortIsTheSameOrigin() {
        assertEquals(
            "https://rules.example.test:443/list.txt",
            RuleFetchPolicy.next("https://rules.example.test:443/rules/list.txt", "/list.txt"),
        )
    }

    @Test fun refusesCleartextDowngrade() {
        assertEquals(
            RuleFetchPolicy.Rejected.Kind.INSECURE,
            rejected("https://rules.example.test/list.txt", "http://rules.example.test/list.txt").kind,
        )
    }

    @Test fun refusesEmbeddedCredentials() {
        assertEquals(
            RuleFetchPolicy.Rejected.Kind.CREDENTIALS,
            rejected("https://rules.example.test/list.txt", "https://user:secret@rules.example.test/list.txt").kind,
        )
    }

    @Test fun refusesMissingLocation() {
        assertEquals(RuleFetchPolicy.Rejected.Kind.MISSING_LOCATION, rejected("https://rules.example.test/list.txt", null).kind)
        assertEquals(RuleFetchPolicy.Rejected.Kind.MISSING_LOCATION, rejected("https://rules.example.test/list.txt", "  ").kind)
    }

    @Test fun refusesAnotherHostOrPort() {
        val otherHost = rejected("https://rules.example.test/list.txt", "https://unrelated.example.net/list.txt")
        assertEquals(RuleFetchPolicy.Rejected.Kind.CROSS_ORIGIN, otherHost.kind)
        assertEquals("unrelated.example.net", otherHost.detail)
        assertEquals(
            RuleFetchPolicy.Rejected.Kind.CROSS_ORIGIN,
            rejected("https://rules.example.test/list.txt", "https://sub.rules.example.test/list.txt").kind,
        )
        assertEquals(
            RuleFetchPolicy.Rejected.Kind.CROSS_ORIGIN,
            rejected("https://rules.example.test/list.txt", "https://rules.example.test:8443/list.txt").kind,
        )
    }

    @Test fun acceptsRuleCarrierMediaTypesWithParameters() {
        assertTrue(RuleFetchPolicy.acceptsContentType("text/plain; charset=utf-8"))
        assertTrue(RuleFetchPolicy.acceptsContentType("application/json"))
        assertTrue(RuleFetchPolicy.acceptsContentType("APPLICATION/OCTET-STREAM"))
        assertTrue(RuleFetchPolicy.acceptsContentType(null))
    }

    @Test fun refusesMarkupAndUnrelatedBinaryMediaTypes() {
        assertFalse(RuleFetchPolicy.acceptsContentType("text/html; charset=utf-8"))
        assertFalse(RuleFetchPolicy.acceptsContentType("application/xhtml+xml"))
        assertFalse(RuleFetchPolicy.acceptsContentType("application/pdf"))
        assertFalse(RuleFetchPolicy.acceptsContentType("image/png"))
        assertFalse(RuleFetchPolicy.acceptsContentType("application/zip"))
    }
}
