package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class EgressPreferencesTest {
    @Test
    fun domainsAreNormalisedDeduplicatedAndBounded() {
        val parsed = EgressPreferenceRules.domains(
            " *.Corp.Example. , api.corp.example；http://bad.example\n192.168.1.1 *.single corp.example.",
        )
        assertEquals(listOf("corp.example", "api.corp.example"), parsed)
        val many = (0 until 100).joinToString(" ") { "host$it.example" }
        assertEquals(MAX_PREFERENCE_DOMAINS, EgressPreferenceRules.domains(many).size)
    }

    @Test
    fun wildcardAndInvalidFormsAreNotSilentlyBroadened() {
        assertNull(EgressPreferenceRules.normalizeDomain("*"))
        assertNull(EgressPreferenceRules.normalizeDomain("a.*.example"))
        assertNull(EgressPreferenceRules.normalizeDomain("-bad.example"))
        assertNull(EgressPreferenceRules.normalizeDomain("例子.测试"))
        assertEquals("example.com", EgressPreferenceRules.normalizeDomain("*.Example.Com."))
        assertEquals("xn--fsqu00a.example", EgressPreferenceRules.normalizeDomain("xn--fsqu00a.example"))
    }

    @Test
    fun exitIdentityIsStableAndUnknownTargetsDoNotFallBackByPosition() {
        val usable = listOf("office-id", "travel-id")
        assertEquals(0, EgressPreferenceRules.exitIndex(PRIMARY_EXIT_ID, usable))
        assertEquals(1, EgressPreferenceRules.exitIndex("office-id", usable))
        assertEquals(2, EgressPreferenceRules.exitIndex("travel-id", usable))
        assertNull(EgressPreferenceRules.exitIndex("removed-id", usable))
        assertEquals(0, EgressPreferenceRules.exitIndex(PRIMARY_EXIT_ID, emptyList()))
    }
}
