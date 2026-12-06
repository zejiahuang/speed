package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The name folding root mode's hosts file and DNS responder share.
 *
 * These are the two places a rule name is rewritten into something a hosts line
 * or a DNS question can express, and they have to agree: a name the hosts file
 * covers but the responder does not (or the reverse) is a domain that resolves
 * to the redirect and is then refused, which looks like a broken network rather
 * than a broken rule.
 */
class RuleNamesTest {

    @Test
    fun aWildcardKeepsItsParent() {
        assertEquals("example.com", RuleNames.normalize("*.example.com"))
        assertEquals("example.com", RuleNames.normalize("*.Example.COM"))
        // A wildcard in the middle is not a prefix pattern; no consumer can use it.
        assertNull(RuleNames.normalize("a.*.example.com"))
    }

    @Test
    fun aPlainNameIsFolded() {
        assertEquals("example.com", RuleNames.normalize(" Example.COM. "))
        assertEquals("example.com", RuleNames.normalize(".example.com"))
    }

    @Test
    fun namesThatCannotBeHostnamesAreDropped() {
        assertNull("a single label would cover an entire TLD", RuleNames.normalize("localhost"))
        assertNull(RuleNames.normalize(""))
        assertNull(RuleNames.normalize("*"))
        assertNull(RuleNames.normalize("a/b.example.com"))
        assertNull(RuleNames.normalize("two words.example.com"))
    }

    @Test
    fun normalizeAllDropsTheUnusableAndDeduplicates() {
        val folded = RuleNames.normalizeAll(
            listOf("*.example.com", "EXAMPLE.com", "localhost", "", "other.net"),
        )
        assertEquals(setOf("example.com", "other.net"), folded)
    }

    @Test
    fun aRuleCoversItsSubdomains() {
        val rules = setOf("example.com")
        assertTrue(RuleNames.owns(rules, "example.com"))
        assertTrue(RuleNames.owns(rules, "a.example.com"))
        assertTrue(RuleNames.owns(rules, "a.b.example.com"))
        assertTrue("questions may arrive with different case", RuleNames.owns(rules, "A.Example.Com"))
    }

    @Test
    fun aRuleDoesNotCoverASiblingOrASuffixImpostor() {
        val rules = setOf("example.com")
        assertFalse(RuleNames.owns(rules, "badexample.com"))
        assertFalse(RuleNames.owns(rules, "example.com.evil.test"))
        assertFalse(RuleNames.owns(rules, "example.org"))
    }

    @Test
    fun aDeeperRuleDoesNotCoverItsParent() {
        // The kernel's walk goes up, never down: `example.com` is not owned by a
        // rule that only names `a.example.com`.
        val rules = setOf("a.example.com")
        assertTrue(RuleNames.owns(rules, "x.a.example.com"))
        assertFalse(RuleNames.owns(rules, "example.com"))
        assertFalse(RuleNames.owns(rules, "b.example.com"))
    }
}
