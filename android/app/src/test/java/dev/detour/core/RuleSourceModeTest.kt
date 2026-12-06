package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Which source each mode loads, and the property that makes the pinned one a pin
 * rather than a selection.
 *
 * **Why this is a unit test and not a device measurement.** [RuleSource.forMode] is
 * a pure function of an enum and a value, so nothing about it needs an emulator. The
 * behaviour it decides, however, is only observable on a device: whether the pinned
 * document's names actually reach an origin is a network question and is measured
 * separately. What is testable here is the *routing* — that root mode ignores the
 * selection and that the other two modes do not.
 *
 * The pinned source is also the default now, and that is a property worth pinning
 * here: root mode asks [RuleSource.rootSource], a fresh install selects
 * [RuleSource.defaults]'s first entry, and the two must be the same document. If a
 * later edit changed one without the other, root mode would silently keep running a
 * document the settings screen no longer shows.
 */
class RuleSourceModeTest {

    private fun helloGithub(): RuleSource =
        RuleSource.defaults().first { it.id == RuleSource.HELLOGITHUB_HOSTS_ID }

    @Test
    fun aPlaintextSourceIsNotSelectable() {
        val https = helloGithub()
        assertTrue(https.usable)

        // The scheme is the whole trust argument for a remote document: the rules
        // decide where hostnames go, so anyone who can rewrite the fetch can
        // redirect the device. Before this check, `usable` only asked whether a
        // URL existed, which let `http://` through.
        val plain = https.copy(url = https.url.replaceFirst("https://", "http://"))
        assertFalse("a plaintext rule source must not be selectable", plain.usable)
    }

    @Test
    fun aLocalSourceStaysSelectable() {
        // The scheme rule is about the network. An imported file has no URL, and
        // a check that forgot that would make every import unusable.
        val local = helloGithub().copy(url = "", localFile = "rules-abc123.txt")
        assertTrue(local.usable)
    }

    @Test
    fun rootModeIgnoresTheSelection() {
        val pinned = RuleSource.forMode(KernelState.Mode.ROOT, helloGithub())
        assertEquals(RuleSource.WATT_ID, pinned.id)
        assertFalse(
            "root mode must not fall through to the selected source",
            pinned.id == RuleSource.HELLOGITHUB_HOSTS_ID,
        )
    }

    @Test
    fun theOtherTwoModesUseTheSelection() {
        // Both are asserted, not just one: a `when` that forgot a branch and fell
        // into the pinned case would pass a test that only checked VPN.
        for (mode in listOf(KernelState.Mode.VPN, KernelState.Mode.PROXY)) {
            val chosen = helloGithub()
            val used = RuleSource.forMode(mode, chosen)
            assertEquals("$mode must use the selection", RuleSource.HELLOGITHUB_HOSTS_ID, used.id)
            assertEquals("$mode must not rewrite the source", chosen.url, used.url)
        }
    }

    @Test
    fun thePinnedSourceIsTheDefaultEntry() {
        // The document root mode runs and the document a fresh install selects are
        // the same object. Root still ignores the *selection*, but it must not be a
        // second, invisible copy of the source that can drift from the listed one.
        val default = RuleSource.defaults().first()
        assertEquals(RuleSource.WATT_ID, default.id)
        assertEquals(default, RuleSource.rootSource())
    }

    @Test
    fun thePinnedSourceIsUsableAndBuiltIn() {
        val pinned = RuleSource.rootSource()
        // Usable: [RulesRepository.fetch] refuses a source that is not, and a
        // refusal here would be a mode that cannot start.
        assertTrue(pinned.usable)
        assertFalse("a pinned source is not a file on this device", pinned.isLocal)
        // Built-in, which is what makes [RulesRepository.parseDocument] apply the
        // entry floor for a document whose size is known.
        assertTrue(pinned.builtin)
        // `builtin` is also what `RuleSource.encode` filters on (`if (source.builtin)
        // continue`), so a pinned source cannot be frozen into storage by a future
        // `Prefs` edit. That consequence is **not** asserted here, and the reason is
        // a limitation rather than an oversight: `encode` builds a `JSONArray`, and
        // `org.json` on the JVM unit-test classpath is AGP's stub, so the call
        // throws `Method toString in org.json.JSONArray not mocked` instead of
        // returning. Adding a real `org.json` jar as a test dependency would assert
        // against a *different implementation* than the one the app runs — Android's
        // — which is the shape of test this project rejects: one that passes
        // without covering the thing it names.
    }

    @Test
    fun thePinnedSourcePointsAtTheUpstreamArtifact() {
        // The *path* is asserted rather than the whole URL: the transport host may
        // move, while `rules/watt.txt` is the artifact the pin is about — the
        // document whose first field is a substitute upstream name. Pinning the
        // full URL would make a mirror change look like a behaviour change.
        assertTrue(
            "expected rules/watt.txt, got ${RuleSource.rootSource().url}",
            RuleSource.rootSource().url.endsWith("/rules/watt.txt"),
        )
    }

    @Test
    fun rootCandidatesTryThePinnedSourceFirst() {
        val selected = RuleSource.defaults().first { it.id == RuleSource.GITHUB_HOSTS_ID }
        val ids = RuleSource.rootCandidates(selected).map { it.id }
        assertEquals(
            listOf(
                RuleSource.WATT_ID,
                RuleSource.GITHUB_HOSTS_ID,
                RuleSource.HELLOGITHUB_HOSTS_ID,
            ),
            ids,
        )
        assertEquals("a candidate must not be repeated", ids.size, ids.toSet().size)
    }

    @Test
    fun rootCandidatesKeepACustomSelectionThenTheDefault() {
        val custom = helloGithub().copy(id = "custom", url = "https://example.com/rules")
        val ids = RuleSource.rootCandidates(custom).map { it.id }
        assertEquals(
            listOf(RuleSource.WATT_ID, "custom", RuleSource.HELLOGITHUB_HOSTS_ID),
            ids,
        )
    }

    @Test
    fun thePinnedSourceIsMirrored() {
        // The snapshot lives in this repository and a release must not depend on a
        // single transport host, so the pinned source carries mirrors — and the
        // identity URL has to stay out of them, or a failed fetch would be retried
        // against the same host before moving on.
        val pinned = RuleSource.rootSource()
        assertTrue("expected mirrors", pinned.mirrors.isNotEmpty())
        assertFalse(pinned.mirrors.any { it == pinned.url })
    }
}
