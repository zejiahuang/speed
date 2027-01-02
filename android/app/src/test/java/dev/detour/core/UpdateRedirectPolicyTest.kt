package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class UpdateRedirectPolicyTest {
    @Test fun resolvesAbsoluteAndRelativeHttpsRedirects() {
        assertEquals(
            "https://cdn.example.org/releases/manifest.json",
            UpdateRedirectPolicy.next(
                "https://updates.example.org/latest",
                "https://cdn.example.org/releases/manifest.json",
            ),
        )
        assertEquals(
            "https://updates.example.org/v2/manifest.json",
            UpdateRedirectPolicy.next("https://updates.example.org/v1/latest", "/v2/manifest.json"),
        )
    }

    @Test fun rejectsDowngradeAndInheritsHttpsForProtocolRelativeRedirect() {
        assertRejected(UpdateRedirectPolicy.Rejected.Kind.INSECURE) {
            UpdateRedirectPolicy.next("https://updates.example.org/latest", "http://updates.example.org/latest")
        }
        // A network-path reference inherits the current HTTPS scheme.
        assertEquals(
            "https://mirror.example.org/latest",
            UpdateRedirectPolicy.next("https://updates.example.org/latest", "//mirror.example.org/latest"),
        )
    }

    @Test fun rejectsMissingLocationAndEmbeddedCredentials() {
        assertRejected(UpdateRedirectPolicy.Rejected.Kind.MISSING_LOCATION) {
            UpdateRedirectPolicy.next("https://updates.example.org/latest", " ")
        }
        assertRejected(UpdateRedirectPolicy.Rejected.Kind.CREDENTIALS) {
            UpdateRedirectPolicy.next("https://updates.example.org/latest", "https://user:pass@cdn.example.org/a")
        }
    }

    private fun assertRejected(kind: UpdateRedirectPolicy.Rejected.Kind, block: () -> Unit) {
        val error = assertThrows(UpdateRedirectPolicy.Rejected::class.java) { block() }
        assertEquals(kind, error.kind)
    }
}
