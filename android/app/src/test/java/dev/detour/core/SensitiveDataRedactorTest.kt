package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SensitiveDataRedactorTest {
    @Test fun masksUrlCredentialsButKeepsDestinationAndHarmlessQuery() {
        val input = "GET https://alice:hunter2@example.org/v1/status?token=topsecret&lang=zh HTTP/1.1"
        val output = SensitiveDataRedactor.redact(input)
        assertTrue(output.contains("https://[redacted]@example.org/v1/status?token=[redacted]&lang=zh"))
        for (secret in listOf("alice", "hunter2", "topsecret")) {
            assertFalse("leaked $secret", output.contains(secret))
        }
    }

    @Test fun masksAuthorizationAndCookieHeaderValues() {
        val input = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n" +
            "Proxy-Authorization: Basic dXNlcjpwYXNz\nCookie: session=abc123; theme=dark"
        val output = SensitiveDataRedactor.redact(input)
        assertTrue(output.contains("Authorization: [redacted]"))
        assertTrue(output.contains("Proxy-Authorization: [redacted]"))
        assertTrue(output.contains("Cookie: [redacted]"))
        for (secret in listOf("eyJhbGci", "dXNlcjpwYXNz", "abc123", "theme=dark")) {
            assertFalse("leaked $secret", output.contains(secret))
        }
    }

    @Test fun masksJsonAndKeyValueSecretsIncludingQuotedValues() {
        val input = """{"token":"tok-123","host":"example.org","password":"hunter two","lang":"zh"}""" +
            " client_secret=cs-456 pwd='p w' access_token=at-789"
        val output = SensitiveDataRedactor.redact(input)
        for (secret in listOf("tok-123", "hunter two", "cs-456", "p w", "at-789")) {
            assertFalse("leaked $secret", output.contains(secret))
        }
        assertTrue(output.contains("\"host\":\"example.org\""))
        assertTrue(output.contains("\"lang\":\"zh\""))
        assertTrue(output.contains("client_secret=[redacted]"))
    }

    @Test fun preservesOrdinaryDiagnosticsAndIsIdempotent() {
        val plain = "WARN upstream timeout host=example.org error=ETIMEDOUT token expired"
        assertEquals(plain, SensitiveDataRedactor.redact(plain))
        val sensitive = "https://u:p@example.org/a?token=abc&x=1 Authorization: Bearer abcdefgh123"
        val once = SensitiveDataRedactor.redact(sensitive)
        assertEquals(once, SensitiveDataRedactor.redact(once))
    }
}
