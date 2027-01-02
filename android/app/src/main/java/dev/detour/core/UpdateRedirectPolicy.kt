package dev.detour.core

import java.io.IOException
import java.net.URL

/**
 * Redirect rules for update manifests. HTTP clients commonly follow a redirect
 * before the caller can inspect it, which can silently turn an HTTPS manifest
 * into a cleartext request. This policy is deliberately separate from Android
 * networking so every hop can be verified by a plain JVM test.
 */
object UpdateRedirectPolicy {
    const val MAX_REDIRECTS = 5

    class Rejected(val kind: Kind) : IOException(kind.name) {
        enum class Kind { MISSING_LOCATION, INSECURE, CREDENTIALS }
    }

    fun next(current: String, location: String?): String {
        val raw = location?.trim().orEmpty()
        if (raw.isEmpty()) throw Rejected(Rejected.Kind.MISSING_LOCATION)
        val resolved = URL(URL(current), raw)
        if (!resolved.protocol.equals("https", ignoreCase = true)) {
            throw Rejected(Rejected.Kind.INSECURE)
        }
        if (resolved.userInfo != null) throw Rejected(Rejected.Kind.CREDENTIALS)
        return resolved.toExternalForm()
    }
}
