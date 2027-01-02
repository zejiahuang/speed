package dev.detour.core

import java.io.IOException
import java.net.URL

/**
 * Transport rules for remote rule documents, kept free of Android types so each
 * hop and each response type can be checked by a plain JVM test.
 *
 * A rule source decides which names and addresses the device will relay, so a
 * redirect is not allowed to silently move that trust to an unrelated host.
 * Only HTTPS on the exact origin the user configured (host and effective port)
 * is followed. A mirror that needs a different host is already listed as its
 * own candidate URL, where it is visible to the user and independently checked.
 */
object RuleFetchPolicy {
    const val MAX_REDIRECTS = 3

    class Rejected(val kind: Kind, val detail: String? = null) : IOException(kind.name) {
        enum class Kind { MISSING_LOCATION, INSECURE, CREDENTIALS, CROSS_ORIGIN }
    }

    /**
     * Resolve one redirect [location] against [current] and accept it only when
     * it stays on the same HTTPS origin without embedded credentials.
     */
    fun next(current: String, location: String?): String {
        val raw = location?.trim().orEmpty()
        if (raw.isEmpty()) throw Rejected(Rejected.Kind.MISSING_LOCATION)
        val base = URL(current)
        val resolved = URL(base, raw)
        if (!resolved.protocol.equals("https", ignoreCase = true)) {
            throw Rejected(Rejected.Kind.INSECURE)
        }
        if (resolved.userInfo != null) throw Rejected(Rejected.Kind.CREDENTIALS)
        if (!sameOrigin(base, resolved)) {
            throw Rejected(Rejected.Kind.CROSS_ORIGIN, resolved.host)
        }
        return resolved.toExternalForm()
    }

    private fun effectivePort(url: URL): Int = if (url.port == -1) url.defaultPort else url.port

    private fun sameOrigin(a: URL, b: URL): Boolean {
        val hostA = a.host.orEmpty().trimEnd('.').lowercase()
        val hostB = b.host.orEmpty().trimEnd('.').lowercase()
        return hostA.isNotEmpty() && hostA == hostB && effectivePort(a) == effectivePort(b)
    }

    /**
     * Whether a response's declared media type can carry a rule document.
     *
     * Hosts files are plain text and kernel documents are JSON; mirrors also
     * commonly serve either as a generic byte stream. Markup, images, archives
     * and unknown application formats are refused before the body is read. A
     * missing header is allowed because the body itself is still checked for
     * HTML markers, a recognisable shape and a minimum entry count before it is
     * cached or handed to the kernel.
     */
    fun acceptsContentType(header: String?): Boolean {
        val mediaType = header?.substringBefore(';')?.trim()?.lowercase()
        if (mediaType.isNullOrEmpty()) return true
        return mediaType in setOf(
            "text/plain",
            "application/json",
            "text/json",
            "application/octet-stream",
            "binary/octet-stream",
        )
    }
}
