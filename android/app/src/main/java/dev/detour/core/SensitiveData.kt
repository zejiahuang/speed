package dev.detour.core

import android.content.ClipData
import android.content.ClipDescription
import android.os.Build
import android.os.PersistableBundle

/**
 * One redaction boundary for text that leaves the app: clipboard, shared error
 * reports and exported log archives. Keep destinations and error codes intact;
 * only credential values are replaced. Redaction is idempotent so an archive
 * written by this version can safely pass through the export path again.
 */
object SensitiveDataRedactor {
    const val MASK = "[redacted]"

    private const val SECRET_KEY =
        "password|passwd|pwd|token|access[_-]?token|refresh[_-]?token|id[_-]?token|" +
            "api[_-]?key|client[_-]?secret|x[_-]?api[_-]?key|secret|credentials?|" +
            "authorization|proxy[_-]?authorization|session(?:id)?|signature|sig|auth"

    /** `scheme://user:password@host` → `scheme://[redacted]@host`. */
    private val urlCredentials = Regex(
        """(?i)\b([a-z][a-z0-9+.-]*://)([^\s/@]+)@""",
    )

    /** Whole Authorization/Cookie header values, including their auth scheme. */
    private val authorizationHeader = Regex(
        """(?i)\b((?:proxy-)?authorization)["']?\s*[:=]\s*(?:(?:bearer|basic|digest|negotiate|ntlm)\s+)?[^\s,;}"']+""",
    )
    private val cookieHeader = Regex("""(?i)\b((?:set-)?cookie)\s*:\s*[^\r\n]+""")
    private val bearerToken = Regex("""(?i)\b(bearer)\s+[a-z0-9._~+/=-]{8,}""")

    /** Sensitive query parameters, without touching ordinary parameters. */
    private val queryCredential = Regex(
        """(?i)([?&](?:$SECRET_KEY)=)[^&#\s]+""",
    )

    /** `password=...`, `"token":"..."`, `client_secret: ...` in free-form logs. */
    private val keyValueCredential = Regex(
        """(?i)(["']?(?:$SECRET_KEY)["']?\s*[:=]\s*)(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,;&}]+)""",
    )

    fun redact(text: String): String {
        if (text.isEmpty()) return text
        var result = urlCredentials.replace(text, "$1$MASK@")
        result = authorizationHeader.replace(result, "$1: $MASK")
        result = cookieHeader.replace(result, "$1: $MASK")
        result = bearerToken.replace(result, "$1 $MASK")
        result = queryCredential.replace(result, "$1$MASK")
        return keyValueCredential.replace(result, "$1$MASK")
    }
}

/** Clipboard helper that suppresses previews on Android 13+. */
object SensitiveClipboard {
    fun newSensitivePlainText(label: CharSequence, text: CharSequence): ClipData {
        val data = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
            data.clipDescription.extras = extras
        }
        return data
    }
}
