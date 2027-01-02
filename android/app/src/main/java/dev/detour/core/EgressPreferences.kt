package dev.detour.core

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import java.util.UUID

internal const val MAX_EGRESS_PREFERENCES = 32
internal const val MAX_PREFERENCE_DOMAINS = 64
internal const val PRIMARY_EXIT_ID = "primary"

/**
 * A local preference for new TCP flows whose observed destination name belongs
 * to [domainsText]. [exitId] is [PRIMARY_EXIT_ID] or the stable [BackupExit.id].
 * It is a priority, not a forced path: a failed exit still falls back through
 * the ordinary circuit-broken pool. Existing connections never move.
 */
data class EgressPreference(
    val id: String = UUID.randomUUID().toString(),
    val exitId: String = PRIMARY_EXIT_ID,
    val domainsText: String = "",
    /** Comma/space separated transport labels. Blank means any network. */
    val networksText: String = "",
)

/** Pure validation shared by the settings document and local persistence. */
internal object EgressPreferenceRules {
    private val separators = Regex("[\\s,;，；]+")

    /**
     * One lower-case, label-aligned suffix per entry. Accepts `example.com`,
     * `*.example.com`, and comma/space/semicolon separated lists. URLs, IP
     * literals, arbitrary wildcards and non-ASCII names are not accepted.
     */
    fun domains(raw: String): List<String> {
        val result = LinkedHashSet<String>()
        for (token in raw.split(separators)) {
            if (token.isEmpty()) continue
            normalizeDomain(token)?.let { result.add(it) }
            if (result.size >= MAX_PREFERENCE_DOMAINS) break
        }
        return result.toList()
    }

    fun normalizeDomain(raw: String): String? {
        val lowered = raw.trim().trimEnd('.').lowercase(Locale.ROOT)
        val domain = lowered.removePrefix("*.")
        if (domain.isEmpty() || domain.length > 253 || !domain.contains('.')) return null
        val labels = domain.split('.')
        if (labels.any { label ->
                label.isEmpty() || label.length > 63 ||
                    label.startsWith('-') || label.endsWith('-') ||
                    label.any { it !in 'a'..'z' && it !in '0'..'9' && it != '-' && it != '_' }
            }
        ) return null
        // A dotted IPv4 literal is not a domain suffix. Reject all-numeric
        // label sequences as well, since a public DNS name needs a name TLD.
        if (labels.all { label -> label.all { it in '0'..'9' } }) return null
        return domain
    }

    /** Pool index: primary is 0, usable backups are 1..n in configured order. */
    fun exitIndex(exitId: String, usableBackupIds: List<String>): Int? {
        if (exitId == PRIMARY_EXIT_ID) return 0
        val backup = usableBackupIds.indexOf(exitId)
        return if (backup >= 0) backup + 1 else null
    }

    private val supportedNetworks = setOf("wifi", "cellular", "ethernet", "vpn", "other")

    fun networks(raw: String): List<String> =
        raw.split(separators).map { it.trim().lowercase(Locale.ROOT) }
            .filter { it in supportedNetworks }.distinct().take(8)
}

/** Local persistence only; no preference is exported as a backup credential. */
internal object EgressPreferenceCodec {
    fun decode(raw: String?): List<EgressPreference> {
        if (raw.isNullOrBlank()) return emptyList()
        return try {
            val array = JSONArray(raw)
            val result = mutableListOf<EgressPreference>()
            for (index in 0 until minOf(array.length(), MAX_EGRESS_PREFERENCES)) {
                val item = array.optJSONObject(index) ?: continue
                result.add(
                    EgressPreference(
                        id = item.optString("id").ifBlank { UUID.randomUUID().toString() },
                        exitId = item.optString("exitId").ifBlank { PRIMARY_EXIT_ID },
                        domainsText = item.optString("domains"),
                        networksText = item.optString("networks"),
                    ),
                )
            }
            result
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun encode(preferences: List<EgressPreference>): String {
        val array = JSONArray()
        for (preference in preferences.take(MAX_EGRESS_PREFERENCES)) {
            array.put(
                JSONObject()
                    .put("id", preference.id)
                    .put("exitId", preference.exitId)
                    .put("domains", preference.domainsText),
                    .put("networks", preference.networksText),
            )
        }
        return array.toString()
    }
}
