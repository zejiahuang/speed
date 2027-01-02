package dev.detour.core

import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/** Maximum ordered failover exits accepted from settings or persisted state. */
internal const val MAX_BACKUP_EXITS = 30

/**
 * One ordered backup for the primary upstream exit. Kept as typed so partially
 * entered endpoints remain editable; [Prefs.isProxyEndpoint] decides whether
 * the endpoint is one the kernel can actually dial.
 */
data class BackupExit(
    val kind: String = Prefs.PROXY_KIND_SOCKS5,
    val address: String = "",
    val username: String = "",
    val password: String = "",
    /** Stable local identity used by exit preferences; never sent as a credential. */
    val id: String = UUID.randomUUID().toString(),
) {
    val configured: Boolean get() = Prefs.isProxyEndpoint(address)
}

/**
 * Local persistence codec. Passwords in this value are never logged, exported
 * by SettingsBackup, or sent anywhere except the local kernel settings document.
 */
internal object BackupExitCodec {
    fun decode(raw: String?): List<BackupExit> {
        if (raw.isNullOrBlank()) return emptyList()
        return try {
            val array = JSONArray(raw)
            val result = mutableListOf<BackupExit>()
            for (index in 0 until minOf(array.length(), MAX_BACKUP_EXITS)) {
                val item = array.optJSONObject(index) ?: continue
                val kind = if (item.optString("kind") == Prefs.PROXY_KIND_HTTP_CONNECT) {
                    Prefs.PROXY_KIND_HTTP_CONNECT
                } else {
                    Prefs.PROXY_KIND_SOCKS5
                }
                result.add(
                    BackupExit(
                        kind = kind,
                        address = item.optString("address"),
                        username = item.optString("username"),
                        password = item.optString("password"),
                        id = item.optString("id").ifBlank { "legacy-$index" },
                    ),
                )
            }
            result
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun encode(exits: List<BackupExit>): String {
        val array = JSONArray()
        for (exit in exits.take(MAX_BACKUP_EXITS)) {
            array.put(
                JSONObject()
                    .put("kind", exit.kind)
                    .put("address", exit.address)
                    .put("username", exit.username)
                    .put("password", exit.password)
                    .put("id", exit.id),
            )
        }
        return array.toString()
    }
}
