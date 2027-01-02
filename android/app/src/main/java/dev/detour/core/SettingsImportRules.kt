package dev.detour.core

/**
 * Preflight validation for the portable settings document.
 *
 * Kept free of `android.*` and `org.json` so every rule can be exercised by a
 * plain JVM unit test. [SettingsBackup] normalises its JSON into these plain
 * Kotlin values before asking this object whether the whole document is safe to
 * apply. A non-null result is the key that must be rejected; nothing has been
 * written when it is returned.
 */
object SettingsImportRules {

    /** Numeric bounds match what the corresponding preference setter accepts. */
    private val INT_RANGES: Map<String, IntRange> = mapOf(
        "proxy_port" to 1024..65535,
        "refresh_hours" to 1..72,
        "stats_interval" to 1..60,
        "wallpaper_scrim" to 0..100,
        "glass_blur" to 0..100,
        "glass_tint" to 0..100,
        "glass_lens" to 0..150,
        "glass_highlight" to 0..100,
        "glass_border" to 0..100,
        "max_candidates" to 1..64,
        "connect_stagger" to 0..2000,
        "race_width" to 1..4,
        "race_launch" to 0..1000,
        "max_dialing" to 16..1024,
        "failure_cooldown" to 5..600,
        "mtu" to 576..9000,
        "connect_timeout" to 1..120,
        "tcp_idle" to 10..3600,
        "udp_idle" to 5..600,
        "max_tcp_flows" to 16..8192,
        "max_udp_flows" to 16..8192,
    )

    private val BOOL_KEYS: Set<String> = setOf(
        "offline",
        "auto_connect",
        "auto_recover_network",
        "log_archive",
        "developer_view",
        "dynamic_color",
        "glass_enabled",
        "glass_liquid",
        "glass_frost",
        "home_rate",
        "confirm_disconnect",
        "dial_names",
        "upstream_proxy_enabled",
        "answer_dns",
        "observe_dns",
        "certificate_check",
        "auto_check_update",
    )

    private val STRING_KEYS: Set<String> = setOf(
        "dark_mode",
        "theme_color",
        "corner_style",
        "upstream_proxy_address",
        "upstream_proxy_kind",
        "upstream_proxy_username",
        "dns_upstream_url",
        "dns_upstream_address",
        "rule_source_id",
        "update_url",
        "update_channel",
    )

    private val ENUM_VALUES: Map<String, Set<String>> = mapOf(
        "dark_mode" to setOf("follow", "always", "never"),
        "theme_color" to setOf("dynamic", "brand", "green", "orange", "violet"),
        "corner_style" to setOf("small", "medium", "large"),
        "upstream_proxy_kind" to setOf("socks5", "http-connect"),
        "update_channel" to setOf("stable", "beta"),
    )

    /**
     * Returns the first known key whose value has the wrong type or lies outside
     * its allowed range, or `null` when every known key is acceptable. Unknown
     * keys are deliberately ignored: forward-compatible files may carry extra
     * fields, and the caller reports them as ignored rather than fatal.
     */
    fun validate(values: Map<String, Any?>): String? {
        for ((key, value) in values) {
            val problem = when (key) {
                in INT_RANGES -> !isIntegerInRange(value, INT_RANGES.getValue(key))
                in BOOL_KEYS -> value !is Boolean
                "font_scale" -> !isFloatInRange(value, 0.85f..1.3f)
                in STRING_KEYS -> value !is String
                "disabled_rules" -> !isStringList(value)
                "rule_sources" -> !isRuleSourceList(value)
                else -> false
            }
            if (problem) return key
        }
        // Enumerations are checked after types so a number in an enum field is
        // reported as that field, not silently coerced through toString().
        for ((key, allowed) in ENUM_VALUES) {
            if (!values.containsKey(key)) continue
            val value = values[key]
            if (value !is String || value !in allowed) return key
        }
        return null
    }

    private fun isIntegerInRange(value: Any?, range: IntRange): Boolean {
        if (value !is Number) return false
        val asDouble = value.toDouble()
        if (!asDouble.isFinite() || asDouble != Math.floor(asDouble)) return false
        return asDouble >= range.first && asDouble <= range.last
    }

    private fun isFloatInRange(value: Any?, range: ClosedFloatingPointRange<Float>): Boolean {
        if (value !is Number) return false
        val asFloat = value.toFloat()
        return asFloat.isFinite() && asFloat in range
    }

    private fun isStringList(value: Any?): Boolean =
        value is List<*> && value.all { it is String }

    private fun isRuleSourceList(value: Any?): Boolean {
        if (value !is List<*>) return false
        return value.all { item ->
            if (item !is Map<*, *>) return@all false
            // RuleSource.decode is the authority on fields and URL safety. This
            // preflight only guarantees the container has the right shape and
            // every value it will read as a string really is one.
            val id = item["id"]
            val label = item["label"]
            val url = item["url"]
            val localFile = item["local_file"]
            id is String && label is String && url is String &&
                (localFile == null || localFile is String)
        }
    }
}
