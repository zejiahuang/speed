package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SettingsImportRulesTest {

    private fun valid(): MutableMap<String, Any?> = mutableMapOf(
        "proxy_port" to 1080,
        "refresh_hours" to 24,
        "stats_interval" to 5,
        "font_scale" to 1.0,
        "dark_mode" to "follow",
        "theme_color" to "dynamic",
        "corner_style" to "medium",
        "glass_enabled" to true,
        "glass_liquid" to false,
        "glass_frost" to true,
        "disabled_rules" to listOf("ads", "tracking"),
        "rule_sources" to listOf(
            mapOf(
                "id" to "custom:https://example.com/hosts",
                "label" to "Example",
                "url" to "https://example.com/hosts",
            ),
        ),
        "rule_source_id" to "github-hosts",
        "update_channel" to "stable",
        "upstream_proxy_kind" to "http-connect",
    )

    @Test fun acceptsAValidDocument() {
        assertNull(SettingsImportRules.validate(valid()))
    }

    @Test fun ignoresUnknownForwardCompatibleKeys() {
        val values = valid()
        values["future_object"] = mapOf("anything" to listOf(1, 2, 3))
        assertNull(SettingsImportRules.validate(values))
    }

    @Test fun rejectsWrongTypes() {
        val cases = listOf(
            "glass_enabled" to "true",
            "proxy_port" to "1080",
            "font_scale" to "1.0",
            "dark_mode" to 1,
            "disabled_rules" to "ads",
            "disabled_rules" to listOf("ads", 7),
            "rule_sources" to mapOf("id" to "x"),
            "rule_sources" to listOf("not-an-object"),
            "rule_sources" to listOf(mapOf("id" to "x", "label" to 3, "url" to "https://example.com")),
        )
        for ((key, value) in cases) {
            val values = valid()
            values[key] = value
            assertEquals("key $key with $value", key, SettingsImportRules.validate(values))
        }
    }

    @Test fun rejectsOutOfRangeAndFractionalIntegers() {
        val cases = listOf<Pair<String, Any>>(
            "proxy_port" to 80,
            "proxy_port" to 65536,
            "refresh_hours" to 0,
            "refresh_hours" to 73,
            "stats_interval" to 0,
            "stats_interval" to 61,
            "stats_interval" to 5.5,
            "max_candidates" to 65,
            "max_dialing" to 15,
            "race_width" to 5,
            "race_launch" to 1001,
            "connect_stagger" to -50,
            "failure_cooldown" to 4,
            "mtu" to 575,
            "connect_timeout" to 121,
            "tcp_idle" to 9,
            "udp_idle" to 601,
            "max_tcp_flows" to 8193,
            "max_udp_flows" to 15,
            "glass_lens" to 151,
            "wallpaper_scrim" to -1,
        )
        for ((key, value) in cases) {
            val values = valid()
            values[key] = value
            assertEquals("key $key with $value", key, SettingsImportRules.validate(values))
        }
    }

    @Test fun rejectsOutOfRangeOrNonFiniteFontScale() {
        for (value in listOf<Any>(0.84, 1.31, Double.NaN, Double.POSITIVE_INFINITY)) {
            val values = valid()
            values["font_scale"] = value
            assertEquals("value $value", "font_scale", SettingsImportRules.validate(values))
        }
    }

    @Test fun rejectsUnknownEnumValues() {
        for (key in listOf("dark_mode", "theme_color", "corner_style", "upstream_proxy_kind", "update_channel")) {
            val values = valid()
            values[key] = "not-an-allowed-value"
            assertEquals(key, SettingsImportRules.validate(values))
        }
    }

    @Test fun acceptsLegacyGlassSpellingWithoutNewKey() {
        val values = valid()
        values.remove("glass_enabled")
        assertNull(SettingsImportRules.validate(values))
    }
}
