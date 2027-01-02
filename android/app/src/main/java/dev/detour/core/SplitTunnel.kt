package dev.detour.core

import android.content.Context
import android.content.SharedPreferences

/** Which applications are routed through the VPN tunnel. */
enum class SplitTunnelMode { OFF, EXCLUDE, INCLUDE }

/**
 * The package decisions handed to [android.net.VpnService.Builder].
 *
 * Android treats the allow and disallow lists as mutually exclusive, so a plan
 * always fills exactly one of them (or only excludes our own package).
 */
data class SplitTunnelRouting(
    val allowed: List<String>,
    val disallowed: List<String>,
)

data class SplitTunnelPlan(
    val mode: SplitTunnelMode = SplitTunnelMode.OFF,
    val packages: Set<String> = emptySet(),
) {
    /**
     * Resolve the plan for this package. The app's own package is always kept out
     * of the tunnel so its upstream sockets cannot be captured by its own tun.
     *
     * An allowlist with no selectable packages falls back to the normal
     * all-apps-tunnelled behaviour rather than passing an empty allowlist to
     * Android, which would mean "allow everything" anyway. Stale packages remain
     * in the list so a temporarily unavailable package is not silently forgotten;
     * the service skips a package that the package manager rejects.
     */
    fun routing(ownPackage: String): SplitTunnelRouting {
        val selected = packages.asSequence()
            .map(String::trim)
            .filter { it.isNotEmpty() && it != ownPackage }
            .distinct()
            .sorted()
            .toList()
        return when (mode) {
            SplitTunnelMode.OFF -> SplitTunnelRouting(emptyList(), listOf(ownPackage))
            SplitTunnelMode.EXCLUDE -> SplitTunnelRouting(
                allowed = emptyList(),
                disallowed = (listOf(ownPackage) + selected).distinct(),
            )
            SplitTunnelMode.INCLUDE -> if (selected.isEmpty()) {
                SplitTunnelRouting(emptyList(), listOf(ownPackage))
            } else {
                // Do not also disallow our own package: Android rejects a builder
                // that mixes both lists. Not allowing it already keeps it outside.
                SplitTunnelRouting(allowed = selected, disallowed = emptyList())
            }
        }
    }
}

/**
 * Persistence for the split-tunnel choice in the same preferences file as the
 * other settings. Bad stored values fall back to the safe default (VPN off).
 */
object SplitTunnelStore {
    private const val STORE = "detour.prefs"
    private const val KEY_MODE = "split_tunnel_mode"
    private const val KEY_PACKAGES = "split_tunnel_packages"
    private val PACKAGE_NAME = Regex("^[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+$")

    private fun prefs(context: Context): SharedPreferences =
        context.applicationContext.getSharedPreferences(STORE, Context.MODE_PRIVATE)

    fun readMode(prefs: SharedPreferences): SplitTunnelMode = runCatching {
        SplitTunnelMode.valueOf(prefs.getString(KEY_MODE, null) ?: SplitTunnelMode.OFF.name)
    }.getOrDefault(SplitTunnelMode.OFF)

    fun readPackages(prefs: SharedPreferences): Set<String> = runCatching {
        prefs.getStringSet(KEY_PACKAGES, emptySet()).orEmpty()
            .filter { it.length <= 255 && PACKAGE_NAME.matches(it) }
            .toSet()
    }.getOrDefault(emptySet())

    fun getMode(context: Context): SplitTunnelMode = readMode(prefs(context))

    fun getPackages(context: Context): Set<String> = readPackages(prefs(context))

    fun getPlan(context: Context): SplitTunnelPlan {
        val store = prefs(context)
        return SplitTunnelPlan(readMode(store), readPackages(store))
    }

    /** Both values land in one apply so a crash cannot pair a new mode with an old list. */
    fun save(context: Context, mode: SplitTunnelMode, packages: Set<String>) {
        val clean = packages.filter { it.length <= 255 && PACKAGE_NAME.matches(it) }.toSet()
        prefs(context).edit()
            .putString(KEY_MODE, mode.name)
            .putStringSet(KEY_PACKAGES, clean)
            .apply()
    }
}
