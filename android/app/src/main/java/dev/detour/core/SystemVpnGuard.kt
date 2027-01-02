package dev.detour.core

import android.content.Context
import android.provider.Settings

/**
 * How far Android's own VPN guard goes beyond this process.
 *
 * Strict mode stops protected traffic while Detour's VPN is alive. Only the
 * platform's Always-on VPN can keep that promise before the service starts,
 * after it is killed, or during a reboot. Lockdown is the second, separate
 * system switch that closes the reconnect gap.
 */
enum class SystemVpnPosture {
    NOT_ALWAYS_ON,
    ALWAYS_ON_WITHOUT_LOCKDOWN,
    LOCKED_DOWN,
}

object SystemVpnGuard {
    /**
     * Pure classifier so OEM values can be tested without reading device
     * settings. A lockdown flag for some other VPN must never be reported as
     * protection for this package.
     */
    fun classify(alwaysOnPackage: String?, lockdown: Boolean, ownPackage: String): SystemVpnPosture {
        if (alwaysOnPackage != ownPackage) return SystemVpnPosture.NOT_ALWAYS_ON
        return if (lockdown) SystemVpnPosture.LOCKED_DOWN else SystemVpnPosture.ALWAYS_ON_WITHOUT_LOCKDOWN
    }

    /**
     * Best-effort read of the per-user secure settings exposed to ordinary
     * apps. Some managed profiles restrict reads; an unavailable value is
     * reported as "not configured", never as protected.
     */
    fun read(context: Context): SystemVpnPosture {
        val resolver = context.contentResolver
        val configured = runCatching {
            Settings.Secure.getString(resolver, "always_on_vpn_app")
        }.getOrNull()
        val lockdown = runCatching {
            Settings.Secure.getInt(resolver, "always_on_vpn_lockdown", 0) != 0
        }.getOrDefault(false)
        return classify(configured, lockdown, context.packageName)
    }
}
