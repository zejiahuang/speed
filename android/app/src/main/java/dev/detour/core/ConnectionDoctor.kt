package dev.detour.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Gathers a read-only snapshot for [Diagnosis].
 *
 * Everything here is local: system connectivity state, preferences, the rule
 * cache file's metadata and counters already published by the running engine.
 * No probe is sent and nothing is changed, so opening the doctor cannot alter
 * the connection it is describing.
 */
object ConnectionDoctor {
    suspend fun snapshot(context: Context): DiagnosisReport = withContext(Dispatchers.IO) {
        val app = context.applicationContext
        val now = System.currentTimeMillis()
        val status = KernelState.status.value
        val prefs = Prefs.of(app)
        val manager = app.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

        // When our VPN is up it becomes the active network. Validation and
        // Private DNS belong to the underlying physical network, so inspect that
        // one instead of mistaking the TUN for "no network" or losing its DNS
        // mode. `allNetworks` needs no additional permission beyond the one the
        // app already declares for connectivity checks.
        val active = manager?.activeNetwork
        val activeCaps = if (active != null) manager?.getNetworkCapabilities(active) else null
        val underlying = when {
            manager == null -> null
            activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true ->
                manager.allNetworks.firstOrNull { network ->
                    val caps = manager.getNetworkCapabilities(network)
                    caps != null &&
                        !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                }
            else -> active
        }
        val caps = if (underlying != null) manager?.getNetworkCapabilities(underlying) else null
        val link = if (underlying != null) manager?.getLinkProperties(underlying) else null
        val privateDnsActive = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && link?.isPrivateDnsActive == true
        val privateDnsHost = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) link?.privateDnsServerName else null

        val cache = RulesRepository.cacheFile(app)
        val cacheBytes = if (cache.isFile) cache.length() else 0L
        val cacheAge = if (cacheBytes > 0L) (now - cache.lastModified()).coerceAtLeast(0L) else null

        val vpnGranted = runCatching { VpnService.prepare(app) == null }.getOrDefault(false)

        val input = DiagnosticInput(
            phase = status.phase,
            mode = status.mode,
            failure = status.failure,
            failureMessage = status.message,
            sinceMillis = status.sinceMillis,
            nowMillis = now,
            vpnPermissionGranted = vpnGranted,
            activeNetwork = underlying != null,
            networkValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true,
            privateDnsActive = privateDnsActive,
            privateDnsHost = privateDnsHost,
            ruleCacheBytes = cacheBytes,
            ruleCacheAgeMs = cacheAge,
            rulesRefreshHours = prefs.refreshHours,
            upstreamExitActive = prefs.upstreamProxyActive,
            dnsUpstreamActive = prefs.dnsUpstreamActive,
            splitMode = SplitTunnelStore.getMode(app),
            splitSelectedCount = SplitTunnelStore.getPackages(app).size,
            stats = KernelState.stats.value,
            proxyStats = KernelState.proxyStats.value,
            mitmStats = KernelState.mitmStats.value,
        )
        Diagnosis.analyze(input)
    }
}
