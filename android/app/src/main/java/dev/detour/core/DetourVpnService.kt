package dev.detour.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import androidx.core.app.NotificationCompat
import dev.detour.MainActivity
import dev.detour.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

/**
 * The tunnel, and the kernel that runs inside it.
 *
 * This *is* the `VpnService` — not a wrapper around one. Two reasons:
 *
 * * `protect(fd)` has to be called on the instance that established the tunnel,
 *   and the kernel calls it from a Rust thread. Keeping both on one object means
 *   the callback is a method reference rather than a static lookup.
 * * Android only allows one active VPN per app, so a second service to own the
 *   engine would have nothing of its own to own.
 *
 * The step loop runs on a coroutine, not in a service callback:
 * `watt_engine_step` blocks for up to a hundred milliseconds waiting for a
 * packet, so calling it on the main thread would freeze the UI every time the
 * network went quiet — which is most of the time.
 */
class DetourVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var loop: Job? = null
    private var engine: Kernel.Engine? = null
    private var probeJob: Job? = null
    private var proxy: Kernel.Proxy? = null
    private var mitm: Kernel.Mitm? = null

    /**
     * The privileged edits root mode made, held so they can be undone.
     *
     * Not a `Kernel` handle: it owns changes to the *system* — the hosts file,
     * the trust store, an iptables rule — and the only thing that matters about
     * it is that [RootHelper.Session.restore] runs before this service stops.
     */
    private var rootSession: RootHelper.Session? = null

    /**
     * The UDP/53 responder root mode redirects into. See [DnsRedirect].
     *
     * Held here rather than inside the session because its lifetime is not the
     * session's: it is bound before the session's commands run and closed after
     * they are undone, so that neither end of that window has port 53 pointed at a
     * socket that is not listening.
     */
    private var dnsRedirect: DnsRedirect? = null
    private var tunnel: ParcelFileDescriptor? = null

    // Automatic recovery is armed only after the tunnel is ON. The first
    // callback describes the network that was already there; only a later
    // underlying network arrival schedules a debounced rebuild.
    private var recoveryCallback: ConnectivityManager.NetworkCallback? = null
    private var recoveryJob: Job? = null
    private var recoveryArmed = false
    private var recoveryEpoch = 0L
    private var lastRecoveryAt = 0L
    private var recoveryStreak = 0

    /**
     * Set by [fail] so the stop that follows keeps the error on screen.
     *
     * A failed start tears everything down, but the home screen still has to
     * explain what went wrong and offer the report. [teardown] is the one place
     * that resets the status, so it consults this flag instead of resetting
     * unconditionally.
     */
    @Volatile
    private var keepStatusOnStop = false

    override fun onCreate() {
        super.onCreate()
        instance = this
        // Not in an `init` block: `init` runs before `attachBaseContext`, so
        // `getSystemService` returns null and the service fails to construct.
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                keepStatusOnStop = false
                synchronized(this@DetourVpnService) {
                    recoveryStreak = 0
                    lastRecoveryAt = 0L
                }
                // Undo runs `su` and iptables. It must not block the main thread:
                // an ANR or a force-stop before the cleanup shell finishes leaves
                // the DNS redirect pointing at a dead responder. Finish the stop
                // on the IO scope, then let Android destroy the service.
                scope.launch {
                    teardown()
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_START -> start(
                intent.getStringExtra(EXTRA_MODE)
                    ?.let { runCatching { KernelState.Mode.valueOf(it) }.getOrNull() }
                    ?: KernelState.Mode.VPN,
            )
            ACTION_RESTART -> restart(
                intent.getStringExtra(EXTRA_MODE)
                    ?.let { runCatching { KernelState.Mode.valueOf(it) }.getOrNull() }
                    ?: KernelState.status.value.mode,
            )
        }
        // Not sticky on purpose. A restarted tunnel would come up without the
        // rule document the user had loaded, and relaying with the wrong rules
        // silently is worse than not relaying.
        return START_NOT_STICKY
    }

    private fun start(mode: KernelState.Mode) {
        keepStatusOnStop = false
        // Root mode is withheld for now — see [BuildFlags.ROOT_MODE]. The picker
        // and the restore already refuse it, but a console command, an old
        // `ACTION_START` extra or a stored setting can still name it, and reaching
        // `startRoot` would install the privileged edits this build deliberately
        // does not offer. Refused here, at the one place every start funnels
        // through.
        if (mode == KernelState.Mode.ROOT && !BuildFlags.ROOT_MODE) {
            fail(getString(R.string.err_root_removed), ErrorReport.Reason.UNKNOWN)
            return
        }
        if (engine != null || proxy != null || mitm != null) {
            KernelState.log(
                this@DetourVpnService,
                KernelState.LogEntry.Level.WARN,
                TAG,
                R.string.log_already_running,
            )
            return
        }
        KernelState.setStatus {
            it.copy(
                phase = KernelState.Phase.STARTING,
                mode = mode,
                message = null,
                failure = null,
                reportPath = null,
            )
        }
        // Promoting the service can be refused, and when it is, the tunnel cannot
        // run: everything below happens inside a foreground service, and Android
        // kills a background service that overstays. Android 12+ refuses a start
        // from the background (`ForegroundServiceStartNotAllowedException`) and
        // Android 14+ refuses one whose type the app is not allowed to use
        // (`SecurityException`); some vendor power savers do the same in their own
        // way. Letting either escape would crash the process instead of telling
        // the user the one thing that helps — allow background running.
        try {
            startForeground(NOTIFICATION_ID, notification(getString(R.string.home_state_connecting)))
        } catch (err: RuntimeException) {
            fail(
                getString(R.string.err_foreground_refused, err.message ?: err.javaClass.simpleName),
                ErrorReport.Reason.FOREGROUND,
            )
            return
        }
        // A new start supersedes whatever failed last time. The record exists to
        // explain a tunnel that is not running; this one is running now.
        Prefs.of(this).clearFailure()

        scope.launch {
            try {
                // The source follows the mode, and this is the one place that knows
                // the mode as an argument rather than as state. Root mode is pinned
                // to its own document — see [RuleSource.rootSource] for the
                // measurement that forces it — so the rule set the proxy is built on
                // is deliberately not the one the settings screen offers.
                val source = RuleSource.forMode(mode, Prefs.of(this@DetourVpnService).selectedSource)
                // Root mode goes through the fallback chain: its pinned document
                // is the only one that maps all its names to reachable upstreams,
                // but it is a third-party endpoint and the mode must not refuse to
                // start when it is gone. See `RulesRepository.loadRoot`.
                val document = if (mode == KernelState.Mode.ROOT) {
                    RulesRepository.loadRoot(this@DetourVpnService)
                } else {
                    RulesRepository.load(this@DetourVpnService, source = source)
                }
                KernelState.log(
                    this@DetourVpnService,
                    KernelState.LogEntry.Level.INFO,
                    TAG,
                    R.string.log_rules_loaded,
                    document.size / 1024,
                    source.id,
                )

                when (mode) {
                    KernelState.Mode.PROXY -> startProxy(document)
                    KernelState.Mode.VPN -> startVpn(document)
                    KernelState.Mode.ROOT -> startRoot(document)
                }
            } catch (err: Throwable) {
                fail(
                    err.message ?: err.javaClass.simpleName,
                    ErrorReport.Reason.RULES,
                )
            }
        }
    }

    /**
     * Tear the tunnel down and bring it straight back up, in one command.
     *
     * Deliberately not "send STOP, then send START". Those are two `startService`
     * calls whose ordering is the system's to decide, and `start()` returns early
     * and silently when an engine is already up — so a START that overtook its own
     * STOP would leave the user on the old settings with the button apparently
     * having worked. Here `teardown()` is synchronous (it joins the step loop), so
     * by the time `start` runs there is nothing left to collide with.
     *
     * The mode is carried through rather than re-chosen: this is "rebuild with the
     * same intent", and VPN consent is already granted, so asking for it again
     * would be wrong.
     */
    private fun restart(mode: KernelState.Mode) {
        teardown()
        start(mode)
    }

    /**
     * Watch for a new non-VPN Internet network while the VPN is running. The
     * callback never brings up a stopped tunnel and never handles the VPN's own
     * network. Callbacks arrive on a binder thread; the restart itself is
     * debounced on the service scope and runs only after a short settle time.
     */
    private fun startNetworkRecovery() {
        stopNetworkRecovery()
        val watchPolicy = Prefs.of(this)
        if (!watchPolicy.autoRecoverNetwork && !watchPolicy.hasNetworkScopedEgress) return
        val manager = getSystemService(ConnectivityManager::class.java) ?: return
        recoveryArmed = false
        lateinit var callback: ConnectivityManager.NetworkCallback
        callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = runCatching { manager.getNetworkCapabilities(network) }.getOrNull()
                val underlying = NetworkRecoveryPolicy.isUnderlyingInternet(
                    isVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true,
                    hasInternet = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true,
                )
                if (!underlying) return
                synchronized(this@DetourVpnService) {
                    if (recoveryCallback !== callback || !recoveryArmed) return
                    recoveryEpoch++
                    val epoch = recoveryEpoch
                    recoveryJob?.cancel()
                    recoveryJob = scope.launch {
                        delay(NetworkRecoveryPolicy.SETTLE_MS)
                        val stillCurrent = synchronized(this@DetourVpnService) {
                            recoveryCallback === callback && recoveryEpoch == epoch
                        }
                        if (!stillCurrent) return@launch
                        if (!Prefs.of(this@DetourVpnService).autoRecoverNetwork) {
                            // Network-scoped exits follow transport changes even when
                            // generic crash/network recovery is switched off.
                            KernelState.log(this@DetourVpnService, KernelState.LogEntry.Level.INFO, TAG, R.string.log_network_recovery)
                            restart(KernelState.Mode.VPN)
                            return@launch
                        }
                        val status = KernelState.status.value
                        val now = SystemClock.elapsedRealtime()
                        if (!NetworkRecoveryPolicy.mayRestart(
                                phase = status.phase,
                                mode = status.mode,
                                enabled = Prefs.of(this@DetourVpnService).autoRecoverNetwork,
                                lastRestartAtMillis = lastRecoveryAt,
                                nowMillis = now,
                                consecutiveRestarts = recoveryStreak,
                            )
                        ) return@launch
                        recoveryStreak = NetworkRecoveryPolicy.nextStreak(
                            lastRestartAtMillis = lastRecoveryAt,
                            nowMillis = now,
                            previousRestarts = recoveryStreak,
                        )
                        lastRecoveryAt = now
                        KernelState.log(
                            this@DetourVpnService,
                            KernelState.LogEntry.Level.INFO,
                            TAG,
                            R.string.log_network_recovery,
                        )
                        restart(KernelState.Mode.VPN)
                    }
                }
            }
        }
        try {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            manager.registerNetworkCallback(request, callback)
            recoveryCallback = callback
        } catch (err: RuntimeException) {
            KernelState.log(
                this,
                KernelState.LogEntry.Level.WARN,
                TAG,
                R.string.log_network_recovery_unavailable,
                err.javaClass.simpleName,
            )
            return
        }
        scope.launch {
            delay(NetworkRecoveryPolicy.ARM_GRACE_MS)
            synchronized(this@DetourVpnService) {
                if (recoveryCallback === callback) recoveryArmed = true
            }
        }
    }

    @Synchronized
    private fun stopNetworkRecovery() {
        recoveryEpoch++
        recoveryArmed = false
        recoveryJob?.cancel()
        recoveryJob = null
        val callback = recoveryCallback
        recoveryCallback = null
        if (callback != null) {
            runCatching {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(callback)
            }
        }
    }

    /** Classify the live non-VPN Internet transport for exit preferences. */
    private fun activeTransportLabel(): String? {
        val manager = getSystemService(ConnectivityManager::class.java) ?: return null
        val candidates = runCatching { manager.allNetworks }.getOrNull()?.toList() ?: return null
        val transports = candidates.mapNotNull { network ->
            val caps = runCatching { manager.getNetworkCapabilities(network) }.getOrNull() ?: return@mapNotNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return@mapNotNull null
            when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
                else -> "other"
            }
        }
        return transports.firstOrNull { it == "ethernet" }
            ?: transports.firstOrNull { it == "wifi" }
            ?: transports.firstOrNull { it == "cellular" }
            ?: transports.firstOrNull()
    }

    /**
     * The mode that needs neither TUN nor root.
     *
     * No tunnel, no `VpnService` consent, no protector — the kernel simply listens
     * on a local port and relays what it is asked for, whether that is a `CONNECT`
     * tunnel or a plain-HTTP request. Domains outside the rule set are relayed
     * too, going out directly rather than being refused. What this mode cannot do
     * is capture traffic the app did not send it, so the user has to point
     * something at the proxy's port.
     *
     * The kernel settings document is deliberately not read here: [Kernel.startProxy]
     * takes rules and nothing else, so the network parameters on the settings
     * screen apply to VPN mode only. The home screen's proxy card says so.
     */
    private suspend fun startProxy(document: ByteArray) {
        val started = Kernel.startProxy(Prefs.of(this).proxyPort, document)
        proxy = started
        KernelState.setStatus {
            it.copy(
                phase = KernelState.Phase.ON,
                sinceMillis = System.currentTimeMillis(),
                proxyPort = started.port,
            )
        }
        KernelState.log(
            this@DetourVpnService,
            KernelState.LogEntry.Level.INFO,
            TAG,
            R.string.log_proxy_listening,
            started.port,
        )
        updateNotification(getString(R.string.home_state_on))
        // Nothing to step: the proxy owns its own accept loop and per-connection
        // threads. Only the counters need sampling, which is what this loop is.
        runProxyLoop()
    }

    private suspend fun startVpn(document: ByteArray) {
        // The MTU is read **once, into a local**, and both consumers are handed
        // that one value: [establish] for the interface, and the settings
        // document for the kernel. Holding a single [Prefs] instance is not
        // enough — `prefs.mtu` is a live property, so reading it twice is two
        // reads, and an `updateMtu` landing between them would put the interface
        // and the kernel back on different numbers, which is the bug this is
        // here to prevent. [establish] records what that disagreement costs.
        val prefs = Prefs.of(this)
        val mtu = prefs.mtu

        val descriptor = establish(mtu)
            ?: run { fail(getString(R.string.home_no_permission), ErrorReport.Reason.PERMISSION); return }

        // Without this the settings screen is a list of switches that change
        // nothing: the engine was built on `StackConfig::default()` and no
        // amount of writing to `SharedPreferences` reached it.
        //
        // Held in a local rather than passed inline because the same string is
        // recorded as "what the engine is using": two calls to
        // [Prefs.kernelSettingsJson] are two snapshots, and a row edited between
        // them would be recorded as applied when the kernel never saw it.
        val settings = prefs.kernelSettingsJson(mtu, activeTransportLabel())

        // The protector is the whole reason this C ABI exists: it is how the
        // kernel's own upstream sockets stay out of the tunnel it just created.
        // Measured without it on this emulator: sixteen client connections
        // produced `tcp_open=2048` and not one byte came back.
        engine = Kernel.create(
            tunFd = descriptor.fd,
            name = INTERFACE,
            rules = document,
            protector = ::protectSocket,
            settings = settings,
        )
        tunnel = descriptor
        // Active exit health belongs to this exact engine generation. The
        // prober only posts protected proxy-handshake results; the native run
        // loop owns circuit transitions. Cancel before freeing in teardown.
        engine?.let { running ->
            probeJob?.cancel()
            probeJob = scope.launch {
                ExitHealthProber.run(this@DetourVpnService, prefs, running)
            }
        }
        // Recorded only once the engine exists. `applied` means "the running
        // engine is using this", and a create that threw must not be able to
        // claim otherwise.
        prefs.recordAppliedKernelSettings(settings)
        // Measured address health is an ordering hint, never a routing policy:
        // restoring it cannot admit a new domain or override a rule. The Rust
        // pool validates the file, advances TTLs/cooldowns by the wall-clock
        // downtime and clears leases that belonged to the previous process.
        HealingStore.load(filesDir)?.let { saved ->
            val restored = engine?.restoreHealingState(saved.state, saved.elapsedMs) ?: -1
            if (restored < 0) Log.w(TAG, "Persisted address-health snapshot was rejected; learning afresh")
        }

        // The read-only snapshot the rules screen asks for. Registered here,
        // after the engine exists, and cleared in `teardown`/`fail` — the
        // lambda reads the field on every call rather than capturing a value,
        // so it can never outlive the engine it points at. A screen that held
        // the engine directly would be holding a freed native handle the
        // moment the tunnel stops.
        KernelState.ipStats = { engine?.ipStats() }

        KernelState.setStatus {
            it.copy(phase = KernelState.Phase.ON, sinceMillis = System.currentTimeMillis())
        }
        KernelState.log(
            this@DetourVpnService,
            KernelState.LogEntry.Level.INFO,
            TAG,
            R.string.log_kernel_started_vpn,
        )
        updateNotification(getString(R.string.home_state_on))
        startNetworkRecovery()

        runLoop()
    }

    /**
     * The mode that needs root instead of consent.
     *
     * Nothing here is a tunnel. The kernel starts a TLS-terminating reverse proxy
     * on a free loopback port, and the *system* is pointed at it three ways by
     * [RootHelper]: intercepted names are written into the hosts file at
     * [RootHelper.REDIRECT_ADDRESS], an iptables rule rewrites port 443 to that
     * address to the proxy's port, and the proxy's CA is installed into the
     * device trust store so clients accept what it mints.
     *
     * **The order matters and is why this is not folded into one call.** The
     * proxy has to be listening before the redirect points at it — a redirect to
     * a closed port turns every intercepted connection into a reset — and the CA
     * is only knowable once the proxy has loaded it from disk, which happens
     * inside [Kernel.startMitm]. So the proxy starts first, its certificate is
     * read out, and only then is the system changed.
     *
     * Every failure from here on calls [fail], which restores the system and
     * closes the proxy, so a half-installed state is not reachable: either the
     * three edits are all in place and the mode is up, or none of them are.
     */
    private suspend fun startRoot(document: ByteArray) {
        val session = RootHelper.open(this)
            ?: run { fail(getString(R.string.root_unavailable), ErrorReport.Reason.ROOT_UNAVAILABLE); return }
        rootSession = session

        val caDir = File(filesDir, MITM_CA_DIR).apply { mkdirs() }
        val started = try {
            // Port 0: the kernel picks a free one. The proxy cannot bind 443 —
            // measured `ip_unprivileged_port_start = 1024` — so a fixed port would
            // only ever be a second way to collide.
            Kernel.startMitm(0, document, caDir.absolutePath)
        } catch (err: Throwable) {
            fail(err.message ?: err.javaClass.simpleName, ErrorReport.Reason.MITM)
            return
        }
        mitm = started

        val caPem = started.caPem()
        if (caPem == null) {
            fail(getString(R.string.root_ca_failed), ErrorReport.Reason.ROOT_INSTALL)
            return
        }

        val names = RootHelper.domainsOf(this@DetourVpnService, document)

        // Bound *before* the redirect that points at it exists. `start()` answers
        // null when the socket cannot be bound, and then no redirect is installed
        // at all — DNS keeps working exactly as it did rather than being pointed
        // at a port nothing listens on.
        val responder = DnsRedirect(this@DetourVpnService, names.toSet())
        val dnsPort = responder.start()
        dnsRedirect = if (dnsPort != null) responder else null

        val error = session.apply(caPem, names, started.port, dnsPort)
        if (error != null) {
            fail(error, ErrorReport.Reason.ROOT_INSTALL)
            return
        }

        KernelState.setStatus {
            it.copy(
                phase = KernelState.Phase.ON,
                sinceMillis = System.currentTimeMillis(),
                proxyPort = started.port,
            )
        }
        KernelState.log(
            this@DetourVpnService,
            KernelState.LogEntry.Level.INFO,
            TAG,
            R.string.log_kernel_started_root,
            names.size,
            RootHelper.REDIRECT_ADDRESS,
            started.port,
        )
        updateNotification(getString(R.string.home_state_on))
        runRootLoop()
    }

    /**
     * Build and claim the tunnel.
     *
     * **The public address space is routed in, and the kernel decides.** The
     * obvious alternative — installing one route per rule address — does not work:
     * the merged rule set carries around 180,000 addresses, and each `addRoute` is
     * a binder call to the system server. Measured on this emulator, the service
     * never finished starting.
     *
     * So the tunnel claims the public prefixes (see [PUBLIC_ROUTES]) and the
     * decision moves to where it belongs. The kernel already knows how to make it:
     * `plan()` returns rule addresses for a listed domain and `direct` for anything
     * else, and both end up as an ordinary socket. The cost is that unlisted
     * traffic also crosses userspace — which is inherent to any userspace VPN, and
     * is the price of not having to enumerate the ruleset into the routing table.
     *
     * Private destinations are **left out of the claim** rather than claimed and
     * then refused. That distinction is not a refinement: `can_relay` refuses them,
     * and a refused flow is reset at the SYN, so claiming them made every LAN
     * destination unreachable while the tunnel was up. [PUBLIC_ROUTES] carries the
     * measurement and the reason the list is what it is.
     *
     * The app itself is excluded, or the tunnel would capture the very
     * connections the kernel makes to reach the rule addresses.
     *
     * [mtu] is the **user's** number, and it has to be the same one the kernel
     * is handed. Two different things are sized by it and they have to agree:
     * the interface MTU is what the device's own IP stack uses to decide how big
     * a packet it may hand to `tun0`, while `StackConfig.mtu` sizes the buffer
     * the kernel reads those packets into (`engine.rs` allocates
     * `mtu.max(576) + 128`, which is why the floor matters here too).
     *
     * This was a constant 1500 while the settings screen wrote `prefs.mtu`, so
     * the two could disagree — and the read buffer was the smaller one. Measured
     * on the emulator: after `set mtu 1300`, `ip link show tun0` still reported
     * `mtu 1500`, while the kernel had been told 1300 and sized its buffer at
     * 1428. `read_fd` is a single `read()` with no truncation check (`tun.rs`),
     * so any frame above the buffer length is silently cut to it and the IP
     * header's `total_length` still claims the original size. Below `mtu` 1372
     * the buffer cannot hold a maximum-size frame at all, and the settings row
     * that reaches it steps by 100 from a default of 1500 — two taps down is
     * enough. That is why the MTU is threaded through from one read of [Prefs]
     * rather than defaulted here.
     */
    private fun establish(mtu: Int): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(mtu)
            .addAddress(TUNNEL_ADDRESS, TUNNEL_PREFIX)
            // The kernel answers DNS from the rule set, so the tunnel has to be
            // the resolver the system hands out.
            .addDnsServer(TUNNEL_DNS)

        // Per-app routing is applied before the interface is established: the
        // package list is part of the VPN consent, not a runtime firewall rule.
        // Keep going if an app was uninstalled after it was selected.
        val splitPlan = SplitTunnelStore.getPlan(this)
        val splitRouting = splitPlan.routing(packageName)
        var allowedAdded = 0
        for (pkg in splitRouting.allowed) {
            try {
                builder.addAllowedApplication(pkg)
                allowedAdded++
            } catch (_: PackageManager.NameNotFoundException) {
                KernelState.log(this, KernelState.LogEntry.Level.WARN, TAG, R.string.log_split_tunnel_skipped, pkg)
            }
        }
        // An include list whose apps have all been uninstalled would otherwise
        // leave Builder with no allowed packages, which Android interprets as
        // "route every app". Fall back explicitly to normal full-device VPN
        // routing instead. If at least one allowed app remains, Android excludes
        // every other app (including Detour) on its own.
        if (splitPlan.mode == SplitTunnelMode.INCLUDE && splitRouting.allowed.isNotEmpty() && allowedAdded == 0) {
            builder.addDisallowedApplication(packageName)
            KernelState.log(this, KernelState.LogEntry.Level.WARN, TAG, R.string.log_split_tunnel_allowlist_empty)
        }
        for (pkg in splitRouting.disallowed) {
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: PackageManager.NameNotFoundException) {
                KernelState.log(this, KernelState.LogEntry.Level.WARN, TAG, R.string.log_split_tunnel_skipped, pkg)
            }
        }

        // The public space, one prefix at a time. [PUBLIC_ROUTES] explains why the
        // private ranges are left out of the claim rather than claimed and refused.
        for ((address, prefix) in PUBLIC_ROUTES) {
            builder.addRoute(address, prefix)
        }
        // Global unicast only, for the same reason `PUBLIC_ROUTES` exists: `::/0`
        // also claims ULA (`fc00::/7`) and link-local (`fe80::/10`), which `is_lan`
        // refuses — so the same reset would land on every IPv6 LAN destination.
        builder.addRoute("2000::", 3)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        KernelState.log(
            this@DetourVpnService,
            KernelState.LogEntry.Level.INFO,
            TAG,
            R.string.log_vpn_takeover,
        )
        return builder.establish()
    }

    /**
     * The step loop, with the counters sampled on two independent cadences.
     *
     * **These are two different things and are deliberately not merged.** The rate
     * is a derivative: sampled once a second it is a number nobody can watch move,
     * so it keeps its own fine tick regardless of what the settings screen says.
     * The counters published to the UI are a *report*, and `statsIntervalSeconds`
     * (1–60 s) is how often the user wants one produced — that is the knob the
     * "统计输出间隔" row actually owns.
     *
     * Driving both from the report interval would make the speed display stutter
     * once a second; driving both from the rate tick would make the setting do
     * nothing. One `stats()` call per tick serves both, so the kernel is still
     * asked for its counters only when at least one of the two is due.
     */
    private suspend fun runLoop() {
        loop?.cancel()
        loop = scope.launch {
            var lastRateSample = 0L
            var lastReport = 0L
            var previous = Kernel.Stats()
            var previousAt = System.currentTimeMillis()

            while (isActive) {
                val current = engine ?: break
                // The wait itself follows the live power profile: short when
                // foreground traffic wants a responsive UI, longer while the
                // screen is off or Saver is active. New readiness still wakes
                // the poll early; this is a ceiling, not a sleep.
                val power = PowerRuntime.profile(this@DetourVpnService)
                if (current.step(power.rustMaxWaitMs.toInt()) < 0) {
                    fail(Kernel.lastError() ?: getString(R.string.err_kernel_error), ErrorReport.Reason.KERNEL)
                    break
                }

                // Re-read every tick so moving the "统计输出间隔" stepper changes a
                // running tunnel rather than only the next one. A settings read is a
                // volatile load and a snapshot read; the `step` above is the
                // expensive call by orders of magnitude.
                val reportIntervalMs = PowerPolicy.effectiveStatsIntervalMs(
                    Prefs.of(this@DetourVpnService).statsIntervalSeconds,
                    power,
                )

                val now = System.currentTimeMillis()
                val rateDue = now - lastRateSample >= power.uiSampleMs
                val reportDue = now - lastReport >= reportIntervalMs
                if (!rateDue && !reportDue) continue

                val stats = current.stats() ?: continue

                if (rateDue) {
                    lastRateSample = now
                    val elapsed = (now - previousAt).coerceAtLeast(1)
                    Rate.update(
                        down = (stats.bytesToClient - previous.bytesToClient) * 1000 / elapsed,
                        up = (stats.bytesToUpstream - previous.bytesToUpstream) * 1000 / elapsed,
                    )
                    previous = stats
                    previousAt = now
                }
                if (reportDue) {
                    lastReport = now
                    KernelState.setStats(stats)
                }
            }
        }
    }

    /**
     * The counters loop for root mode.
     *
     * Root mode has no tunnel, so there is no `step()` to pace this — the proxy
     * runs on its own threads inside this process and there is nothing to drive.
     * The loop therefore sleeps rather than blocks, and [PROXY_POLL_INTERVAL_MS] is
     * what keeps it off a core.
     *
     * Same two cadences as [runLoop], for the same reasons: the rate is a
     * derivative and has to be sampled finely to be watchable, while the counters
     * the UI shows are a report the user sets the interval for.
     *
     * The tunnel's own counters are published as well, carrying only the two
     * fields the home screen reads. Every other field there describes the tunnel —
     * flows, DNS, listeners — and root mode has none of them, so zero is the
     * honest answer rather than a placeholder.
     */
    private suspend fun runRootLoop() {
        loop?.cancel()
        loop = scope.launch {
            var lastRateSample = 0L
            var lastReport = 0L
            var lastHostsCheck = 0L
            var previous = Kernel.MitmStats()
            var previousAt = System.currentTimeMillis()

            while (isActive) {
                val current = mitm ?: break
                val power = PowerRuntime.profile(this@DetourVpnService)

                // Re-read every tick so moving the "统计输出间隔" stepper changes a
                // running proxy rather than only the next one, exactly as the
                // tunnel's loop does.
                val reportIntervalMs = PowerPolicy.effectiveStatsIntervalMs(
                    Prefs.of(this@DetourVpnService).statsIntervalSeconds,
                    power,
                )

                val now = System.currentTimeMillis()

                // Ahead of the early `continue` below, and on its own cadence: a
                // clobbered hosts file has to be noticed even when neither the rate
                // nor the report is due. Root mode's one silent failure — the block
                // removed by another app, the mode still reporting itself connected
                // while hijacking nothing — is what this looks for; see
                // `RootHelper.Session.reapplyHostsIfClobbered`.
                if (now - lastHostsCheck >= power.rootHostsCheckMs) {
                    lastHostsCheck = now
                    val session = rootSession
                    if (session != null && !session.hostsIntact()) {
                        val repaired = session.reapplyHostsIfClobbered()
                        KernelState.log(
                            this@DetourVpnService,
                            if (repaired) KernelState.LogEntry.Level.WARN
                            else KernelState.LogEntry.Level.ERROR,
                            TAG,
                            if (repaired) R.string.log_hosts_clobbered_repaired
                            else R.string.log_hosts_clobbered_unrepaired,
                        )
                    }
                }

                val rateDue = now - lastRateSample >= power.uiSampleMs
                val reportDue = now - lastReport >= reportIntervalMs
                if (!rateDue && !reportDue) {
                    delay(power.proxyPollMs)
                    continue
                }

                val stats = current.stats()
                if (stats == null) {
                    delay(power.proxyPollMs)
                    continue
                }

                if (rateDue) {
                    lastRateSample = now
                    val elapsed = (now - previousAt).coerceAtLeast(1)
                    Rate.update(
                        down = (stats.bytesToClient - previous.bytesToClient) * 1000 / elapsed,
                        up = (stats.bytesToUpstream - previous.bytesToUpstream) * 1000 / elapsed,
                    )
                    previous = stats
                    previousAt = now
                }
                if (reportDue) {
                    lastReport = now
                    KernelState.setMitmStats(stats)
                    KernelState.setStats(
                        Kernel.Stats(
                            bytesToUpstream = stats.bytesToUpstream,
                            bytesToClient = stats.bytesToClient,
                        ),
                    )
                }
                delay(power.proxyPollMs)
            }
        }
    }

    /**
     * The counters loop for the no-root proxy.
     *
     * The same shape as [runRootLoop] and for the same reasons: there is no
     * `step()` to pace it, so it sleeps; and it runs the two cadences the home
     * screen needs — a fine one for the rate, the user's interval for the
     * counters.
     *
     * The tunnel's own counters are published beside the proxy's, carrying only
     * the two byte fields the home screen reads. Every other field there
     * describes the tunnel, which this mode does not have, so zero is the honest
     * answer rather than a placeholder.
     */
    private suspend fun runProxyLoop() {
        loop?.cancel()
        loop = scope.launch {
            var lastRateSample = 0L
            var lastReport = 0L
            var previous = Kernel.ProxyStats()
            var previousAt = System.currentTimeMillis()

            while (isActive) {
                val current = proxy ?: break
                val power = PowerRuntime.profile(this@DetourVpnService)

                // Re-read every tick so moving the "统计输出间隔" stepper changes a
                // running proxy rather than only the next one, exactly as the
                // tunnel's and root mode's loops do.
                val reportIntervalMs = PowerPolicy.effectiveStatsIntervalMs(
                    Prefs.of(this@DetourVpnService).statsIntervalSeconds,
                    power,
                )

                val now = System.currentTimeMillis()
                val rateDue = now - lastRateSample >= power.uiSampleMs
                val reportDue = now - lastReport >= reportIntervalMs
                if (!rateDue && !reportDue) {
                    delay(power.proxyPollMs)
                    continue
                }

                val stats = current.stats()
                if (stats == null) {
                    delay(power.proxyPollMs)
                    continue
                }

                if (rateDue) {
                    lastRateSample = now
                    val elapsed = (now - previousAt).coerceAtLeast(1)
                    Rate.update(
                        down = (stats.bytesToClient - previous.bytesToClient) * 1000 / elapsed,
                        up = (stats.bytesToUpstream - previous.bytesToUpstream) * 1000 / elapsed,
                    )
                    previous = stats
                    previousAt = now
                }
                if (reportDue) {
                    lastReport = now
                    KernelState.setProxyStats(stats)
                    KernelState.setStats(
                        Kernel.Stats(
                            bytesToUpstream = stats.bytesToUpstream,
                            bytesToClient = stats.bytesToClient,
                        ),
                    )
                }
                delay(power.proxyPollMs)
            }
        }
    }

    /**
     * Swap in a freshly filtered document without disturbing running flows.
     *
     * Called when a rule switch moves while the tunnel is up. `replace_rules`
     * exists for exactly this: a flow already in flight is carrying bytes for an
     * address the old document chose, and cutting it off to apply a settings
     * change would turn "I switched a group off" into "my download died".
     *
     * Both modes are handled, because both can be up when a switch moves. The
     * earlier version only knew about [engine], so in proxy mode the reload
     * returned early and the switch stayed decoration until a reconnect — the
     * exact symptom the reload exists to prevent.
     */
    fun reloadRules() {
        val tunnel = engine
        val relay = proxy
        val root = mitm
        if (tunnel == null && relay == null && root == null) return
        scope.launch {
            try {
                // No source passed, deliberately: this reloads "the document the
                // running mode uses". Root mode has to go through the same
                // fallback chain its start used, or a rule switch after a
                // fallback would silently pin it back to the dead source.
                val document = if (root != null) {
                    RulesRepository.loadRoot(this@DetourVpnService, forceRefresh = false)
                } else {
                    RulesRepository.load(this@DetourVpnService, forceRefresh = false)
                }
                val applied = when {
                    tunnel != null -> tunnel.replaceRules(document)
                    relay != null -> relay.replaceRules(document)
                    root != null -> root.replaceRules(document)
                    else -> false
                }
                // Root mode is two edits, and the proxy's rules are only one of
                // them. The names the system is told to send here live in the
                // hosts file, so a rule switch that is not written there would
                // leave the proxy filtering a set it no longer agrees with — a
                // domain switched on would never arrive, and one switched off
                // would keep arriving and be refused.
                if (root != null) {
                    val names = RootHelper.domainsOf(this@DetourVpnService, document)
                    rootSession?.setNames(names)
                    // The responder holds its own copy of the names; a rule switch
                    // that only moved the hosts file would leave DNS answering the
                    // old set. Same document, both halves.
                    dnsRedirect?.updateNames(names.toSet())
                }
                if (applied) {
                    KernelState.log(
                        this@DetourVpnService,
                        KernelState.LogEntry.Level.INFO,
                        TAG,
                        R.string.log_rules_hot_swapped,
                        document.size / 1024,
                    )
                } else {
                    KernelState.log(
                        this@DetourVpnService,
                        KernelState.LogEntry.Level.ERROR,
                        TAG,
                        R.string.log_rules_hot_swap_rejected,
                        Kernel.lastError(),
                    )
                }
            } catch (err: Throwable) {
                KernelState.log(
                    this@DetourVpnService,
                    KernelState.LogEntry.Level.ERROR,
                    TAG,
                    R.string.log_rules_reload_failed,
                    err.message,
                )
            }
        }
    }

    /**
     * Called by the kernel for every upstream socket, before it connects.
     *
     * `super.protect`, not `protect`: this method shadows the `VpnService` one,
     * and calling it by name would recurse until the stack ran out.
     *
     * Returning false makes the kernel abandon that connection rather than hand
     * the socket back to the tunnel.
     */
    private fun protectSocket(fd: Int): Boolean = protect(fd)

    /**
     * A scoped handle on the run loop, so stopping actually waits for it.
     *
     * `loop?.cancel()` is not enough and never was. Cancellation is cooperative:
     * it sets a flag and returns, while the coroutine may be several frames deep
     * inside `step()` — which blocks for up to a hundred milliseconds waiting for
     * a packet, and on the way through it calls the protector, which is a JNI
     * call into `VpnService.protect`. Freeing the engine while that is in flight
     * is a use-after-free, and on this device it was a hard crash:
     *
     *     signal 11 (SIGSEGV), fault addr 0x20
     *       #00 libwatt_ffi.so BoxedProtector::protect+7
     *       #01 libwatt_ffi.so TcpRelay::service
     *       #02 libwatt_ffi.so Engine::step
     *
     * The same window double-released the protector's JNI global reference,
     * which surfaced separately as `decStrong() called too many times` on the
     * JVM's reference-queue thread — a crash the app had been blamed for without
     * anyone connecting it to this one.
     *
     * So teardown has to *join*, and the join is this function. It is bounded:
     * a step returns within a hundred milliseconds and `Job.join` observes the
     * cancellation, so a healthy loop comes back quickly. The bound exists so a
     * loop that somehow will not stop leaves a log line and a leaked engine
     * rather than a hang on exit — the same trade the Rust side makes.
     */
    private suspend fun stopLoop() {
        val running = loop ?: return
        loop = null
        running.cancel()
        val stopped = withTimeoutOrNull(LOOP_STOP_TIMEOUT_MS) { running.join() }
        if (stopped == null) {
            KernelState.log(
                this@DetourVpnService,
                KernelState.LogEntry.Level.WARN,
                TAG,
                R.string.log_loop_stop_timeout,
                LOOP_STOP_TIMEOUT_MS,
            )
        }
    }

    /**
     * Capture the running kernel's measured health before its handle is freed.
     * Only VPN mode has such an engine; proxy/root paths return without a file.
     * Failure to persist is diagnostic noise, never a reason to keep a tunnel
     * alive or to turn a clean disconnect into an error screen.
     */
    private fun persistHealing() {
        val running = engine ?: return
        val state = running.exportHealingState() ?: return
        if (!HealingStore.save(filesDir, state)) Log.w(TAG, "Address health will not carry over to the next start")
    }

    @Synchronized
    private fun teardown() {
        // `runBlocking` because the callers are the STOP intent, `onRevoke`, and
        // `onDestroy` -- all of which are already off the main thread's hot path
        // and none of which returns a value anyone waits on. The wait is the
        // point. The STOP path is the reason this runs twice in a row
        // (`teardown()` then `stopSelf()` -> `onDestroy`).
        //
        // Everything below is idempotent except the log line, which is why "was
        // anything running" has to be read *before* `stopLoop()` clears `loop`:
        // logging unconditionally reported two disconnects for one, and reported
        // a disconnect after a start that never succeeded.
        stopNetworkRecovery()
        val wasRunning = loop != null || engine != null || proxy != null ||
            mitm != null || rootSession != null || tunnel != null
        runBlocking { stopLoop() }
        persistHealing()
        probeJob?.cancel()
        probeJob = null
        engine?.close()
        engine = null
        // Cleared with the engine, so the hook's presence means "there is an
        // engine to ask". The lambda would already answer null here, but
        // leaving a closure that can never say anything is a lie about what is
        // running, and the next reader of this field has to be able to trust
        // that.
        KernelState.ipStats = null
        // The system is put back **before** the proxy is closed, and the order is
        // not cosmetic: the redirect still points at the proxy's port until it is
        // removed, so closing the proxy first leaves a window in which intercepted
        // connections are redirected to a closed port and reset.
        // Keep the responder alive unless restore has **verified** that our
        // iptables rules and bind mounts are gone. Closing it after an ignored
        // timeout is what turned a failed cleanup into a whole-device DNS outage:
        // the UDP/53 jump stayed behind and sent every query to a closed socket.
        // On failure both fields stay set so `onDestroy` retries; a live responder
        // still answers DNS in the meantime.
        val restored = rootSession?.restore() ?: true
        if (restored) {
            rootSession = null
            // After the restore, never before: `restore` is what removes the
            // redirect pointing at this socket, and closing the socket first would
            // leave a window where every query is sent to a closed port.
            dnsRedirect?.stop()
            dnsRedirect = null
        }
        mitm?.close()
        mitm = null
        proxy?.close()
        proxy = null
        // Closing the descriptor is what actually tears the tunnel down; the
        // kernel only ever adopted it. After the join, because the engine reads
        // from it.
        runCatching { tunnel?.close() }
        tunnel = null
        // A failure has already told the user why; resetting here would erase the
        // one thing the screen needs to show. Every other exit resets.
        val keepStatus = keepStatusOnStop
        keepStatusOnStop = false
        if (!keepStatus) {
            KernelState.reset(KernelState.status.value.mode)
        }
        // `applied` describes a running engine. There is none once this returns,
        // and leaving the old document behind would make the next comparison a
        // comparison against a tunnel that no longer exists.
        Prefs.of(this).recordAppliedKernelSettings("")
        if (wasRunning) {
            KernelState.log(
                this@DetourVpnService,
                KernelState.LogEntry.Level.INFO,
                TAG,
                R.string.log_disconnected,
            )
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    /**
     * The one exit for a start that did not work.
     *
     * The report is written **before** the status changes: it reads the state the
     * failure happened in, and the status write is what makes the home screen offer
     * the export, so writing afterwards would race the screen that offers it. A
     * failed write costs the file, not the failure — `write` returns null and the
     * suggestion is shown anyway.
     */
    private fun fail(
        message: String,
        reason: ErrorReport.Reason = ErrorReport.Reason.UNKNOWN,
    ) {
        val report = ErrorReport.write(this, KernelState.status.value.mode, message, reason)
        // Before the status write, and durably: the process is on its way down and
        // the home screen has to be able to explain this after it is restarted —
        // see `Prefs.lastFailure`.
        runCatching { Prefs.of(this).recordFailure(message, reason) }
        KernelState.setStatus {
            it.copy(
                phase = KernelState.Phase.ERROR,
                message = message,
                failure = reason,
                reportPath = report?.absolutePath,
            )
        }
        KernelState.log(KernelState.LogEntry.Level.ERROR, TAG, message)
        // `fail` is called *from* the run loop, so it must not join it — joining
        // the coroutine that is calling you is a deadlock. Cancelling is right
        // here and the loop is already on its way out; the free below is what
        // has to be safe, and the Rust-side claim is what makes it so.
        loop?.cancel()
        loop = null
        persistHealing()
        engine?.close()
        engine = null
        KernelState.ipStats = null
        KernelState.setMitmStats(null)
        KernelState.setProxyStats(null)
        // The same restore the stop path runs, and for the same reason: a failure
        // after `apply` returned is still a failure with the system already
        // changed, and the only acceptable end state is "as it was found".
        val restored = rootSession?.restore() ?: true
        if (restored) {
            rootSession = null
            // As in `teardown`: no responder is closed until the redirects that
            // point at it are verified gone.
            dnsRedirect?.stop()
            dnsRedirect = null
        }
        mitm?.close()
        mitm = null
        proxy?.close()
        proxy = null
        runCatching { tunnel?.close() }
        tunnel = null
        // The tunnel is gone and there is nothing left to supervise. Keeping the
        // service in the foreground would hold a notification and a process open
        // for no work; `keepStatusOnStop` carries the failure across the stop so
        // the home screen can still show it.
        keepStatusOnStop = true
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onRevoke() {
        // The system takes the tunnel away when another VPN is selected. Nothing
        // to do but stop cleanly and say so.
        KernelState.log(
            this@DetourVpnService,
            KernelState.LogEntry.Level.WARN,
            TAG,
            R.string.log_vpn_revoked,
        )
        teardown()
        // The system stops the tunnel silently: `onRevoke` is called when another
        // VPN is selected, and the only visible trace used to be that the home
        // screen stopped saying "connected". Users read that as a bug rather than
        // as "something else took the tunnel". A one-shot notification is the
        // smallest way to say which it was.
        notifyRevoked()
        stopSelf()
    }

    /**
     * Post a dismissible note that the system withdrew the tunnel.
     *
     * Deliberately a separate notification from the ongoing one: that one is
     * removed by [teardown], and reusing its id would make this note vanish with
     * it. `setOngoing(false)` and `setAutoCancel(true)` because there is nothing
     * left to supervise — this is an explanation, not a status indicator.
     */
    private fun notifyRevoked() {
        val open = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val note = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.notification_vpn_revoked))
            .setOngoing(false)
            .setAutoCancel(true)
            .setContentIntent(open)
            .build()
        runCatching {
            getSystemService(NotificationManager::class.java)?.notify(REVOKED_NOTIFICATION_ID, note)
        }
    }

    override fun onDestroy() {
        instance = null
        teardown()
        scope.cancel()
        super.onDestroy()
    }

    // --- notification ----------------------------------------------------------

    private fun createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_ID,
                getString(R.string.nav_home),
                // Low: a status indicator, not something that should make a sound.
                NotificationManager.IMPORTANCE_LOW,
            ).apply { setShowBadge(false) },
        )
    }

    private fun notification(text: String): Notification {
        val open = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_download_done)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(open)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, notification(text))
    }

    companion object {
        private const val TAG = "DetourVpn"
        private const val NOTIFICATION_ID = 1

        /**
         * The "the system took the tunnel" note, separate from [NOTIFICATION_ID]
         * so [teardown] removing the ongoing notification cannot remove it too.
         */
        private const val REVOKED_NOTIFICATION_ID = 2
        private const val CHANNEL_ID = "detour.tunnel"
        /**
         * How often the rate is recomputed.
         *
         * Fixed at half a second on purpose: this is the display's refresh rate,
         * not a user setting. The row that *is* a setting — "统计输出间隔" — is how
         * often the counters are published, and the two are read separately in
         * [runLoop].
         */
        private const val RATE_SAMPLE_INTERVAL_MS = 500L

        /**
         * How long the counters loop of a proxy mode sleeps between reads.
         *
         * `runLoop` has no equivalent because `step()` blocks and paces it. The
         * root-mode and no-root proxy loops only read atomics, so without a sleep
         * they would spin a core for no information.
         */
        private const val PROXY_POLL_INTERVAL_MS = 200L

        /**
         * How often root mode checks that its `/etc/hosts` block is still there.
         *
         * The read itself is free — the file is world-readable, so no `su` is
         * involved — which is what makes polling the right shape here. The repair
         * behind it costs one `su`, and a rewrite by another app is not a race
         * against anything, so five seconds is well inside the time it takes a user
         * to notice a page not loading.
         */
        private const val HOSTS_CHECK_INTERVAL_MS = 5_000L

        /**
         * How long the teardown waits for the step loop to leave `step()`.
         *
         * A blocking step returns within a hundred milliseconds, so this is an
         * order of magnitude of headroom. It is not zero because a step really
         * can be inside a JNI call, and it is not unbounded because a loop that
         * will not stop must not turn "close the app" into "the app hangs".
         */
        private const val LOOP_STOP_TIMEOUT_MS = 2_000L

        private const val INTERFACE = "detour0"

        /**
         * Where the root-mode CA certificate and key live.
         *
         * App-private, and stable across runs: the kernel loads the authority from
         * here rather than minting a new one, which is what lets the device trust
         * one anchor and keep trusting it. A directory that moved would be a new
         * authority the device has never accepted.
         */
        private const val MITM_CA_DIR = "mitm-ca"

        // 198.18.0.0/15 is reserved for benchmarking by RFC 2544 and is not
        // routable, which makes it a safe private identity for the tunnel.
        private const val TUNNEL_ADDRESS = "198.18.0.1"
        private const val TUNNEL_PREFIX = 15
        private const val TUNNEL_DNS = "198.18.0.2"

        /**
         * The public address space, as the complement of what the kernel refuses.
         *
         * **Why not `0.0.0.0/0`.** Claiming everything also claims the private
         * ranges, and the kernel then has to dispose of flows it will never relay:
         * `Planner::can_relay` refuses loopback, link-local, the RFC 1918 blocks and
         * multicast, and the SYN path answers a refused flow with a RST. So a
         * third-party app talking to a NAS, a printer or a resolver on the same
         * Wi-Fi got `ECONNREFUSED` in ~2 ms whenever the tunnel was up. Measured on
         * the emulator: six LAN destinations across `172.16/12`, `192.168/16` and
         * `10/8` each added exactly one to `tcp_flows_rejected` while `tcp_opened`
         * stayed flat — the reset is sent from `feed()` before any flow object
         * exists. UDP is refused the same way (`udp.rs`), answered with an ICMP port
         * unreachable, so a LAN resolver and mDNS were unreachable too.
         *
         * **What the list is.** The complement of the kernel's refusal set —
         * `0.0.0.0/8`, `10/8`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`,
         * `224/4` — so both layers agree on which destinations are local. That
         * leaves `can_relay` doing the job it was written for: refusing a *rule*
         * that names a private address. The rule set is fetched over the network and
         * is not signed, which is the boundary `is_blocked_target` exists to hold,
         * and this change does not weaken it — the check is untouched.
         *
         * **Not copied from SteamTools' table.** Theirs omits `169.254/16`, so
         * link-local would still have been captured and refused; `is_lan` refuses
         * it, so the routing layer has to let it past.
         *
         * **Verified by computation, not by eye.** This list plus the seven refused
         * blocks partition `0.0.0.0/0` exactly — no gap, no overlap — and
         * `198.18.0.0/15`, the tunnel's own subnet where [TUNNEL_DNS] lives, falls
         * inside `196.0.0.0/6`, so the resolver still has a route to it. A gap here
         * would be a leak rather than a break: an unlisted public prefix would
         * bypass the tunnel entirely.
         *
         * `excludeRoute` (API 33+) expresses this in one call and is the better
         * API, but the floor here is API 26, so it could only ever be an additional
         * path — and two paths would mean two behaviours to test for one question.
         * One list, one behaviour.
         */
        private val PUBLIC_ROUTES = listOf(
            "1.0.0.0" to 8,
            "2.0.0.0" to 7,
            "4.0.0.0" to 6,
            "8.0.0.0" to 7,
            "11.0.0.0" to 8,
            "12.0.0.0" to 6,
            "16.0.0.0" to 4,
            "32.0.0.0" to 3,
            "64.0.0.0" to 3,
            "96.0.0.0" to 4,
            "112.0.0.0" to 5,
            "120.0.0.0" to 6,
            "124.0.0.0" to 7,
            "126.0.0.0" to 8,
            "128.0.0.0" to 3,
            "160.0.0.0" to 5,
            "168.0.0.0" to 8,
            "169.0.0.0" to 9,
            "169.128.0.0" to 10,
            "169.192.0.0" to 11,
            "169.224.0.0" to 12,
            "169.240.0.0" to 13,
            "169.248.0.0" to 14,
            "169.252.0.0" to 15,
            "169.255.0.0" to 16,
            "170.0.0.0" to 7,
            "172.0.0.0" to 12,
            "172.32.0.0" to 11,
            "172.64.0.0" to 10,
            "172.128.0.0" to 9,
            "173.0.0.0" to 8,
            "174.0.0.0" to 7,
            "176.0.0.0" to 4,
            "192.0.0.0" to 9,
            "192.128.0.0" to 11,
            "192.160.0.0" to 13,
            "192.169.0.0" to 16,
            "192.170.0.0" to 15,
            "192.172.0.0" to 14,
            "192.176.0.0" to 12,
            "192.192.0.0" to 10,
            "193.0.0.0" to 8,
            "194.0.0.0" to 7,
            "196.0.0.0" to 6,
            "200.0.0.0" to 5,
            "208.0.0.0" to 4,
            "240.0.0.0" to 4,
        )

        const val ACTION_START = "dev.detour.action.START"
        const val ACTION_STOP = "dev.detour.action.STOP"
        const val ACTION_RESTART = "dev.detour.action.RESTART"
        const val EXTRA_MODE = "mode"

        /**
         * The running service, so a settings change can reach it.
         *
         * A static rather than a bound service: there is exactly one tunnel, the
         * app is the only thing that starts it, and binding would mean the rules
         * screen holding a connection it has no other use for.
         */
        @Volatile
        var instance: DetourVpnService? = null
            private set

        /** Re-apply the rule switches if a tunnel is up. A no-op otherwise. */
        fun reloadRulesIfRunning() {
            instance?.reloadRules()
        }

        fun startIntent(context: android.content.Context, mode: KernelState.Mode): Intent =
            Intent(context, DetourVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_MODE, mode.name)
            }

        fun stopIntent(context: android.content.Context): Intent =
            Intent(context, DetourVpnService::class.java).apply { action = ACTION_STOP }

        fun restartIntent(context: android.content.Context, mode: KernelState.Mode): Intent =
            Intent(context, DetourVpnService::class.java).apply {
                action = ACTION_RESTART
                putExtra(EXTRA_MODE, mode.name)
            }
    }

}

/** The instantaneous rate. Derived from the counters, so it lives beside them. */
object Rate {
    @Volatile var downBytesPerSecond: Long = 0
        private set

    @Volatile var upBytesPerSecond: Long = 0
        private set

    fun update(down: Long, up: Long) {
        downBytesPerSecond = down.coerceAtLeast(0)
        upBytesPerSecond = up.coerceAtLeast(0)
    }

    fun clear() {
        downBytesPerSecond = 0
        upBytesPerSecond = 0
    }
}
