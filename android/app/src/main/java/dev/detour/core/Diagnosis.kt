package dev.detour.core

/**
 * Severity of one diagnostic finding. Only WARN and ERROR make the overall
 * report unhealthy; OK and INFO are informational.
 */
enum class DiagnosticSeverity { OK, INFO, WARN, ERROR }

/** Stable finding identifiers. Presentation maps these to localized copy. */
enum class DiagnosticCode {
    NOT_RUNNING,
    STARTING,
    START_FAILED_RULES,
    START_FAILED_PERMISSION,
    START_FAILED_FOREGROUND,
    START_FAILED_ROOT_UNAVAILABLE,
    START_FAILED_ROOT_INSTALL,
    START_FAILED_MITM,
    START_FAILED_KERNEL,
    START_FAILED_OTHER,
    VPN_PERMISSION_MISSING,
    NO_ACTIVE_NETWORK,
    NETWORK_NOT_VALIDATED,
    PRIVATE_DNS_ACTIVE,
    RULE_CACHE_MISSING,
    RULE_CACHE_STALE,
    NO_TRAFFIC_CAPTURED,
    NO_RULE_HITS,
    DNS_UPSTREAM_FAILING,
    UPSTREAM_EXIT_REFUSING,
    UPSTREAM_EXIT_IDLE,
    UPSTREAM_UNREACHABLE,
    SNI_NOT_RECOVERED,
    ECH_NAME_UNVERIFIED,
    PROXY_NO_STATS,
    PROXY_NO_CLIENTS,
    PROXY_NO_RULE_HITS,
    ROOT_NO_STATS,
    ROOT_TLS_UNTRUSTED,
    ROOT_RULES_REFUSED,
    SPLIT_MAY_EXCLUDE_TARGET,
    ALL_CHECKS_PASSED,
}

/**
 * @param evidence non-localized counters/facts that led to the finding. Never
 *   contains credentials; the UI shows it in a compact technical line.
 */
data class DiagnosticFinding(
    val code: DiagnosticCode,
    val severity: DiagnosticSeverity,
    val evidence: String,
)

data class DiagnosisReport(
    val overall: DiagnosticSeverity,
    val findings: List<DiagnosticFinding>,
    val checkedAtMillis: Long,
)

/**
 * Everything the local, offline analysis needs. Collected once per check so
 * that counters and network state in one report describe the same instant.
 */
data class DiagnosticInput(
    val phase: KernelState.Phase,
    val mode: KernelState.Mode,
    val failure: ErrorReport.Reason?,
    val failureMessage: String?,
    val sinceMillis: Long,
    val nowMillis: Long,
    val vpnPermissionGranted: Boolean,
    val activeNetwork: Boolean,
    val networkValidated: Boolean,
    val privateDnsActive: Boolean,
    val privateDnsHost: String?,
    val ruleCacheBytes: Long,
    val ruleCacheAgeMs: Long?,
    val rulesRefreshHours: Int,
    val upstreamExitActive: Boolean,
    val dnsUpstreamActive: Boolean,
    val splitMode: SplitTunnelMode,
    val splitSelectedCount: Int,
    val stats: Kernel.Stats,
    val proxyStats: Kernel.ProxyStats?,
    val mitmStats: Kernel.MitmStats?,
)

/**
 * Offline, explainable connection doctor.
 *
 * It deliberately does not claim that a website is reachable: the app cannot
 * see which app or destination the user is about to try. It reports what the
 * local counters and system state can prove, and labels risks (Private DNS,
 * ECH, an include-only app list) as risks rather than as certain causes.
 */
object Diagnosis {
    /** Ignore "no traffic yet" during the normal first seconds of a connection. */
    const val STARTUP_GRACE_MS = 15_000L
    private const val HOUR_MS = 3_600_000L

    fun analyze(input: DiagnosticInput): DiagnosisReport {
        val findings = mutableListOf<DiagnosticFinding>()
        when (input.phase) {
            KernelState.Phase.OFF -> {
                findings += DiagnosticFinding(
                    DiagnosticCode.NOT_RUNNING,
                    DiagnosticSeverity.WARN,
                    "mode=${input.mode.name.lowercase()} phase=off",
                )
                if (input.mode == KernelState.Mode.VPN && !input.vpnPermissionGranted) {
                    findings += DiagnosticFinding(
                        DiagnosticCode.VPN_PERMISSION_MISSING,
                        DiagnosticSeverity.ERROR,
                        "vpn_permission=false",
                    )
                }
            }

            KernelState.Phase.STARTING -> findings += DiagnosticFinding(
                DiagnosticCode.STARTING,
                DiagnosticSeverity.INFO,
                "mode=${input.mode.name.lowercase()} phase=starting",
            )

            KernelState.Phase.ERROR -> {
                val reason = input.failure ?: ErrorReport.Reason.UNKNOWN
                val code = when (reason) {
                    ErrorReport.Reason.RULES -> DiagnosticCode.START_FAILED_RULES
                    ErrorReport.Reason.PERMISSION -> DiagnosticCode.START_FAILED_PERMISSION
                    ErrorReport.Reason.FOREGROUND -> DiagnosticCode.START_FAILED_FOREGROUND
                    ErrorReport.Reason.ROOT_UNAVAILABLE -> DiagnosticCode.START_FAILED_ROOT_UNAVAILABLE
                    ErrorReport.Reason.ROOT_INSTALL -> DiagnosticCode.START_FAILED_ROOT_INSTALL
                    ErrorReport.Reason.MITM -> DiagnosticCode.START_FAILED_MITM
                    ErrorReport.Reason.KERNEL -> DiagnosticCode.START_FAILED_KERNEL
                    ErrorReport.Reason.UNKNOWN -> DiagnosticCode.START_FAILED_OTHER
                }
                val message = input.failureMessage?.trim()?.take(240).orEmpty()
                findings += DiagnosticFinding(
                    code,
                    DiagnosticSeverity.ERROR,
                    "reason=${reason.name.lowercase()}" + if (message.isEmpty()) "" else " message=$message",
                )
            }

            KernelState.Phase.ON -> {
                inspectRunning(input, findings)
                if (findings.none { it.severity == DiagnosticSeverity.WARN || it.severity == DiagnosticSeverity.ERROR }) {
                    findings += DiagnosticFinding(
                        DiagnosticCode.ALL_CHECKS_PASSED,
                        DiagnosticSeverity.OK,
                        "mode=${input.mode.name.lowercase()} packets_in=${input.stats.packetsIn}",
                    )
                }
            }
        }
        val overall = when {
            findings.any { it.severity == DiagnosticSeverity.ERROR } -> DiagnosticSeverity.ERROR
            findings.any { it.severity == DiagnosticSeverity.WARN } -> DiagnosticSeverity.WARN
            else -> DiagnosticSeverity.OK
        }
        return DiagnosisReport(overall, findings.toList(), input.nowMillis)
    }

    private fun inspectRunning(input: DiagnosticInput, out: MutableList<DiagnosticFinding>) {
        val uptime = if (input.sinceMillis > 0L) {
            (input.nowMillis - input.sinceMillis).coerceAtLeast(0L)
        } else {
            0L
        }
        val afterGrace = uptime >= STARTUP_GRACE_MS
        val stats = input.stats

        if (!input.activeNetwork) {
            out += DiagnosticFinding(DiagnosticCode.NO_ACTIVE_NETWORK, DiagnosticSeverity.ERROR, "active_network=false")
        } else if (!input.networkValidated) {
            out += DiagnosticFinding(
                DiagnosticCode.NETWORK_NOT_VALIDATED,
                DiagnosticSeverity.WARN,
                "active_network=true validated=false",
            )
        }
        if (input.mode == KernelState.Mode.VPN && input.privateDnsActive) {
            out += DiagnosticFinding(
                DiagnosticCode.PRIVATE_DNS_ACTIVE,
                DiagnosticSeverity.WARN,
                "private_dns=" + (input.privateDnsHost?.takeIf { it.isNotBlank() } ?: "active"),
            )
        }

        if (input.ruleCacheBytes <= 0L) {
            out += DiagnosticFinding(DiagnosticCode.RULE_CACHE_MISSING, DiagnosticSeverity.WARN, "cache_bytes=0")
        } else {
            val age = input.ruleCacheAgeMs
            val limit = input.rulesRefreshHours.coerceAtLeast(1) * HOUR_MS
            if (age != null && age > limit) {
                out += DiagnosticFinding(
                    DiagnosticCode.RULE_CACHE_STALE,
                    DiagnosticSeverity.WARN,
                    "age_min=${age / 60_000L} refresh_hours=${input.rulesRefreshHours.coerceAtLeast(1)}",
                )
            }
        }

        if (input.mode == KernelState.Mode.VPN) {
            inspectVpn(input, stats, uptime, afterGrace, out)
        } else if (input.mode == KernelState.Mode.PROXY) {
            inspectProxy(input.proxyStats, afterGrace, out)
        } else {
            inspectRoot(input.mitmStats, afterGrace, out)
        }
    }

    private fun inspectVpn(
        input: DiagnosticInput,
        s: Kernel.Stats,
        uptime: Long,
        afterGrace: Boolean,
        out: MutableList<DiagnosticFinding>,
    ) {
        if (input.splitMode == SplitTunnelMode.INCLUDE && s.packetsIn == 0L && afterGrace) {
            out += DiagnosticFinding(
                DiagnosticCode.SPLIT_MAY_EXCLUDE_TARGET,
                DiagnosticSeverity.WARN,
                "split=include selected=${input.splitSelectedCount} packets_in=0 uptime_s=${uptime / 1000L}",
            )
        }
        if (s.packetsIn == 0L && afterGrace) {
            out += DiagnosticFinding(
                DiagnosticCode.NO_TRAFFIC_CAPTURED,
                DiagnosticSeverity.WARN,
                "packets_in=0 uptime_s=${uptime / 1000L}",
            )
        }
        if (s.tcpConnectFailures > 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.UPSTREAM_UNREACHABLE,
                if (s.bytesToClient == 0L) DiagnosticSeverity.ERROR else DiagnosticSeverity.WARN,
                "tcp_connect_failures=${s.tcpConnectFailures} tcp_opened=${s.tcpOpened} bytes_to_client=${s.bytesToClient}",
            )
        }
        if (s.dnsUpstreamQueries > 0L && s.dnsUpstreamFailed * 2L >= s.dnsUpstreamQueries) {
            out += DiagnosticFinding(
                DiagnosticCode.DNS_UPSTREAM_FAILING,
                DiagnosticSeverity.WARN,
                "dns_upstream_failed=${s.dnsUpstreamFailed} queries=${s.dnsUpstreamQueries} retries=${s.dnsUpstreamRetries}",
            )
        }
        if (s.proxyRefusals > 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.UPSTREAM_EXIT_REFUSING,
                if (s.proxyHandshakes == 0L) DiagnosticSeverity.ERROR else DiagnosticSeverity.WARN,
                "proxy_refusals=${s.proxyRefusals} proxy_handshakes=${s.proxyHandshakes}",
            )
        }
        if (input.upstreamExitActive && afterGrace && s.tcpOpened > 0L &&
            s.proxyHandshakes == 0L && s.proxyRefusals == 0L
        ) {
            out += DiagnosticFinding(
                DiagnosticCode.UPSTREAM_EXIT_IDLE,
                DiagnosticSeverity.WARN,
                "exit_enabled=true proxy_handshakes=0 tcp_opened=${s.tcpOpened}",
            )
        }
        if (s.flowsWithoutName > 0L && s.flowsNamedBySni == 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.SNI_NOT_RECOVERED,
                DiagnosticSeverity.WARN,
                "flows_without_name=${s.flowsWithoutName} named_by_sni=0",
            )
        }
        if (s.flowsNamedUnderEch > 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.ECH_NAME_UNVERIFIED,
                DiagnosticSeverity.WARN,
                "named_under_ech=${s.flowsNamedUnderEch} named_by_sni=${s.flowsNamedBySni}",
            )
        }
        val sawTraffic = s.dnsQueries > 0L || s.tcpOpened > 0L || s.flowsMatchedRules > 0L
        if (sawTraffic && s.flowsMatchedRules == 0L && s.dnsAnsweredLocally == 0L && s.proxyHandshakes == 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.NO_RULE_HITS,
                DiagnosticSeverity.WARN,
                "matched_flows=0 local_dns=0 tcp_opened=${s.tcpOpened} dns_queries=${s.dnsQueries} flows_direct=${s.flowsDirect}",
            )
        }
    }

    private fun inspectProxy(
        p: Kernel.ProxyStats?,
        afterGrace: Boolean,
        out: MutableList<DiagnosticFinding>,
    ) {
        if (p == null) {
            out += DiagnosticFinding(DiagnosticCode.PROXY_NO_STATS, DiagnosticSeverity.WARN, "proxy_stats=null")
            return
        }
        if (p.connections == 0L && afterGrace) {
            out += DiagnosticFinding(DiagnosticCode.PROXY_NO_CLIENTS, DiagnosticSeverity.WARN, "connections=0")
        }
        if (p.dialFailures > 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.UPSTREAM_UNREACHABLE,
                if (p.served == 0L) DiagnosticSeverity.ERROR else DiagnosticSeverity.WARN,
                "dial_failures=${p.dialFailures} served=${p.served} bytes_to_client=${p.bytesToClient}",
            )
        }
        if (p.connections > 0L && p.matched == 0L && p.direct > 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.PROXY_NO_RULE_HITS,
                DiagnosticSeverity.WARN,
                "connections=${p.connections} matched=0 direct=${p.direct}",
            )
        }
    }

    private fun inspectRoot(
        m: Kernel.MitmStats?,
        afterGrace: Boolean,
        out: MutableList<DiagnosticFinding>,
    ) {
        if (m == null) {
            out += DiagnosticFinding(DiagnosticCode.ROOT_NO_STATS, DiagnosticSeverity.WARN, "mitm_stats=null")
            return
        }
        if (m.connections == 0L && afterGrace) {
            out += DiagnosticFinding(DiagnosticCode.NO_TRAFFIC_CAPTURED, DiagnosticSeverity.WARN, "connections=0")
        }
        if (m.connections > 0L && m.handshakes == 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.ROOT_TLS_UNTRUSTED,
                DiagnosticSeverity.ERROR,
                "connections=${m.connections} handshakes=0",
            )
        } else if (m.connections > m.handshakes && afterGrace) {
            out += DiagnosticFinding(
                DiagnosticCode.ROOT_TLS_UNTRUSTED,
                DiagnosticSeverity.WARN,
                "connections=${m.connections} handshakes=${m.handshakes}",
            )
        }
        if (m.refused > 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.ROOT_RULES_REFUSED,
                DiagnosticSeverity.WARN,
                "refused=${m.refused} served=${m.served}",
            )
        }
        if (m.dialFailures > 0L) {
            out += DiagnosticFinding(
                DiagnosticCode.UPSTREAM_UNREACHABLE,
                if (m.served == 0L) DiagnosticSeverity.ERROR else DiagnosticSeverity.WARN,
                "dial_failures=${m.dialFailures} served=${m.served} bytes_to_client=${m.bytesToClient}",
            )
        }
    }
}
