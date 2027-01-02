package dev.detour.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DiagnosisTest {
    private fun input(
        phase: KernelState.Phase = KernelState.Phase.ON,
        mode: KernelState.Mode = KernelState.Mode.VPN,
        stats: Kernel.Stats = Kernel.Stats(
            packetsIn = 20,
            tcpOpened = 1,
            flowsMatchedRules = 1,
            bytesToClient = 100,
        ),
        proxy: Kernel.ProxyStats? = null,
        mitm: Kernel.MitmStats? = null,
        since: Long = 100_000L,
        now: Long = 160_000L,
        active: Boolean = true,
        validated: Boolean = true,
        privateDns: Boolean = false,
        cacheBytes: Long = 512,
        cacheAge: Long? = 10_000L,
        refreshHours: Int = 24,
        permission: Boolean = true,
        split: SplitTunnelMode = SplitTunnelMode.OFF,
        splitCount: Int = 0,
    ) = DiagnosticInput(
        phase = phase,
        mode = mode,
        failure = null,
        failureMessage = null,
        sinceMillis = since,
        nowMillis = now,
        vpnPermissionGranted = permission,
        activeNetwork = active,
        networkValidated = validated,
        privateDnsActive = privateDns,
        privateDnsHost = "dns.example",
        ruleCacheBytes = cacheBytes,
        ruleCacheAgeMs = cacheAge,
        rulesRefreshHours = refreshHours,
        upstreamExitActive = false,
        dnsUpstreamActive = false,
        splitMode = split,
        splitSelectedCount = splitCount,
        stats = stats,
        proxyStats = proxy,
        mitmStats = mitm,
    )

    private fun DiagnosisReport.codes() = findings.map { it.code }
    private fun DiagnosisReport.severity(code: DiagnosticCode) = findings.first { it.code == code }.severity

    @Test
    fun healthyVpnWithMatchedTrafficPassesWithoutWarning() {
        val report = Diagnosis.analyze(input())
        assertEquals(DiagnosticSeverity.OK, report.overall)
        assertEquals(listOf(DiagnosticCode.ALL_CHECKS_PASSED), report.codes())
    }

    @Test
    fun offVpnWithoutPermissionReportsActionableError() {
        val report = Diagnosis.analyze(input(phase = KernelState.Phase.OFF, permission = false))
        assertEquals(DiagnosticSeverity.ERROR, report.overall)
        assertTrue(report.codes().containsAll(listOf(DiagnosticCode.NOT_RUNNING, DiagnosticCode.VPN_PERMISSION_MISSING)))
    }

    @Test
    fun startupGraceDoesNotCallAnEmptyTunnelBroken() {
        val report = Diagnosis.analyze(
            input(stats = Kernel.Stats(), since = 100_000L, now = 105_000L),
        )
        assertEquals(DiagnosticSeverity.OK, report.overall)
        assertEquals(listOf(DiagnosticCode.ALL_CHECKS_PASSED), report.codes())
    }

    @Test
    fun includeOnlySplitWithoutTrafficIsFlaggedAsARisk() {
        val report = Diagnosis.analyze(
            input(
                stats = Kernel.Stats(),
                split = SplitTunnelMode.INCLUDE,
                splitCount = 1,
            ),
        )
        assertEquals(DiagnosticSeverity.WARN, report.overall)
        assertTrue(report.codes().contains(DiagnosticCode.SPLIT_MAY_EXCLUDE_TARGET))
        assertTrue(report.codes().contains(DiagnosticCode.NO_TRAFFIC_CAPTURED))
        assertFalse(report.codes().contains(DiagnosticCode.ALL_CHECKS_PASSED))
    }

    @Test
    fun tcpFailuresWithoutAnyClientBytesAreAnError() {
        val report = Diagnosis.analyze(
            input(stats = Kernel.Stats(packetsIn = 5, tcpOpened = 1, tcpConnectFailures = 1, bytesToClient = 0)),
        )
        assertEquals(DiagnosticSeverity.ERROR, report.severity(DiagnosticCode.UPSTREAM_UNREACHABLE))
        assertEquals(DiagnosticSeverity.ERROR, report.overall)
    }

    @Test
    fun partialTcpFailuresWithWorkingTrafficAreOnlyAWarning() {
        val report = Diagnosis.analyze(
            input(stats = Kernel.Stats(packetsIn = 20, tcpOpened = 3, tcpConnectFailures = 1, bytesToClient = 100, flowsMatchedRules = 2)),
        )
        assertEquals(DiagnosticSeverity.WARN, report.severity(DiagnosticCode.UPSTREAM_UNREACHABLE))
        assertEquals(DiagnosticSeverity.WARN, report.overall)
    }

    @Test
    fun privateDnsAndStaleCacheAreRisksNotCertainFailures() {
        val report = Diagnosis.analyze(input(privateDns = true, cacheAge = 25L * 3_600_000L))
        assertEquals(DiagnosticSeverity.WARN, report.overall)
        assertTrue(report.codes().containsAll(listOf(DiagnosticCode.PRIVATE_DNS_ACTIVE, DiagnosticCode.RULE_CACHE_STALE)))
    }

    @Test
    fun noActiveNetworkIsAnErrorEvenWhenOldCountersLookHealthy() {
        val report = Diagnosis.analyze(input(active = false, validated = false))
        assertEquals(DiagnosticSeverity.ERROR, report.severity(DiagnosticCode.NO_ACTIVE_NETWORK))
    }

    @Test
    fun proxyNoClientsAndNoStatsAreDistinct() {
        val noClients = Diagnosis.analyze(input(mode = KernelState.Mode.PROXY, proxy = Kernel.ProxyStats()))
        assertTrue(noClients.codes().contains(DiagnosticCode.PROXY_NO_CLIENTS))
        val noStats = Diagnosis.analyze(input(mode = KernelState.Mode.PROXY, proxy = null))
        assertTrue(noStats.codes().contains(DiagnosticCode.PROXY_NO_STATS))
    }

    @Test
    fun proxyDialFailureWithoutServedBytesIsAnError() {
        val report = Diagnosis.analyze(
            input(
                mode = KernelState.Mode.PROXY,
                proxy = Kernel.ProxyStats(connections = 1, matched = 1, served = 0, dialFailures = 1),
            ),
        )
        assertEquals(DiagnosticSeverity.ERROR, report.severity(DiagnosticCode.UPSTREAM_UNREACHABLE))
    }

    @Test
    fun rootHandshakeGapPointsAtUntrustedCertificate() {
        val report = Diagnosis.analyze(
            input(mode = KernelState.Mode.ROOT, mitm = Kernel.MitmStats(connections = 2, handshakes = 0)),
        )
        assertEquals(DiagnosticSeverity.ERROR, report.severity(DiagnosticCode.ROOT_TLS_UNTRUSTED))
        assertTrue(report.codes().contains(DiagnosticCode.NO_TRAFFIC_CAPTURED).not())
    }

    @Test
    fun errorPhaseMapsReasonAndSanitizesLength() {
        val report = Diagnosis.analyze(
            input(
                phase = KernelState.Phase.ERROR,
                mode = KernelState.Mode.ROOT,
            ).copy(failure = ErrorReport.Reason.ROOT_INSTALL, failureMessage = "x".repeat(500)),
        )
        assertEquals(DiagnosticSeverity.ERROR, report.overall)
        assertEquals(DiagnosticCode.START_FAILED_ROOT_INSTALL, report.codes().single())
        assertEquals(240, report.findings.single().evidence.substringAfter("message=").length)
    }

    @Test
    fun noRuleHitsIsFlaggedOnlyWhenTrafficWasAttempted() {
        val direct = Kernel.Stats(packetsIn = 10, tcpOpened = 1, flowsDirect = 1, bytesToClient = 50)
        val report = Diagnosis.analyze(input(stats = direct))
        assertTrue(report.codes().contains(DiagnosticCode.NO_RULE_HITS))
        assertEquals(DiagnosticSeverity.WARN, report.overall)
    }

    @Test
    fun startingPhaseIsInformational() {
        val report = Diagnosis.analyze(input(phase = KernelState.Phase.STARTING))
        assertEquals(DiagnosticSeverity.OK, report.overall)
        assertEquals(listOf(DiagnosticCode.STARTING), report.codes())
    }
}
