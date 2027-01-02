//! Upstream exit selection and circuit breaking.
//!
//! A configured exit is a promise to carry public traffic somewhere else. That
//! promise can stop being true while the tunnel is still up: the proxy process
//! dies, the machine running it loses its network, or it stops answering its
//! handshake. This module keeps that state per exit, separately from the
//! destination address health table. A proxy refusing a destination is never a
//! measurement of the destination, and a destination being down is never a
//! reason to declare the proxy dead.
//!
//! The policy is deliberately small and observable:
//! - consecutive failures open an exit for a bounded cooldown;
//! - after the cooldown exactly one flow may probe it (half-open);
//! - success closes the circuit; a failed probe opens it again;
//! - selection only ever considers configured exits. When none can be used the
//!   caller must fail the flow rather than quietly dial it directly.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::upstream_proxy::ProxyConfig;

/// Consecutive failed dials before an exit is temporarily isolated.
pub const EXIT_FAILURE_THRESHOLD: u32 = 2;
/// How long an opened exit is skipped before one low-priority probe is allowed.
pub const EXIT_COOLDOWN: Duration = Duration::from_secs(30);
/// Bound on the explanation log kept in memory. Old entries are dropped first.
const MAX_EVENTS: usize = 64;
/// Bounds applied to preferences arriving from the settings document.
pub const MAX_EGRESS_PREFERENCES: usize = 32;
pub const MAX_PREFERENCE_DOMAINS: usize = 64;

/// A user-visible routing preference: flows whose observed name belongs to one
/// of `domains` should prefer exit `exit` (an index into the configured pool).
///
/// A preference is a priority, not a forced path. If the preferred exit has
/// failed, ordinary failover still carries the flow through another configured
/// exit; if every exit is unavailable the flow still fails closed. This keeps
/// preferences from turning a healthy backup into an outage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitPreference {
    pub exit: usize,
    /// Normalised, lower-case domain suffixes. A plain `example.com` also
    /// covers its subdomains; a leading `*.` is accepted as the same spelling.
    pub domains: Vec<String>,
    /// Empty means every network. Otherwise only these lower-case transport
    /// labels (`wifi`, `cellular`, `ethernet`, `vpn`, `other`) may use it.
    pub networks: Vec<String>,
}

impl ExitPreference {
    /// Validate and normalise one preference. Invalid domains are skipped
    /// individually; a preference with no usable domain is discarded.
    pub fn new(exit: usize, domains: &[String]) -> Option<Self> {
        Self::new_with_networks(exit, domains, &[])
    }

    /// A preference may be scoped by observed domain, active network, or both.
    /// An empty network list means any network; an empty domain list means any
    /// observed destination name (including address-only flows).
    pub fn new_with_networks(exit: usize, domains: &[String], networks: &[String]) -> Option<Self> {
        if exit >= 32 {
            return None;
        }
        let mut normalized = Vec::new();
        for raw in domains.iter().take(MAX_PREFERENCE_DOMAINS) {
            if let Some(domain) = normalize_preference_domain(raw) {
                if !normalized.contains(&domain) {
                    normalized.push(domain);
                }
            }
        }
        let mut normalized_networks = Vec::new();
        for raw in networks.iter().take(8) {
            let network = raw.trim().to_ascii_lowercase();
            if matches!(network.as_str(), "wifi" | "cellular" | "ethernet" | "vpn" | "other")
                && !normalized_networks.contains(&network)
            {
                normalized_networks.push(network);
            }
        }
        if normalized.is_empty() && normalized_networks.is_empty() {
            return None;
        }
        Some(Self {
            exit,
            domains: normalized,
            networks: normalized_networks,
        })
    }

    /// Network scoping is an additional constraint, never a guess. A scoped
    /// rule is inert while the platform has not reported an active network.
    pub fn matches_network(&self, active: Option<&str>) -> bool {
        self.networks.is_empty()
            || active.is_some_and(|network| self.networks.iter().any(|item| item == network))
    }

    /// A flow matches when its observed name satisfies the domain side (if any)
    /// and the current transport satisfies the network side (if any).
    pub fn matches_flow(&self, host: Option<&str>, active_network: Option<&str>) -> bool {
        self.matches_network(active_network)
            && (self.domains.is_empty() || host.is_some_and(|name| self.matches(name)))
    }

    /// True for the domain itself and every subdomain beneath it. Matching is
    /// label-aligned, so `badexample.com` never matches `example.com`.
    pub fn matches(&self, host: &str) -> bool {
        let Some(host) = normalize_host(host) else {
            return false;
        };
        self.domains.iter().any(|domain| {
            host == *domain
                || (host.len() > domain.len()
                    && host.ends_with(domain.as_str())
                    && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
        })
    }
}

fn normalize_host(raw: &str) -> Option<String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || host.chars().any(char::is_whitespace) {
        return None;
    }
    Some(host)
}

/// Accept a domain name (not a URL, address, or arbitrary glob). The only
/// wildcard accepted is the conventional leading `*.`.
fn normalize_preference_domain(raw: &str) -> Option<String> {
    let lowered = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let domain = lowered.strip_prefix("*.").unwrap_or(&lowered);
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return None;
    }
    if domain.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    }) {
        return None;
    }
    Some(domain.to_string())
}

/// The circuit state of one configured exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitState {
    /// Eligible to carry flows.
    Closed,
    /// Isolated until `until`; ordinary flows skip it.
    Open { until: Instant },
    /// Cooldown elapsed; one trial dial is in flight when `trial` is set.
    HalfOpen { trial: Option<u64> },
}

/// A state change worth putting in the user-visible log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitEvent {
    pub at: Instant,
    pub index: usize,
    pub label: &'static str,
    pub address: SocketAddr,
    pub kind: &'static str,
    pub reason: Option<&'static str>,
    pub until: Option<Instant>,
}

/// Read-only view for diagnostics and a future control-plane status call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitSnapshot {
    pub index: usize,
    pub label: &'static str,
    pub address: SocketAddr,
    pub state: ExitState,
    pub consecutive_failures: u32,
    pub last_failure: Option<&'static str>,
}

#[derive(Debug)]
struct Exit {
    config: ProxyConfig,
    label: &'static str,
    state: ExitState,
    consecutive_failures: u32,
    last_failure: Option<&'static str>,
}

/// Ordered exits plus their circuit state. The primary comes first; backups
/// are tried in configuration order.
#[derive(Debug)]
pub struct EgressPool {
    exits: Vec<Exit>,
    preferences: Vec<ExitPreference>,
    next_trial: u64,
    events: Vec<ExitEvent>,
    active_network: Option<String>,
}

impl EgressPool {
    /// Build from the existing single primary and an optional ordered backup
    /// list. No background probing is started here: a probe would itself be an
    /// upstream connection and must obey the same lifecycle and budgets.
    pub fn new(primary: Option<ProxyConfig>, backups: &[ProxyConfig]) -> Self {
        Self::new_with_preferences(primary, backups, &[])
    }

    /// Build the pool and attach validated per-domain exit preferences.
    /// Preferences pointing outside the configured pool are ignored rather
    /// than creating an exit that does not exist.
    pub fn new_with_preferences(
        primary: Option<ProxyConfig>,
        backups: &[ProxyConfig],
        preferences: &[ExitPreference],
    ) -> Self {
        let mut exits = Vec::new();
        if let Some(config) = primary {
            exits.push(Exit {
                config,
                label: "primary",
                state: ExitState::Closed,
                consecutive_failures: 0,
                last_failure: None,
            });
        }
        // A backup is an alternative *to the primary*, never a way to enable an
        // upstream exit while the primary switch is off. Without a primary the
        // pool stays empty, so a stray settings fragment cannot silently start
        // proxying traffic.
        if !exits.is_empty() {
            for config in backups.iter().take(31usize.saturating_sub(exits.len())) {
                exits.push(Exit {
                    config: config.clone(),
                    label: "backup",
                    state: ExitState::Closed,
                    consecutive_failures: 0,
                    last_failure: None,
                });
            }
        }
        let exit_count = exits.len();
        let preferences = preferences
            .iter()
            .take(MAX_EGRESS_PREFERENCES)
            .filter(|preference| {
                preference.exit < exit_count
                    && (!preference.domains.is_empty() || !preference.networks.is_empty())
            })
            .cloned()
            .collect();
        Self {
            exits,
            preferences,
            next_trial: 1,
            events: Vec::new(),
            active_network: None,
        }
    }

    /// Update the transport label used for network-scoped preferences. This
    /// affects only new flow selection; established flows are never moved.
    pub fn set_active_network(&mut self, network: Option<&str>) {
        self.active_network = network.map(str::to_ascii_lowercase).filter(|value| {
            matches!(value.as_str(), "wifi" | "cellular" | "ethernet" | "vpn" | "other")
        });
    }

    pub fn is_empty(&self) -> bool {
        self.exits.is_empty()
    }

    /// Number of configured exits, excluding the direct path.
    pub fn len(&self) -> usize {
        self.exits.len()
    }

    pub fn config(&self, index: usize) -> Option<&ProxyConfig> {
        self.exits.get(index).map(|exit| &exit.config)
    }

    pub fn address(&self, index: usize) -> Option<SocketAddr> {
        self.exits.get(index).map(|exit| exit.config.address)
    }

    pub fn label(&self, index: usize) -> Option<&'static str> {
        self.exits.get(index).map(|exit| exit.label)
    }

    /// Pick the first usable exit in configuration order. Equivalent to
    /// [`Self::select_for`] with no observed hostname.
    pub fn select(&mut self, now: Instant, excluded: u32) -> Option<usize> {
        self.select_for(now, excluded, None)
    }

    /// Pick an exit for a flow whose destination name may be known. Preferences
    /// whose suffix matches `host` are tried first in configuration order. A
    /// preferred closed exit wins; an expired preferred circuit gets its one
    /// low-priority recovery trial even while a fallback is healthy, so a
    /// recovered preferred path can take new flows again. Existing flows are
    /// never moved. Non-matching flows retain the original ordered failover.
    pub fn select_for(
        &mut self,
        now: Instant,
        excluded: u32,
        host: Option<&str>,
    ) -> Option<usize> {
        for index in 0..self.exits.len() {
            let exit = &mut self.exits[index];
            if let ExitState::Open { until } = exit.state {
                if now >= until {
                    exit.state = ExitState::HalfOpen { trial: None };
                    self.events.push(ExitEvent {
                        at: now,
                        index,
                        label: exit.label,
                        address: exit.config.address,
                        kind: "half-open",
                        reason: Some("cooldown elapsed; one trial allowed"),
                        until: None,
                    });
                }
            }
        }
        let preferred: Vec<usize> = self
            .preferences
            .iter()
            .filter(|preference| {
                preference.matches_flow(host, self.active_network.as_deref())
                    && excluded & (1u32 << preference.exit) == 0
            })
            .map(|preference| preference.exit)
            .collect();
        // A preferred healthy path is the normal case. If it is cooling down
        // and its cooldown has elapsed, give its single recovery trial priority
        // over a healthy fallback; otherwise the preferred path could stay
        // isolated forever while the fallback silently carried everything.
        for &index in &preferred {
            match self.exits[index].state {
                ExitState::Closed => return Some(index),
                ExitState::HalfOpen { trial: None } => return self.claim_trial(index),
                ExitState::Open { .. } | ExitState::HalfOpen { trial: Some(_) } => {}
            }
        }
        let closed = (0..self.exits.len())
            .find(|&index| {
                excluded & (1u32 << index) == 0
                    && self.exits[index].state == ExitState::Closed
                    && !preferred.contains(&index)
            });
        if closed.is_some() {
            self.trim_events();
            return closed;
        }
        let trial = (0..self.exits.len()).find(|&index| {
            excluded & (1u32 << index) == 0
                && matches!(
                    self.exits[index].state,
                    ExitState::HalfOpen { trial: None }
                )
                && !preferred.contains(&index)
        })?;
        self.claim_trial(trial)
    }

    fn claim_trial(&mut self, trial: usize) -> Option<usize> {
        if !matches!(
            self.exits.get(trial).map(|exit| exit.state),
            Some(ExitState::HalfOpen { trial: None })
        ) {
            return None;
        }
        let token = self.next_trial;
        self.next_trial = self.next_trial.wrapping_add(1).max(1);
        self.exits[trial].state = ExitState::HalfOpen {
            trial: Some(token),
        };
        self.trim_events();
        Some(trial)
    }

    /// Record a failed dial or handshake through `index`. Returns true when
    /// this failure opened (or re-opened) the circuit, so the caller can emit
    /// one explanatory warning. Repeated concurrent failures on an already-open
    /// exit do not extend its cooldown indefinitely.
    pub fn record_failure(
        &mut self,
        index: usize,
        now: Instant,
        reason: &'static str,
    ) -> bool {
        let Some(exit) = self.exits.get_mut(index) else {
            return false;
        };
        exit.consecutive_failures = exit.consecutive_failures.saturating_add(1);
        exit.last_failure = Some(reason);
        match exit.state {
            ExitState::Closed if exit.consecutive_failures < EXIT_FAILURE_THRESHOLD => false,
            ExitState::Closed | ExitState::HalfOpen { .. } => {
                let until = now + EXIT_COOLDOWN;
                exit.state = ExitState::Open { until };
                let event = ExitEvent {
                    at: now,
                    index,
                    label: exit.label,
                    address: exit.config.address,
                    kind: "open",
                    reason: Some(reason),
                    until: Some(until),
                };
                self.events.push(event);
                self.trim_events();
                true
            }
            ExitState::Open { .. } => false,
        }
    }

    /// Record a successful proxy dial or completed handshake. A success from a
    /// flow that started before the circuit opened is still evidence that the
    /// exit works, so it closes the circuit. Returns true on recovery.
    pub fn record_success(&mut self, index: usize, now: Instant) -> bool {
        let Some(exit) = self.exits.get_mut(index) else {
            return false;
        };
        let recovered = exit.state != ExitState::Closed;
        exit.state = ExitState::Closed;
        exit.consecutive_failures = 0;
        exit.last_failure = None;
        if recovered {
            self.events.push(ExitEvent {
                at: now,
                index,
                label: exit.label,
                address: exit.config.address,
                kind: "closed",
                reason: Some("trial succeeded"),
                until: None,
            });
            self.trim_events();
        }
        recovered
    }

    /// Fold one outcome of the shell's protected, out-of-band proxy probe into
    /// the same circuit state used by real dials.
    ///
    /// A healthy probe is stronger than "the TCP port answered": the shell only
    /// reports success after the SOCKS5 or HTTP CONNECT handshake completed.
    /// It may therefore close an open circuit without waiting for a user flow.
    /// A failed probe uses the ordinary consecutive-failure threshold and
    /// cooldown, so one transient timeout does not take a working exit away.
    /// Returns true when this result changed whether the exit is usable.
    pub fn record_probe(&mut self, index: usize, healthy: bool, now: Instant) -> bool {
        if healthy {
            let Some(exit) = self.exits.get_mut(index) else {
                return false;
            };
            let recovered = exit.state != ExitState::Closed;
            exit.state = ExitState::Closed;
            exit.consecutive_failures = 0;
            exit.last_failure = None;
            if recovered {
                self.events.push(ExitEvent {
                    at: now,
                    index,
                    label: exit.label,
                    address: exit.config.address,
                    kind: "closed",
                    reason: Some("probe succeeded"),
                    until: None,
                });
                self.trim_events();
            }
            recovered
        } else {
            self.record_failure(index, now, "probe failed")
        }
    }

    /// Give back a half-open trial slot when the local side could not even
    /// create the socket, or when the owning dial is cancelled before an
    /// outcome. Neither is evidence against the remote exit.
    pub fn release_trial(&mut self, index: usize) {
        if let Some(exit) = self.exits.get_mut(index) {
            if matches!(exit.state, ExitState::HalfOpen { trial: Some(_) }) {
                exit.state = ExitState::HalfOpen { trial: None };
            }
        }
    }

    /// The token of the single probe currently allowed through `index`.
    /// Callers keep this with the dial so a late cleanup can never release a
    /// newer flow's trial on the same exit.
    pub fn trial_token(&self, index: usize) -> Option<u64> {
        match self.exits.get(index)?.state {
            ExitState::HalfOpen { trial } => trial,
            ExitState::Closed | ExitState::Open { .. } => None,
        }
    }

    /// Release a trial only if `token` still owns it. A completed dial has
    /// already moved the exit to Closed/Open, so its normal cleanup is a no-op.
    pub fn release_trial_if(&mut self, index: usize, token: u64) -> bool {
        let Some(exit) = self.exits.get_mut(index) else {
            return false;
        };
        if exit.state == (ExitState::HalfOpen { trial: Some(token) }) {
            exit.state = ExitState::HalfOpen { trial: None };
            return true;
        }
        false
    }

    /// Diagnostic view, reflecting cooldowns that have elapsed even if no flow
    /// has selected the exit yet.
    pub fn snapshots(&self, now: Instant) -> Vec<ExitSnapshot> {
        self.exits
            .iter()
            .enumerate()
            .map(|(index, exit)| {
                let state = match exit.state {
                    ExitState::Open { until } if now >= until => ExitState::HalfOpen { trial: None },
                    other => other,
                };
                ExitSnapshot {
                    index,
                    label: exit.label,
                    address: exit.config.address,
                    state,
                    consecutive_failures: exit.consecutive_failures,
                    last_failure: exit.last_failure,
                }
            })
            .collect()
    }

    pub fn events(&self) -> &[ExitEvent] {
        &self.events
    }

    fn trim_events(&mut self) {
        if self.events.len() > MAX_EVENTS {
            let excess = self.events.len() - MAX_EVENTS;
            self.events.drain(..excess);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_proxy::ProxyKind;
    use std::net::{IpAddr, Ipv4Addr};

    fn proxy(last: u8) -> ProxyConfig {
        ProxyConfig {
            kind: ProxyKind::Socks5,
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), 1080),
            username: None,
            password: None,
        }
    }

    #[test]
    fn primary_is_preferred_until_it_opens_then_backup_carries_traffic() {
        let now = Instant::now();
        let mut pool = EgressPool::new(Some(proxy(1)), &[proxy(2)]);
        assert_eq!(pool.select(now, 0), Some(0));
        assert!(!pool.record_failure(0, now, "refused"));
        assert_eq!(pool.select(now, 0), Some(0), "one failure is not enough");
        assert!(pool.record_failure(0, now, "refused"));
        assert_eq!(pool.select(now, 0), Some(1));
        assert!(matches!(pool.snapshots(now)[0].state, ExitState::Open { .. }));
    }

    #[test]
    fn all_exits_open_returns_none_instead_of_direct() {
        let now = Instant::now();
        let mut pool = EgressPool::new(Some(proxy(1)), &[proxy(2)]);
        for _ in 0..EXIT_FAILURE_THRESHOLD {
            pool.record_failure(0, now, "refused");
            pool.record_failure(1, now, "refused");
        }
        assert_eq!(pool.select(now, 0), None);
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn cooldown_allows_one_probe_and_failure_reopens_without_permanent_blacklist() {
        let now = Instant::now();
        let mut pool = EgressPool::new(Some(proxy(1)), &[]);
        for _ in 0..EXIT_FAILURE_THRESHOLD {
            pool.record_failure(0, now, "timeout");
        }
        assert_eq!(pool.select(now + EXIT_COOLDOWN - Duration::from_millis(1), 0), None);
        let later = now + EXIT_COOLDOWN;
        assert_eq!(pool.select(later, 0), Some(0));
        assert_eq!(pool.select(later, 0), None, "only one trial may be in flight");
        assert!(pool.record_failure(0, later, "trial failed"));
        assert_eq!(pool.select(later, 0), None);
        assert_eq!(pool.select(later + EXIT_COOLDOWN, 0), Some(0));
        assert!(pool.record_success(0, later + EXIT_COOLDOWN));
        assert_eq!(pool.select(later + EXIT_COOLDOWN, 0), Some(0));
        assert_eq!(pool.snapshots(later + EXIT_COOLDOWN)[0].consecutive_failures, 0);
    }

    #[test]
    fn canceled_trial_is_released_but_a_stale_owner_cannot_release_the_next_probe() {
        let now = Instant::now();
        let mut pool = EgressPool::new(Some(proxy(1)), &[]);
        for _ in 0..EXIT_FAILURE_THRESHOLD {
            pool.record_failure(0, now, "timeout");
        }
        let later = now + EXIT_COOLDOWN;
        assert_eq!(pool.select_for(later, 0, None), Some(0));
        let first = pool.trial_token(0).expect("the trial has an owner");
        // The client went away before the probe produced any evidence.
        assert!(pool.release_trial_if(0, first));
        assert_eq!(pool.trial_token(0), None);
        assert_eq!(pool.snapshots(later)[0].state, ExitState::HalfOpen { trial: None });
        // Another flow may now make the one allowed probe.
        assert_eq!(pool.select_for(later, 0, None), Some(0));
        let second = pool.trial_token(0).expect("new owner");
        assert_ne!(first, second);
        // A late cleanup from the first, cancelled dial must not revoke it.
        assert!(!pool.release_trial_if(0, first));
        assert_eq!(pool.trial_token(0), Some(second));
        // Nor may cleanup undo a completed success/failure.
        assert!(pool.record_success(0, later));
        assert!(!pool.release_trial_if(0, second));
        assert_eq!(pool.snapshots(later)[0].state, ExitState::Closed);
    }

    #[test]
    fn per_flow_exclusions_do_not_disable_an_exit_for_other_flows() {
        let now = Instant::now();
        let mut pool = EgressPool::new(Some(proxy(1)), &[proxy(2)]);
        assert_eq!(pool.select(now, 1), Some(1));
        assert_eq!(pool.select(now, 3), None);
        assert_eq!(pool.select(now, 0), Some(0));
    }

    #[test]
    fn backups_without_a_primary_do_not_enable_proxying() {
        let now = Instant::now();
        let mut pool = EgressPool::new(None, &[proxy(2)]);
        assert!(pool.is_empty());
        assert_eq!(pool.select(now, 0), None);
    }

    #[test]
    fn domain_preferences_normalise_and_match_on_label_boundaries() {
        let pref = ExitPreference::new(
            1,
            &[
                "  *.Corp.Example. ".into(),
                "bad domain".into(),
                "http://not-a-domain".into(),
                "*.onlywild".into(),
                "corp.example".into(),
            ],
        )
        .expect("one valid domain survives");
        assert_eq!(pref.domains, vec!["corp.example".to_string()]);
        assert!(pref.matches("CORP.EXAMPLE."));
        assert!(pref.matches("api.corp.example"));
        assert!(!pref.matches("evilcorp.example"));
        assert!(!pref.matches("corp.example.evil"));
        assert!(!pref.matches(""));
        assert!(ExitPreference::new(1, &["not-a-domain".into()]).is_none());
        assert!(ExitPreference::new(32, &["example.com".into()]).is_none());
    }

    #[test]
    fn matching_domain_prefers_its_backup_while_other_names_keep_the_primary() {
        let now = Instant::now();
        let prefs = vec![ExitPreference::new(1, &["corp.example".into()]).unwrap()];
        let mut pool =
            EgressPool::new_with_preferences(Some(proxy(1)), &[proxy(2)], &prefs);
        assert_eq!(pool.select_for(now, 0, Some("mail.corp.example")), Some(1));
        assert_eq!(pool.select_for(now, 0, Some("www.example.com")), Some(0));
        assert_eq!(pool.select_for(now, 0, None), Some(0));
        // Excluding the preferred exit on one flow still leaves the primary
        // available as that flow's failover; it does not alter other flows.
        assert_eq!(pool.select_for(now, 1 << 1, Some("mail.corp.example")), Some(0));
        assert_eq!(pool.select_for(now, 0, Some("mail.corp.example")), Some(1));
    }

    #[test]
    fn failed_preferred_exit_fails_over_then_gets_the_recovery_trial_first() {
        let now = Instant::now();
        let prefs = vec![ExitPreference::new(1, &["corp.example".into()]).unwrap()];
        let mut pool =
            EgressPool::new_with_preferences(Some(proxy(1)), &[proxy(2)], &prefs);
        assert_eq!(pool.select_for(now, 0, Some("intranet.corp.example")), Some(1));
        assert!(!pool.record_failure(1, now, "timeout"));
        assert!(pool.record_failure(1, now, "timeout"));
        // Preferred is cooling down: ordinary failover keeps the protected
        // destination reachable through the healthy primary.
        assert_eq!(pool.select_for(now, 0, Some("intranet.corp.example")), Some(0));
        let later = now + EXIT_COOLDOWN;
        // Recovery is probed before the fallback, otherwise a healthy fallback
        // would prevent the preferred path from ever being re-tested.
        assert_eq!(pool.select_for(later, 0, Some("intranet.corp.example")), Some(1));
        assert_eq!(pool.select_for(later, 0, Some("intranet.corp.example")), Some(0));
        assert!(pool.record_success(1, later));
        assert_eq!(pool.select_for(later, 0, Some("intranet.corp.example")), Some(1));
        assert_eq!(pool.select_for(later, 0, Some("other.example")), Some(0));
    }

    #[test]
    fn preferences_cannot_invent_an_exit_or_survive_without_a_primary() {
        let now = Instant::now();
        let prefs = vec![
            ExitPreference::new(0, &["example.com".into()]).unwrap(),
            ExitPreference::new(7, &["example.org".into()]).unwrap(),
        ];
        let mut pool =
            EgressPool::new_with_preferences(Some(proxy(1)), &[], &prefs);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.preferences.len(), 1);
        assert_eq!(pool.select_for(now, 0, Some("example.com")), Some(0));
        let mut orphan =
            EgressPool::new_with_preferences(None, &[proxy(2)], &prefs);
        assert!(orphan.is_empty());
        assert_eq!(orphan.select_for(now, 0, Some("example.com")), None);
    }

    #[test]
    fn network_scoped_preferences_only_apply_on_the_reported_transport() {
        let now = Instant::now();
        let prefs = vec![ExitPreference::new_with_networks(1, &[], &["WiFi".into()]).unwrap()];
        let mut pool = EgressPool::new_with_preferences(Some(proxy(1)), &[proxy(2)], &prefs);
        assert_eq!(pool.select_for(now, 0, None), Some(0), "unknown transport is inert");
        pool.set_active_network(Some("cellular"));
        assert_eq!(pool.select_for(now, 0, None), Some(0));
        pool.set_active_network(Some("wifi"));
        assert_eq!(pool.select_for(now, 0, None), Some(1));
        pool.set_active_network(Some("not-a-transport"));
        assert_eq!(pool.select_for(now, 0, None), Some(0));
    }

    #[test]
    fn domain_and_network_constraints_must_both_match() {
        let now = Instant::now();
        let prefs = vec![ExitPreference::new_with_networks(
            1,
            &["work.example".into()],
            &["ethernet".into(), "wifi".into()],
        )
        .unwrap()];
        let mut pool = EgressPool::new_with_preferences(Some(proxy(1)), &[proxy(2)], &prefs);
        pool.set_active_network(Some("cellular"));
        assert_eq!(pool.select_for(now, 0, Some("api.work.example")), Some(0));
        pool.set_active_network(Some("wifi"));
        assert_eq!(pool.select_for(now, 0, Some("api.work.example")), Some(1));
        assert_eq!(pool.select_for(now, 0, Some("other.example")), Some(0));
        assert_eq!(pool.select_for(now, 0, None), Some(0));
        assert!(ExitPreference::new_with_networks(1, &[], &["guess".into()]).is_none());
    }

    #[test]
    fn probe_failures_open_the_circuit_and_a_verified_probe_recovers_it() {
        let now = Instant::now();
        let mut pool = EgressPool::new(Some(proxy(1)), &[proxy(2)]);
        assert!(!pool.record_probe(0, false, now), "one failed probe is not enough");
        assert_eq!(pool.select(now, 0), Some(0));
        assert!(pool.record_probe(0, false, now), "repeated failed probes isolate the exit");
        assert_eq!(pool.select(now, 0), Some(1), "real flows move to the backup");
        let opened = pool.events().last().expect("opening event").clone();
        assert_eq!(opened.kind, "open");
        assert_eq!(opened.reason, Some("probe failed"));

        let later = now + Duration::from_secs(1);
        assert!(pool.record_probe(0, true, later), "a completed proxy handshake closes the circuit");
        assert!(matches!(pool.snapshots(later)[0].state, ExitState::Closed));
        assert_eq!(pool.snapshots(later)[0].consecutive_failures, 0);
        assert_eq!(pool.select(later, 0), Some(0), "the primary is preferred again");
        let recovered = pool.events().last().expect("recovery event").clone();
        assert_eq!(recovered.kind, "closed");
        assert_eq!(recovered.reason, Some("probe succeeded"));
        assert!(!pool.record_probe(0, true, later), "a healthy closed exit creates no extra event");
    }

    #[test]
    fn probe_results_for_unknown_exits_are_inert() {
        let now = Instant::now();
        let mut pool = EgressPool::new(Some(proxy(1)), &[]);
        let events = pool.events().len();
        assert!(!pool.record_probe(7, true, now));
        assert!(!pool.record_probe(7, false, now));
        assert_eq!(pool.events().len(), events);
        assert_eq!(pool.select(now, 0), Some(0));
    }
}
