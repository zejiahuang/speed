//! Candidate addresses and their observed health, for self-healing dialling.
//!
//! This module is deliberately policy-free about *how* a name was discovered.
//! It only accepts names that were explicitly admitted as rule-owned or
//! user-visited, records where each address came from and for how long, and
//! turns dial outcomes into a ranking that forgets dead addresses temporarily
//! rather than permanently.
//!
//! The pool does not prove that an address serves a name. Certificate verdicts
//! live in [`crate::verify`]; this table records what happened on attempts that
//! were actually made. A caller should check the certificate before counting a
//! first byte as a success.
//!
//! Time is supplied by the caller in milliseconds, so tests need no clock and
//! the state can later be persisted using a wall clock without rewriting the
//! state machine.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use serde::{Deserialize, Serialize};

/// Defaults chosen for a phone: bounded memory and background work, but enough
/// attempts to distinguish a dead address from one lost packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealingConfig {
    pub max_domains: usize,
    pub max_candidates_per_domain: usize,
    pub max_origins_per_candidate: usize,
    pub max_ttl_ms: u64,
    pub failure_threshold: u32,
    pub base_quarantine_ms: u64,
    pub max_quarantine_ms: u64,
    pub max_concurrent_lookups: usize,
    pub lookup_interval_ms: u64,
    pub lookup_lease_ms: u64,
    pub max_concurrent_probes: usize,
    pub probe_lease_ms: u64,
}

impl Default for HealingConfig {
    fn default() -> Self {
        Self {
            max_domains: 1024,
            max_candidates_per_domain: 32,
            max_origins_per_candidate: 8,
            max_ttl_ms: 24 * 60 * 60 * 1_000,
            failure_threshold: 3,
            base_quarantine_ms: 30_000,
            max_quarantine_ms: 30 * 60 * 1_000,
            max_concurrent_lookups: 4,
            lookup_interval_ms: 2_000,
            lookup_lease_ms: 10_000,
            max_concurrent_probes: 4,
            probe_lease_ms: 15_000,
        }
    }
}

impl HealingConfig {
    fn bounded(mut self) -> Self {
        self.max_domains = self.max_domains.max(1);
        self.max_candidates_per_domain = self.max_candidates_per_domain.max(1);
        self.max_origins_per_candidate = self.max_origins_per_candidate.max(1);
        self.failure_threshold = self.failure_threshold.max(1);
        self.base_quarantine_ms = self.base_quarantine_ms.max(1);
        self.max_quarantine_ms = self.max_quarantine_ms.max(self.base_quarantine_ms);
        self.max_concurrent_lookups = self.max_concurrent_lookups.max(1);
        self.lookup_lease_ms = self.lookup_lease_ms.max(1);
        self.max_concurrent_probes = self.max_concurrent_probes.max(1);
        self.probe_lease_ms = self.probe_lease_ms.max(1);
        self
    }
}

/// Why a name is allowed into the pool at all. Only these two sources may
/// create an entry; resolver answers can never admit a name by themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionReason {
    RuleOwned,
    UserVisited,
}

/// A resolver that supplied an address. The label is an opaque, non-secret
/// identifier such as `cloudflare` or `google`; credentials never belong here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    pub source: String,
    pub ttl_ms: u64,
    pub observed_at_ms: u64,
    pub expires_at_ms: u64,
}

/// The categories are intentionally about the dial path, not errno values, so
/// the same health record can be shown on every platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailureKind {
    Timeout,
    Certificate,
    Refused,
    Unreachable,
    Reset,
    Other,
}

impl FailureKind {
    const ALL: [Self; 6] = [
        Self::Timeout,
        Self::Certificate,
        Self::Refused,
        Self::Unreachable,
        Self::Reset,
        Self::Other,
    ];

    fn index(self) -> usize {
        match self {
            Self::Timeout => 0,
            Self::Certificate => 1,
            Self::Refused => 2,
            Self::Unreachable => 3,
            Self::Reset => 4,
            Self::Other => 5,
        }
    }
}

/// The result of one real attempt. `first_byte_ms` is measured from dial to the
/// first application byte, not from a synthetic ping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptResult {
    Success { first_byte_ms: u64 },
    Failure(FailureKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserveOutcome {
    Added,
    Refreshed,
    NotAdmitted,
    InvalidSource,
    PoolFull,
}

/// The result of asking whether a resolver lookup may start now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupGrant {
    Granted,
    NotAdmitted,
    InFlight,
    RateLimited { retry_at_ms: u64 },
    Busy,
}

/// A background recovery attempt reserved by [`CandidatePool::claim_probes`].
/// The caller must eventually report its outcome; an abandoned lease expires
/// after `probe_lease_ms`, so a lost probe cannot black-hole an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeClaim {
    pub domain: String,
    pub addr: SocketAddr,
    pub quarantined_until_ms: u64,
}

/// Result of one low-priority recovery probe.
///
/// An inconclusive probe is deliberately distinct from a failure: a server
/// that only offers TLS 1.3, for example, did not prove that its address is
/// bad. It keeps its quarantine, backs off, and is retried later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    Verified { first_byte_ms: u64 },
    Failed(FailureKind),
    Inconclusive,
}

/// Why a candidate is or is not preferred for the next dial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateState {
    Healthy,
    Unverified,
    Suspect { consecutive_failures: u32, last_failure: FailureKind },
    Quarantined { until_ms: u64 },
    RecoveryDue { retry_at_ms: u64 },
    Stale,
    Probing,
}

/// The UI-facing explanation for a candidate's position in the ranking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectionReason {
    Selected { rank: usize },
    LowerPriority { ahead: usize },
    CoolingDown { until_ms: u64 },
    Stale,
    ProbeInFlight,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureCount {
    pub kind: FailureKind,
    pub count: u64,
}

/// An immutable view for a domain-details screen or a diagnostic export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateSnapshot {
    pub addr: SocketAddr,
    pub origins: Vec<Origin>,
    pub state: CandidateState,
    pub selected: bool,
    pub selection: SelectionReason,
    pub successes: u64,
    pub failures: u64,
    pub timeouts: u64,
    pub failure_counts: Vec<FailureCount>,
    /// Parts per million, rounded down. `None` means there has been no attempt.
    pub success_rate_ppm: Option<u32>,
    pub ewma_first_byte_ms: Option<u64>,
    pub last_first_byte_ms: Option<u64>,
    pub last_verified_at_ms: Option<u64>,
    pub last_failure_at_ms: Option<u64>,
    pub last_failure: Option<FailureKind>,
    pub consecutive_failures: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainSnapshot {
    pub domain: String,
    pub admission: AdmissionReason,
    pub admitted_at_ms: u64,
    pub last_access_ms: u64,
    pub selected: Option<SocketAddr>,
    /// The earliest future time at which a cooling-down candidate becomes due.
    pub earliest_retry_at_ms: Option<u64>,
    pub lookup_in_flight: bool,
    pub candidates: Vec<CandidateSnapshot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Candidate {
    origins: Vec<Origin>,
    successes: u64,
    failures: u64,
    timeouts: u64,
    failure_counts: [u64; 6],
    ewma_first_byte_ms: Option<u64>,
    last_first_byte_ms: Option<u64>,
    last_verified_at_ms: Option<u64>,
    last_failure_at_ms: Option<u64>,
    last_failure: Option<FailureKind>,
    consecutive_failures: u32,
    quarantined_until_ms: Option<u64>,
    in_flight_since_ms: Option<u64>,
    last_probe_claimed_at_ms: Option<u64>,
}

impl Candidate {
    fn new() -> Self {
        Self {
            origins: Vec::new(),
            successes: 0,
            failures: 0,
            timeouts: 0,
            failure_counts: [0; 6],
            ewma_first_byte_ms: None,
            last_first_byte_ms: None,
            last_verified_at_ms: None,
            last_failure_at_ms: None,
            last_failure: None,
            consecutive_failures: 0,
            quarantined_until_ms: None,
            in_flight_since_ms: None,
            last_probe_claimed_at_ms: None,
        }
    }

    fn total(&self) -> u64 {
        self.successes.saturating_add(self.failures)
    }

    fn fresh(&self, now_ms: u64) -> bool {
        self.origins.iter().any(|o| now_ms < o.expires_at_ms)
    }

    fn active_probe(&self, now_ms: u64, lease_ms: u64) -> bool {
        active_lease(self.in_flight_since_ms, now_ms, lease_ms)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DomainEntry {
    admission: AdmissionReason,
    admitted_at_ms: u64,
    last_access_ms: u64,
    candidates: HashMap<SocketAddr, Candidate>,
    lookup_started_at_ms: Option<u64>,
    next_lookup_at_ms: Option<u64>,
}

impl DomainEntry {
    fn busy(&self, now_ms: u64, config: &HealingConfig) -> bool {
        active_lease(self.lookup_started_at_ms, now_ms, config.lookup_lease_ms)
            || self.candidates.values().any(|c| c.active_probe(now_ms, config.probe_lease_ms))
    }
}

fn active_lease(started: Option<u64>, now_ms: u64, lease_ms: u64) -> bool {
    started.is_some_and(|started| now_ms < started.saturating_add(lease_ms))
}

fn duration_ms(value: Duration) -> u64 {
    value.as_millis().min(u64::MAX as u128) as u64
}

/// Canonical DNS name used as a key and shown in diagnostics. Only ASCII wire
/// names are accepted; callers pass the A-label (punycode) form for IDNs.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return None;
    }
    let valid = name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    valid.then(|| name.to_ascii_lowercase())
}

/// Bounded candidate and health table. Every mutation is explicit; there are no
/// background threads here, so the relay loop remains in control of budgets.
#[derive(Clone, Debug)]
pub struct CandidatePool {
    config: HealingConfig,
    domains: HashMap<String, DomainEntry>,
}

/// A persisted pool is an optimisation, never a reason to exceed a memory
/// budget or to trust a file that was edited on disk. Keep it deliberately
/// small; the least recently used names are dropped first when it is full.
const PERSIST_VERSION: u32 = 1;
const MAX_PERSISTED_BYTES: usize = 2 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct StoredPool {
    version: u32,
    saved_at_ms: u64,
    domains: Vec<(String, DomainEntry)>,
}

impl CandidatePool {
    pub fn new(config: HealingConfig) -> Self {
        Self { config: config.bounded(), domains: HashMap::new() }
    }

    pub fn config(&self) -> &HealingConfig {
        &self.config
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Serialise measured health and resolver provenance for the next tunnel.
    /// All clocks here are monotonic; `saved_at_ms` lets the importer translate
    /// them after accounting for wall-clock downtime. Only public routing and
    /// health facts are stored: there are no URLs, credentials or packet data.
    pub fn export_state(&self, saved_at_ms: u64) -> String {
        let mut domains: Vec<(String, DomainEntry)> =
            self.domains.iter().map(|(name, entry)| (name.clone(), entry.clone())).collect();
        domains.sort_by(|(name_a, a), (name_b, b)| {
            b.last_access_ms.cmp(&a.last_access_ms).then_with(|| name_a.cmp(name_b))
        });
        loop {
            let stored = StoredPool {
                version: PERSIST_VERSION,
                saved_at_ms,
                domains: domains.clone(),
            };
            let json = serde_json::to_string(&stored).unwrap_or_else(|_| String::new());
            if json.len() <= MAX_PERSISTED_BYTES || domains.is_empty() {
                return json;
            }
            domains.pop();
        }
    }

    /// Replace the pool from an untrusted snapshot. `elapsed_since_save_ms` is
    /// the wall-clock time the app was down. It advances TTLs and quarantine
    /// deadlines as well as ages. In-flight lookups and probes belong to dead
    /// tasks in the old process and are always cleared; a cooling-down address
    /// whose deadline passed during downtime is immediately due for low-priority
    /// recovery, never permanently excluded.
    pub fn restore_state(
        &mut self,
        json: &str,
        now_ms: u64,
        elapsed_since_save_ms: u64,
    ) -> Result<usize, &'static str> {
        if json.len() > MAX_PERSISTED_BYTES {
            return Err("healing snapshot exceeds size budget");
        }
        let stored: StoredPool =
            serde_json::from_str(json).map_err(|_| "healing snapshot is not valid JSON")?;
        if stored.version != PERSIST_VERSION {
            return Err("unsupported healing snapshot version");
        }
        // A clock moved backwards or a corrupt timestamp must not make records
        // younger. More than a year of claimed downtime earns no extra trust.
        let elapsed = elapsed_since_save_ms.min(365 * 24 * 60 * 60 * 1_000);
        let delta = now_ms as i128 - stored.saved_at_ms as i128 - elapsed as i128;
        let past = |stamp: u64| -> u64 {
            let shifted = (stamp as i128 + delta).clamp(0, now_ms as i128);
            shifted as u64
        };
        let mut loaded = Vec::new();
        for (raw_name, mut entry) in stored.domains {
            let Some(name) = normalize_domain(&raw_name) else { continue };
            if name != raw_name || loaded.len() >= self.config.max_domains {
                continue;
            }
            entry.admitted_at_ms = past(entry.admitted_at_ms);
            entry.last_access_ms = past(entry.last_access_ms);
            entry.lookup_started_at_ms = None;
            entry.next_lookup_at_ms = None;
            let mut candidates = HashMap::new();
            for (addr, mut candidate) in std::mem::take(&mut entry.candidates) {
                if candidates.len() >= self.config.max_candidates_per_domain {
                    break;
                }
                candidate.origins.truncate(self.config.max_origins_per_candidate);
                candidate.origins.retain_mut(|origin| {
                    let source = origin.source.trim();
                    if source.is_empty()
                        || source.len() > 64
                        || source.chars().any(char::is_control)
                    {
                        return false;
                    }
                    origin.source = source.to_owned();
                    origin.ttl_ms = origin.ttl_ms.min(self.config.max_ttl_ms);
                    origin.observed_at_ms = past(origin.observed_at_ms);
                    origin.expires_at_ms = origin.observed_at_ms.saturating_add(origin.ttl_ms);
                    true
                });
                if candidate.origins.is_empty() {
                    continue;
                }
                candidate.last_verified_at_ms = candidate.last_verified_at_ms.map(past);
                candidate.last_failure_at_ms = candidate.last_failure_at_ms.map(past);
                candidate.last_probe_claimed_at_ms = candidate.last_probe_claimed_at_ms.map(past);
                candidate.in_flight_since_ms = None;
                candidate.quarantined_until_ms = candidate.quarantined_until_ms.map(|until| {
                    let shifted = (until as i128 + delta).clamp(0, u64::MAX as i128) as u64;
                    shifted.min(now_ms.saturating_add(self.config.max_quarantine_ms))
                });
                candidates.insert(addr, candidate);
            }
            entry.candidates = candidates;
            loaded.push((name, entry));
        }
        loaded.sort_by(|(name_a, a), (name_b, b)| {
            b.last_access_ms.cmp(&a.last_access_ms).then_with(|| name_a.cmp(name_b))
        });
        loaded.truncate(self.config.max_domains);
        self.domains.clear();
        let count = loaded.len();
        self.domains.extend(loaded);
        Ok(count)
    }

    /// Admit a rule-owned or user-visited name. Re-admitting refreshes LRU
    /// access; rule ownership is never downgraded to a visit.
    pub fn admit(&mut self, raw: &str, reason: AdmissionReason, now_ms: u64) -> bool {
        let Some(domain) = normalize_domain(raw) else {
            return false;
        };
        if let Some(entry) = self.domains.get_mut(&domain) {
            entry.last_access_ms = entry.last_access_ms.max(now_ms);
            if reason == AdmissionReason::RuleOwned {
                entry.admission = AdmissionReason::RuleOwned;
            }
            return true;
        }
        if self.domains.len() >= self.config.max_domains {
            let victim = self
                .domains
                .iter()
                .filter(|(_, entry)| !entry.busy(now_ms, &self.config))
                .min_by(|(name_a, a), (name_b, b)| {
                    a.last_access_ms.cmp(&b.last_access_ms).then_with(|| name_a.cmp(name_b))
                })
                .map(|(name, _)| name.clone());
            let Some(victim) = victim else {
                return false;
            };
            self.domains.remove(&victim);
        }
        self.domains.insert(
            domain,
            DomainEntry {
                admission: reason,
                admitted_at_ms: now_ms,
                last_access_ms: now_ms,
                candidates: HashMap::new(),
                lookup_started_at_ms: None,
                next_lookup_at_ms: None,
            },
        );
        true
    }

    pub fn remove(&mut self, raw: &str) -> bool {
        normalize_domain(raw).is_some_and(|domain| self.domains.remove(&domain).is_some())
    }

    pub fn admission(&self, raw: &str) -> Option<AdmissionReason> {
        normalize_domain(raw).and_then(|domain| self.domains.get(&domain).map(|e| e.admission))
    }

    /// Ask permission before sending a DNS query. Only admitted names qualify.
    /// One lookup per name, a cooldown between lookups, and a global in-flight
    /// budget keep a failing resolver or a noisy client from multiplying work.
    pub fn begin_lookup(&mut self, raw: &str, now_ms: u64) -> LookupGrant {
        let Some(domain) = normalize_domain(raw) else {
            return LookupGrant::NotAdmitted;
        };
        let in_flight = self
            .domains
            .values()
            .filter(|e| active_lease(e.lookup_started_at_ms, now_ms, self.config.lookup_lease_ms))
            .count();
        let Some(entry) = self.domains.get_mut(&domain) else {
            return LookupGrant::NotAdmitted;
        };
        if active_lease(entry.lookup_started_at_ms, now_ms, self.config.lookup_lease_ms) {
            return LookupGrant::InFlight;
        }
        if let Some(next) = entry.next_lookup_at_ms {
            if now_ms < next {
                return LookupGrant::RateLimited { retry_at_ms: next };
            }
        }
        if in_flight >= self.config.max_concurrent_lookups {
            return LookupGrant::Busy;
        }
        entry.lookup_started_at_ms = Some(now_ms);
        entry.last_access_ms = entry.last_access_ms.max(now_ms);
        LookupGrant::Granted
    }

    /// End a granted lookup, whether it succeeded or failed. The next lookup for
    /// the same name is rate-limited even when this one returned no addresses.
    pub fn finish_lookup(&mut self, raw: &str, now_ms: u64) -> bool {
        let Some(entry) = normalize_domain(raw).and_then(|d| self.domains.get_mut(&d)) else {
            return false;
        };
        entry.lookup_started_at_ms = None;
        entry.next_lookup_at_ms = Some(now_ms.saturating_add(self.config.lookup_interval_ms));
        true
    }

    /// Record one answer from an encrypted resolver. TTL zero is preserved as an
    /// immediately stale origin, never rounded up into a cacheable one.
    pub fn observe(
        &mut self,
        raw: &str,
        addr: SocketAddr,
        source: &str,
        ttl: Duration,
        now_ms: u64,
    ) -> ObserveOutcome {
        let source = source.trim();
        if source.is_empty() || source.len() > 64 || source.chars().any(char::is_control) {
            return ObserveOutcome::InvalidSource;
        }
        let Some(domain) = normalize_domain(raw) else {
            return ObserveOutcome::NotAdmitted;
        };
        let max_candidates = self.config.max_candidates_per_domain;
        let max_origins = self.config.max_origins_per_candidate;
        let max_ttl = self.config.max_ttl_ms;
        let Some(entry) = self.domains.get_mut(&domain) else {
            return ObserveOutcome::NotAdmitted;
        };
        let existed = entry.candidates.contains_key(&addr);
        if !existed && entry.candidates.len() >= max_candidates {
            return ObserveOutcome::PoolFull;
        }
        let candidate = entry.candidates.entry(addr).or_insert_with(Candidate::new);
        let ttl_ms = duration_ms(ttl).min(max_ttl);
        let origin = Origin {
            source: source.to_string(),
            ttl_ms,
            observed_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
        };
        if let Some(existing) = candidate.origins.iter_mut().find(|o| o.source == source) {
            *existing = origin;
        } else {
            if candidate.origins.len() >= max_origins {
                let oldest = candidate
                    .origins
                    .iter()
                    .enumerate()
                    .min_by(|(_, a), (_, b)| {
                        a.observed_at_ms.cmp(&b.observed_at_ms).then_with(|| a.source.cmp(&b.source))
                    })
                    .map(|(index, _)| index)
                    .unwrap_or(0);
                candidate.origins.swap_remove(oldest);
            }
            candidate.origins.push(origin);
        }
        if existed {
            ObserveOutcome::Refreshed
        } else {
            ObserveOutcome::Added
        }
    }

    /// Feed one completed attempt into the health record. A success clears the
    /// quarantine and the consecutive-failure streak, but lifetime counters and
    /// the latency estimate remain available for the details screen.
    pub fn record_outcome(
        &mut self,
        raw: &str,
        addr: SocketAddr,
        now_ms: u64,
        result: AttemptResult,
    ) -> bool {
        let Some(candidate) = normalize_domain(raw)
            .and_then(|domain| self.domains.get_mut(&domain))
            .and_then(|entry| entry.candidates.get_mut(&addr))
        else {
            return false;
        };
        candidate.in_flight_since_ms = None;
        match result {
            AttemptResult::Success { first_byte_ms } => {
                candidate.successes = candidate.successes.saturating_add(1);
                candidate.consecutive_failures = 0;
                candidate.quarantined_until_ms = None;
                candidate.last_first_byte_ms = Some(first_byte_ms);
                candidate.ewma_first_byte_ms = Some(match candidate.ewma_first_byte_ms {
                    None => first_byte_ms,
                    Some(old) => {
                        let blended = (old as u128 * 3 + first_byte_ms as u128 + 2) / 4;
                        blended.min(u64::MAX as u128) as u64
                    }
                });
                candidate.last_verified_at_ms = Some(now_ms);
            }
            AttemptResult::Failure(kind) => {
                candidate.failures = candidate.failures.saturating_add(1);
                candidate.consecutive_failures = candidate.consecutive_failures.saturating_add(1);
                candidate.failure_counts[kind.index()] =
                    candidate.failure_counts[kind.index()].saturating_add(1);
                if kind == FailureKind::Timeout {
                    candidate.timeouts = candidate.timeouts.saturating_add(1);
                }
                candidate.last_failure = Some(kind);
                candidate.last_failure_at_ms = Some(now_ms);
                if candidate.consecutive_failures >= self.config.failure_threshold {
                    let exponent = candidate
                        .consecutive_failures
                        .saturating_sub(self.config.failure_threshold)
                        .min(16);
                    let cooldown = self
                        .config
                        .base_quarantine_ms
                        .saturating_mul(1u64 << exponent)
                        .min(self.config.max_quarantine_ms);
                    candidate.quarantined_until_ms = Some(now_ms.saturating_add(cooldown));
                }
            }
        }
        true
    }

    /// Feed back a background recovery probe. Only a certificate verified for
    /// this name clears quarantine. A failed probe counts as another failure
    /// and lengthens the backoff. An inconclusive probe leaves the measured
    /// counters untouched and defers the next attempt without shortening an
    /// existing, longer quarantine.
    pub fn record_probe_outcome(
        &mut self,
        raw: &str,
        addr: SocketAddr,
        now_ms: u64,
        outcome: ProbeOutcome,
    ) -> bool {
        match outcome {
            ProbeOutcome::Verified { first_byte_ms } => {
                self.record_outcome(raw, addr, now_ms, AttemptResult::Success { first_byte_ms })
            }
            ProbeOutcome::Failed(kind) => {
                self.record_outcome(raw, addr, now_ms, AttemptResult::Failure(kind))
            }
            ProbeOutcome::Inconclusive => {
                let retry_delay = self
                    .config
                    .base_quarantine_ms
                    .min(self.config.max_quarantine_ms);
                let Some(candidate) = normalize_domain(raw)
                    .and_then(|domain| self.domains.get_mut(&domain))
                    .and_then(|entry| entry.candidates.get_mut(&addr))
                else {
                    return false;
                };
                candidate.in_flight_since_ms = None;
                let retry_at_ms = now_ms.saturating_add(retry_delay);
                candidate.quarantined_until_ms = Some(
                    candidate
                        .quarantined_until_ms
                        .map_or(retry_at_ms, |until| until.max(retry_at_ms)),
                );
                true
            }
        }
    }

    /// Reserve due recovery probes in a deterministic order. Claims are global
    /// across the pool and count against `max_concurrent_probes`. Only ports
    /// expected to speak TLS are claimed: a plaintext listener has no
    /// certificate with which to verify the name, so it is left for the normal
    /// low-priority dial when its cooldown expires.
    pub fn claim_probes(&mut self, now_ms: u64, limit: usize) -> Vec<ProbeClaim> {
        let active = self
            .domains
            .values()
            .flat_map(|entry| entry.candidates.values())
            .filter(|candidate| candidate.active_probe(now_ms, self.config.probe_lease_ms))
            .count();
        let mut budget = limit.min(self.config.max_concurrent_probes.saturating_sub(active));
        if budget == 0 {
            return Vec::new();
        }
        let mut names: Vec<String> = self.domains.keys().cloned().collect();
        names.sort();
        let mut claims = Vec::new();
        for name in names {
            if budget == 0 {
                break;
            }
            let Some(entry) = self.domains.get_mut(&name) else {
                continue;
            };
            let mut due: Vec<(SocketAddr, u64, Option<u64>)> = entry
                .candidates
                .iter()
                .filter_map(|(addr, candidate)| {
                    let until = candidate.quarantined_until_ms?;
                    let ready = until <= now_ms
                        && candidate.fresh(now_ms)
                        && !candidate.active_probe(now_ms, self.config.probe_lease_ms)
                        && watt_net::probe::tls_expected(addr.port());
                    ready.then_some((*addr, until, candidate.last_probe_claimed_at_ms))
                })
                .collect();
            due.sort_by(|(addr_a, until_a, tried_a), (addr_b, until_b, tried_b)| {
                // Never-probed candidates first, then the least recently
                // claimed. An abandoned lease or a repeatedly failing address
                // must not starve the third candidate in the same domain.
                tried_a
                    .cmp(tried_b)
                    .then_with(|| until_a.cmp(until_b))
                    .then_with(|| addr_a.cmp(addr_b))
            });
            for (addr, until, _) in due.into_iter().take(budget) {
                if let Some(candidate) = entry.candidates.get_mut(&addr) {
                    candidate.in_flight_since_ms = Some(now_ms);
                    candidate.last_probe_claimed_at_ms = Some(now_ms);
                    claims.push(ProbeClaim {
                        domain: name.clone(),
                        addr,
                        quarantined_until_ms: until,
                    });
                    budget -= 1;
                    if budget == 0 {
                        break;
                    }
                }
            }
        }
        claims
    }

    /// Addresses in dial preference order. Cooling-down and stale addresses are
    /// excluded; a due recovery is included at the lowest priority.
    pub fn rank(&self, raw: &str, now_ms: u64) -> Vec<SocketAddr> {
        normalize_domain(raw)
            .and_then(|domain| self.domains.get(&domain))
            .map(|entry| ranked_addresses(entry, now_ms, &self.config))
            .unwrap_or_default()
    }

    pub fn select(&self, raw: &str, now_ms: u64) -> Option<SocketAddr> {
        self.rank(raw, now_ms).into_iter().next()
    }

    pub fn snapshot(&self, raw: &str, now_ms: u64) -> Option<DomainSnapshot> {
        let domain = normalize_domain(raw)?;
        let entry = self.domains.get(&domain)?;
        let ranked = ranked_addresses(entry, now_ms, &self.config);
        let earliest_retry_at_ms = entry
            .candidates
            .values()
            .filter_map(|c| c.quarantined_until_ms)
            .filter(|until| *until > now_ms)
            .min();
        let mut addresses: Vec<SocketAddr> = entry.candidates.keys().copied().collect();
        addresses.sort();
        let candidates = addresses
            .into_iter()
            .filter_map(|addr| {
                let candidate = entry.candidates.get(&addr)?;
                let rank = ranked.iter().position(|a| *a == addr);
                let selection = match rank {
                    Some(0) => SelectionReason::Selected { rank: 1 },
                    Some(index) => SelectionReason::LowerPriority { ahead: index },
                    None if candidate.active_probe(now_ms, self.config.probe_lease_ms) => {
                        SelectionReason::ProbeInFlight
                    }
                    None if !candidate.fresh(now_ms) => SelectionReason::Stale,
                    None => SelectionReason::CoolingDown {
                        until_ms: candidate.quarantined_until_ms.unwrap_or(now_ms),
                    },
                };
                let state = if candidate.active_probe(now_ms, self.config.probe_lease_ms) {
                    CandidateState::Probing
                } else if !candidate.fresh(now_ms) {
                    CandidateState::Stale
                } else if let Some(until) = candidate.quarantined_until_ms {
                    if until > now_ms {
                        CandidateState::Quarantined { until_ms: until }
                    } else {
                        CandidateState::RecoveryDue { retry_at_ms: until }
                    }
                } else if candidate.successes == 0 && candidate.failures == 0 {
                    CandidateState::Unverified
                } else if candidate.consecutive_failures == 0 {
                    CandidateState::Healthy
                } else {
                    CandidateState::Suspect {
                        consecutive_failures: candidate.consecutive_failures,
                        last_failure: candidate.last_failure.unwrap_or(FailureKind::Other),
                    }
                };
                let total = candidate.total();
                let success_rate_ppm = (total > 0).then(|| {
                    ((candidate.successes as u128 * 1_000_000) / total as u128) as u32
                });
                let failure_counts = FailureKind::ALL
                    .iter()
                    .filter_map(|kind| {
                        let count = candidate.failure_counts[kind.index()];
                        (count > 0).then_some(FailureCount { kind: *kind, count })
                    })
                    .collect();
                Some(CandidateSnapshot {
                    addr,
                    origins: candidate.origins.clone(),
                    state,
                    selected: rank == Some(0),
                    selection,
                    successes: candidate.successes,
                    failures: candidate.failures,
                    timeouts: candidate.timeouts,
                    failure_counts,
                    success_rate_ppm,
                    ewma_first_byte_ms: candidate.ewma_first_byte_ms,
                    last_first_byte_ms: candidate.last_first_byte_ms,
                    last_verified_at_ms: candidate.last_verified_at_ms,
                    last_failure_at_ms: candidate.last_failure_at_ms,
                    last_failure: candidate.last_failure,
                    consecutive_failures: candidate.consecutive_failures,
                })
            })
            .collect();
        Some(DomainSnapshot {
            domain,
            admission: entry.admission,
            admitted_at_ms: entry.admitted_at_ms,
            last_access_ms: entry.last_access_ms,
            selected: ranked.first().copied(),
            earliest_retry_at_ms,
            lookup_in_flight: active_lease(
                entry.lookup_started_at_ms,
                now_ms,
                self.config.lookup_lease_ms,
            ),
            candidates,
        })
    }

    /// Stable, name-sorted view of every admitted domain. Used only by the
    /// diagnostics export; the relay itself always asks for one host at a time.
    pub fn snapshots(&self, now_ms: u64) -> Vec<DomainSnapshot> {
        let mut names: Vec<&String> = self.domains.keys().collect();
        names.sort();
        names
            .into_iter()
            .filter_map(|name| self.snapshot(name, now_ms))
            .collect()
    }
}

/// Ranking tier: healthy, unverified, suspect, recovery-due. Lower is better.
fn tier(candidate: &Candidate, now_ms: u64, config: &HealingConfig) -> Option<u8> {
    if candidate.active_probe(now_ms, config.probe_lease_ms) || !candidate.fresh(now_ms) {
        return None;
    }
    if let Some(until) = candidate.quarantined_until_ms {
        return (until <= now_ms).then_some(3);
    }
    Some(if candidate.successes == 0 && candidate.failures == 0 {
        1
    } else if candidate.consecutive_failures == 0 {
        0
    } else {
        2
    })
}

fn ranked_addresses(
    entry: &DomainEntry,
    now_ms: u64,
    config: &HealingConfig,
) -> Vec<SocketAddr> {
    let mut eligible: Vec<(SocketAddr, &Candidate, u8)> = entry
        .candidates
        .iter()
        .filter_map(|(addr, candidate)| {
            tier(candidate, now_ms, config).map(|tier| (*addr, candidate, tier))
        })
        .collect();
    eligible.sort_by(|(addr_a, a, tier_a), (addr_b, b, tier_b)| {
        tier_a.cmp(tier_b).then_with(|| match *tier_a {
            0 | 2 => compare_health(a, b),
            3 => a
                .last_probe_claimed_at_ms
                .cmp(&b.last_probe_claimed_at_ms)
                .then_with(|| a.quarantined_until_ms.cmp(&b.quarantined_until_ms))
                .then_with(|| compare_health(a, b)),
            _ => Ordering::Equal,
        })
        .then_with(|| addr_a.cmp(addr_b))
    });
    eligible.into_iter().map(|(addr, _, _)| addr).collect()
}

/// Higher success ratio first; then lower smoothed first-byte latency; then
/// fewer consecutive failures. Counts are compared exactly as fractions so a
/// lucky single success cannot outrank a long reliable record by rounding.
fn compare_health(a: &Candidate, b: &Candidate) -> Ordering {
    let total_a = a.total();
    let total_b = b.total();
    let left = a.successes as u128 * total_b as u128;
    let right = b.successes as u128 * total_a as u128;
    right.cmp(&left).then_with(|| {
        a.ewma_first_byte_ms
            .unwrap_or(u64::MAX)
            .cmp(&b.ewma_first_byte_ms.unwrap_or(u64::MAX))
    })
    .then_with(|| a.consecutive_failures.cmp(&b.consecutive_failures))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;

    fn address(last: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, last], 443))
    }

    fn observe(
        pool: &mut CandidatePool,
        domain: &str,
        last: u8,
        source: &str,
        ttl_ms: u64,
        now: u64,
    ) -> ObserveOutcome {
        pool.observe(domain, address(last), source, Duration::from_millis(ttl_ms), now)
    }

    fn candidate<'a>(snapshot: &'a DomainSnapshot, last: u8) -> &'a CandidateSnapshot {
        snapshot
            .candidates
            .iter()
            .find(|candidate| candidate.addr == address(last))
            .expect("candidate is in the snapshot")
    }

    #[test]
    fn domain_names_are_canonical_wire_names() {
        assert_eq!(normalize_domain("CDN.Example.COM."), Some("cdn.example.com".into()));
        assert_eq!(normalize_domain("_service.example"), Some("_service.example".into()));
        assert_eq!(normalize_domain("a.中国"), None);
        assert_eq!(normalize_domain(""), None);
        assert_eq!(normalize_domain("."), None);
        assert_eq!(normalize_domain("a..b"), None);
        assert_eq!(normalize_domain("-a.example"), None);
        assert_eq!(normalize_domain("a-.example"), None);
        assert_eq!(normalize_domain("a/b.example"), None);
        assert_eq!(normalize_domain(&format!("{}.example", "a".repeat(64))), None);
        assert!(normalize_domain(&format!("{}.{}", "a".repeat(63), "b".repeat(63))).is_some());
    }

    #[test]
    fn a_name_must_be_admitted_before_any_resolver_can_populate_it() {
        let mut pool = CandidatePool::new(HealingConfig::default());
        assert_eq!(observe(&mut pool, "cdn.example", 1, "cloudflare", 60_000, NOW), ObserveOutcome::NotAdmitted);
        assert_eq!(pool.begin_lookup("cdn.example", NOW), LookupGrant::NotAdmitted);
        assert!(pool.snapshot("cdn.example", NOW).is_none());
        assert!(pool.admit("cdn.example", AdmissionReason::UserVisited, NOW));
        assert!(pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW + 1));
        assert_eq!(pool.admission("CDN.EXAMPLE."), Some(AdmissionReason::RuleOwned));
        assert_eq!(observe(&mut pool, "cdn.example", 1, "cloudflare", 60_000, NOW + 2), ObserveOutcome::Added);
        assert!(pool.admit("cdn.example", AdmissionReason::UserVisited, NOW + 3));
        assert_eq!(pool.admission("cdn.example"), Some(AdmissionReason::RuleOwned));
        assert!(!pool.admit("-invalid", AdmissionReason::UserVisited, NOW));
    }

    #[test]
    fn origins_keep_their_resolver_ttl_and_refresh_in_place() {
        let mut pool = CandidatePool::new(HealingConfig::default());
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "cloudflare", 60_000, NOW), ObserveOutcome::Added);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "cloudflare", 120_000, NOW + 1_000), ObserveOutcome::Refreshed);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "google", 30_000, NOW + 2_000), ObserveOutcome::Refreshed);
        let snapshot = pool.snapshot("cdn.example", NOW + 2_000).unwrap();
        let candidate = candidate(&snapshot, 1);
        assert_eq!(candidate.origins.len(), 2);
        assert_eq!(candidate.origins[0], Origin {
            source: "cloudflare".into(),
            ttl_ms: 120_000,
            observed_at_ms: NOW + 1_000,
            expires_at_ms: NOW + 121_000,
        });
        assert_eq!(candidate.origins[1].source, "google");
        assert_eq!(candidate.origins[1].ttl_ms, 30_000);
        assert_eq!(candidate.state, CandidateState::Unverified);
        assert!(candidate.selected);
        assert_eq!(candidate.selection, SelectionReason::Selected { rank: 1 });
    }

    #[test]
    fn ttl_is_capped_and_zero_is_stale_not_cacheable() {
        let mut pool = CandidatePool::new(HealingConfig { max_ttl_ms: 5_000, ..HealingConfig::default() });
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        observe(&mut pool, "cdn.example", 1, "cloudflare", 3_600_000, NOW);
        observe(&mut pool, "cdn.example", 2, "google", 0, NOW);
        let snapshot = pool.snapshot("cdn.example", NOW).unwrap();
        assert_eq!(candidate(&snapshot, 1).origins[0].ttl_ms, 5_000);
        assert_eq!(candidate(&snapshot, 2).origins[0].ttl_ms, 0);
        assert_eq!(candidate(&snapshot, 2).state, CandidateState::Stale);
        assert_eq!(candidate(&snapshot, 2).selection, SelectionReason::Stale);
        assert_eq!(snapshot.selected, Some(address(1)));
        assert_eq!(pool.rank("cdn.example", NOW), vec![address(1)]);
        assert_eq!(pool.select("cdn.example", NOW + 5_000), None);
        assert_eq!(pool.rank("cdn.example", NOW + 5_000), Vec::<SocketAddr>::new());
        observe(&mut pool, "cdn.example", 1, "cloudflare", 5_000, NOW + 5_000);
        assert_eq!(pool.select("cdn.example", NOW + 5_000), Some(address(1)));
    }

    #[test]
    fn health_records_rate_latency_timeouts_and_reason_breakdown() {
        let mut pool = CandidatePool::new(HealingConfig::default());
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        observe(&mut pool, "cdn.example", 1, "cloudflare", 60_000, NOW);
        assert!(pool.record_outcome("cdn.example", address(1), NOW + 10, AttemptResult::Success { first_byte_ms: 200 }));
        assert!(pool.record_outcome("cdn.example", address(1), NOW + 20, AttemptResult::Success { first_byte_ms: 400 }));
        // Alpha 1/4: (200 * 3 + 400) / 4 = 250.
        let first = pool.snapshot("cdn.example", NOW + 20).unwrap();
        let c = candidate(&first, 1);
        assert_eq!(c.successes, 2);
        assert_eq!(c.ewma_first_byte_ms, Some(250));
        assert_eq!(c.last_first_byte_ms, Some(400));
        assert_eq!(c.success_rate_ppm, Some(1_000_000));
        assert_eq!(c.state, CandidateState::Healthy);
        assert_eq!(c.last_verified_at_ms, Some(NOW + 20));

        assert!(pool.record_outcome("cdn.example", address(1), NOW + 30, AttemptResult::Failure(FailureKind::Timeout)));
        let suspect = pool.snapshot("cdn.example", NOW + 30).unwrap();
        let c = candidate(&suspect, 1);
        assert_eq!(c.state, CandidateState::Suspect { consecutive_failures: 1, last_failure: FailureKind::Timeout });
        assert_eq!(c.failures, 1);
        assert_eq!(c.timeouts, 1);
        assert_eq!(c.failure_counts, vec![FailureCount { kind: FailureKind::Timeout, count: 1 }]);
        assert_eq!(c.success_rate_ppm, Some(666_666));
        assert_eq!(c.last_verified_at_ms, Some(NOW + 20));
        assert_eq!(c.last_failure_at_ms, Some(NOW + 30));
        assert_eq!(c.last_failure, Some(FailureKind::Timeout));

        assert!(pool.record_outcome("cdn.example", address(1), NOW + 40, AttemptResult::Success { first_byte_ms: 100 }));
        // (250 * 3 + 100) / 4 = 212.5, rounded to nearest millisecond.
        let recovered = pool.snapshot("cdn.example", NOW + 40).unwrap();
        let c = candidate(&recovered, 1);
        assert_eq!(c.ewma_first_byte_ms, Some(213));
        assert_eq!(c.state, CandidateState::Healthy);
        assert_eq!(c.consecutive_failures, 0);
        assert_eq!(c.success_rate_ppm, Some(750_000));
        assert_eq!(c.timeouts, 1, "lifetime breakdown survives recovery");
        assert_eq!(c.last_failure, Some(FailureKind::Timeout));
        assert!(!pool.record_outcome("cdn.example", address(99), NOW, AttemptResult::Success { first_byte_ms: 1 }));
        assert!(!pool.record_outcome("other.example", address(1), NOW, AttemptResult::Success { first_byte_ms: 1 }));
    }

    #[test]
    fn three_consecutive_failures_quarantine_then_due_at_low_priority() {
        let mut pool = CandidatePool::new(HealingConfig {
            failure_threshold: 3,
            base_quarantine_ms: 1_000,
            max_quarantine_ms: 8_000,
            ..HealingConfig::default()
        });
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        observe(&mut pool, "cdn.example", 1, "cloudflare", 60_000, NOW);
        observe(&mut pool, "cdn.example", 2, "cloudflare", 60_000, NOW);
        for offset in [10, 20] {
            pool.record_outcome("cdn.example", address(1), NOW + offset, AttemptResult::Failure(FailureKind::Timeout));
            assert!(pool.rank("cdn.example", NOW + offset).contains(&address(1)), "suspect is still dialable");
            assert_eq!(candidate(&pool.snapshot("cdn.example", NOW + offset).unwrap(), 1).state,
                CandidateState::Suspect { consecutive_failures: (offset / 10) as u32, last_failure: FailureKind::Timeout });
        }
        pool.record_outcome("cdn.example", address(1), NOW + 30, AttemptResult::Failure(FailureKind::Timeout));
        let quarantined = pool.snapshot("cdn.example", NOW + 30).unwrap();
        assert_eq!(quarantined.selected, Some(address(2)));
        assert_eq!(quarantined.earliest_retry_at_ms, Some(NOW + 1_030));
        let c = candidate(&quarantined, 1);
        assert_eq!(c.state, CandidateState::Quarantined { until_ms: NOW + 1_030 });
        assert_eq!(c.selection, SelectionReason::CoolingDown { until_ms: NOW + 1_030 });
        assert!(!c.selected);
        assert_eq!(pool.rank("cdn.example", NOW + 30), vec![address(2)]);
        assert_eq!(pool.select("cdn.example", NOW + 1_029), Some(address(2)));
        assert_eq!(candidate(&pool.snapshot("cdn.example", NOW + 1_030).unwrap(), 1).state,
            CandidateState::RecoveryDue { retry_at_ms: NOW + 1_030 });
        assert_eq!(pool.rank("cdn.example", NOW + 1_030), vec![address(2), address(1)]);

        // A second address failing too leaves only the recovery-due address.
        for offset in [40, 50, 60] {
            pool.record_outcome("cdn.example", address(2), NOW + offset, AttemptResult::Failure(FailureKind::Refused));
        }
        assert_eq!(pool.select("cdn.example", NOW + 1_030), Some(address(1)));
        let due = pool.snapshot("cdn.example", NOW + 1_030).unwrap();
        assert_eq!(candidate(&due, 1).selection, SelectionReason::Selected { rank: 1 });
        assert_eq!(candidate(&due, 2).state, CandidateState::Quarantined { until_ms: NOW + 1_060 });
        assert_eq!(pool.select("cdn.example", NOW + 1_029), None);
    }

    #[test]
    fn repeated_failures_back_off_exponentially_but_never_exceed_the_cap() {
        let mut pool = CandidatePool::new(HealingConfig {
            failure_threshold: 3,
            base_quarantine_ms: 1_000,
            max_quarantine_ms: 8_000,
            ..HealingConfig::default()
        });
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        observe(&mut pool, "cdn.example", 1, "cloudflare", 600_000, NOW);
        let mut last_until = NOW;
        for (attempt, expected_cooldown) in [(1, 0), (2, 0), (3, 1_000), (4, 2_000), (5, 4_000), (6, 8_000), (7, 8_000)] {
            let now = last_until + 1;
            pool.record_outcome("cdn.example", address(1), now, AttemptResult::Failure(FailureKind::Unreachable));
            let snapshot = pool.snapshot("cdn.example", now).unwrap();
            let c = candidate(&snapshot, 1);
            assert_eq!(c.consecutive_failures, attempt);
            if expected_cooldown == 0 {
                assert_eq!(c.state, CandidateState::Suspect { consecutive_failures: attempt, last_failure: FailureKind::Unreachable });
            } else {
                last_until = now + expected_cooldown;
                assert_eq!(c.state, CandidateState::Quarantined { until_ms: last_until });
            }
        }
        pool.record_outcome("cdn.example", address(1), last_until + 1, AttemptResult::Success { first_byte_ms: 80 });
        let recovered = pool.snapshot("cdn.example", last_until + 1).unwrap();
        let c = candidate(&recovered, 1);
        assert_eq!(c.state, CandidateState::Healthy);
        assert_eq!(c.consecutive_failures, 0);
        assert_eq!(c.successes, 1);
        assert_eq!(c.failures, 7);
        assert_eq!(c.timeouts, 0);
        assert_eq!(c.failure_counts, vec![FailureCount { kind: FailureKind::Unreachable, count: 7 }]);
        assert_eq!(pool.select("cdn.example", last_until + 1), Some(address(1)));
    }

    #[test]
    fn healthy_ranking_prefers_success_ratio_then_latency_not_raw_sample_count() {
        let mut pool = CandidatePool::new(HealingConfig::default());
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        for last in [1, 2, 3] {
            observe(&mut pool, "cdn.example", last, "cloudflare", 600_000, NOW);
        }
        // .1: 1/1 success, slow. .2: 3/4 success, fast. .3: 2/2 success, medium.
        pool.record_outcome("cdn.example", address(1), NOW, AttemptResult::Success { first_byte_ms: 1_000 });
        pool.record_outcome("cdn.example", address(2), NOW, AttemptResult::Failure(FailureKind::Timeout));
        for _ in 0..3 {
            pool.record_outcome("cdn.example", address(2), NOW, AttemptResult::Success { first_byte_ms: 300 });
        }
        for _ in 0..2 {
            pool.record_outcome("cdn.example", address(3), NOW, AttemptResult::Success { first_byte_ms: 500 });
        }
        assert_eq!(pool.rank("cdn.example", NOW), vec![address(3), address(1), address(2)]);
        let snapshot = pool.snapshot("cdn.example", NOW).unwrap();
        assert_eq!(candidate(&snapshot, 1).selection, SelectionReason::LowerPriority { ahead: 1 });
        assert_eq!(candidate(&snapshot, 2).selection, SelectionReason::LowerPriority { ahead: 2 });
        assert_eq!(candidate(&snapshot, 2).success_rate_ppm, Some(750_000));
        assert_eq!(candidate(&snapshot, 2).ewma_first_byte_ms, Some(300));
    }

    #[test]
    fn recovery_claims_are_bounded_fair_and_expire_abandoned_leases() {
        let mut pool = CandidatePool::new(HealingConfig {
            failure_threshold: 2,
            base_quarantine_ms: 1_000,
            max_quarantine_ms: 8_000,
            max_concurrent_probes: 2,
            probe_lease_ms: 5_000,
            ..HealingConfig::default()
        });
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        for last in [1, 2, 3, 4] {
            observe(&mut pool, "cdn.example", last, "cloudflare", 600_000, NOW);
        }
        for last in [1, 2, 3] {
            for _ in 0..2 {
                pool.record_outcome("cdn.example", address(last), NOW, AttemptResult::Failure(FailureKind::Unreachable));
            }
        }
        pool.record_outcome("cdn.example", address(4), NOW, AttemptResult::Success { first_byte_ms: 90 });
        let due = NOW + 1_000;
        assert_eq!(pool.rank("cdn.example", due), vec![address(4), address(1), address(2), address(3)]);
        let claims = pool.claim_probes(due, 10);
        assert_eq!(claims.len(), 2, "global probe budget is two");
        assert_eq!(claims[0], ProbeClaim { domain: "cdn.example".into(), addr: address(1), quarantined_until_ms: due });
        assert_eq!(claims[1].addr, address(2));
        assert!(pool.claim_probes(due + 1, 10).is_empty());
        assert_eq!(pool.rank("cdn.example", due + 1), vec![address(4), address(3)]);
        let snapshot = pool.snapshot("cdn.example", due + 1).unwrap();
        assert_eq!(candidate(&snapshot, 1).state, CandidateState::Probing);
        assert_eq!(candidate(&snapshot, 1).selection, SelectionReason::ProbeInFlight);

        // Nobody reported the first two attempts. Their leases expire; the
        // never-claimed third candidate goes first rather than starving.
        let after_lease = due + 5_000;
        let retry = pool.claim_probes(after_lease, 10);
        assert_eq!(retry.iter().map(|claim| claim.addr).collect::<Vec<_>>(), vec![address(3), address(1)]);
        // Reporting an outcome clears the lease and keeps the success.
        assert!(pool.record_outcome("cdn.example", address(1), after_lease + 1, AttemptResult::Success { first_byte_ms: 70 }));
        let healed = pool.snapshot("cdn.example", after_lease + 1).unwrap();
        assert_eq!(candidate(&healed, 1).state, CandidateState::Healthy);
        assert_eq!(healed.selected, Some(address(4)));
        assert_eq!(
            pool.rank("cdn.example", after_lease + 1),
            vec![address(4), address(1), address(2)],
            "an expired lease makes the unprobed recovery due at lowest priority again"
        );
        // Stale addresses are never probed from cache.
        pool.record_outcome("cdn.example", address(3), after_lease + 2, AttemptResult::Failure(FailureKind::Timeout));
        assert_eq!(pool.claim_probes(after_lease + 2, 10).iter().map(|c| c.addr).collect::<Vec<_>>(), vec![address(2)]);
        pool.claim_probes(after_lease + 2, 10);
        pool.record_outcome("cdn.example", address(2), after_lease + 3, AttemptResult::Failure(FailureKind::Timeout));
        assert!(pool.claim_probes(after_lease + 3, 10).is_empty());
        assert!(pool.claim_probes(after_lease + 600_000, 10).is_empty());
    }

    #[test]
    fn lookup_gate_enforces_admission_single_flight_interval_and_global_budget() {
        let mut pool = CandidatePool::new(HealingConfig {
            max_concurrent_lookups: 2,
            lookup_interval_ms: 1_000,
            lookup_lease_ms: 5_000,
            ..HealingConfig::default()
        });
        assert_eq!(pool.begin_lookup("a.example", NOW), LookupGrant::NotAdmitted);
        for name in ["a.example", "b.example", "c.example"] {
            pool.admit(name, AdmissionReason::UserVisited, NOW);
        }
        assert_eq!(pool.begin_lookup("A.EXAMPLE.", NOW), LookupGrant::Granted);
        assert!(pool.snapshot("a.example", NOW).unwrap().lookup_in_flight);
        assert_eq!(pool.begin_lookup("a.example", NOW + 1), LookupGrant::InFlight);
        assert_eq!(pool.begin_lookup("b.example", NOW), LookupGrant::Granted);
        assert_eq!(pool.begin_lookup("c.example", NOW), LookupGrant::Busy);
        assert!(pool.finish_lookup("a.example", NOW + 100));
        assert!(!pool.snapshot("a.example", NOW + 100).unwrap().lookup_in_flight);
        assert_eq!(pool.begin_lookup("a.example", NOW + 200), LookupGrant::RateLimited { retry_at_ms: NOW + 1_100 });
        assert_eq!(pool.begin_lookup("a.example", NOW + 1_100), LookupGrant::Granted);
        // b's abandoned lease expires five seconds after it began.
        assert_eq!(pool.begin_lookup("c.example", NOW + 5_000), LookupGrant::Granted, "b's abandoned lease expired");
        assert_eq!(pool.begin_lookup("c.example", NOW + 6_100), LookupGrant::InFlight);
        assert!(!pool.finish_lookup("missing.example", NOW));
    }

    #[test]
    fn domain_capacity_evicts_least_recently_used_idle_names_only() {
        let mut pool = CandidatePool::new(HealingConfig { max_domains: 2, ..HealingConfig::default() });
        assert!(pool.admit("a.example", AdmissionReason::UserVisited, 10));
        assert!(pool.admit("b.example", AdmissionReason::RuleOwned, 20));
        assert!(pool.admit("a.example", AdmissionReason::UserVisited, 30));
        assert!(pool.admit("c.example", AdmissionReason::UserVisited, 40));
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.admission("a.example"), Some(AdmissionReason::UserVisited));
        assert_eq!(pool.admission("b.example"), None);
        assert_eq!(pool.admission("c.example"), Some(AdmissionReason::UserVisited));
        assert_eq!(pool.begin_lookup("a.example", 50), LookupGrant::Granted);
        assert!(pool.admit("d.example", AdmissionReason::UserVisited, 60));
        assert_eq!(pool.admission("c.example"), None, "idle c is evicted, active a is kept");
        assert!(pool.snapshot("a.example", 60).unwrap().lookup_in_flight);
        let mut tiny = CandidatePool::new(HealingConfig { max_domains: 1, ..HealingConfig::default() });
        tiny.admit("a.example", AdmissionReason::RuleOwned, 0);
        tiny.begin_lookup("a.example", 0);
        assert!(!tiny.admit("b.example", AdmissionReason::RuleOwned, 1), "cannot evict the only busy name");
        tiny.finish_lookup("a.example", 1);
        assert!(tiny.admit("b.example", AdmissionReason::RuleOwned, 2));
        assert!(tiny.remove("B.EXAMPLE."));
        assert!(tiny.is_empty());
    }

    #[test]
    fn candidate_origin_and_source_inputs_are_bounded_and_validated() {
        let mut pool = CandidatePool::new(HealingConfig {
            max_candidates_per_domain: 2,
            max_origins_per_candidate: 2,
            ..HealingConfig::default()
        });
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "  ", 60_000, NOW), ObserveOutcome::InvalidSource);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "bad\nsource", 60_000, NOW), ObserveOutcome::InvalidSource);
        assert_eq!(observe(&mut pool, "cdn.example", 1, &"x".repeat(65), 60_000, NOW), ObserveOutcome::InvalidSource);
        assert_eq!(observe(&mut pool, "cdn.example", 1, " cloudflare ", 60_000, NOW), ObserveOutcome::Added);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "google", 60_000, NOW + 1), ObserveOutcome::Refreshed);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "quad9", 60_000, NOW + 2), ObserveOutcome::Refreshed);
        let snapshot = pool.snapshot("cdn.example", NOW + 2).unwrap();
        let origins: Vec<&str> = candidate(&snapshot, 1).origins.iter().map(|o| o.source.as_str()).collect();
        assert_eq!(origins, vec!["google", "quad9"], "oldest origin is replaced at the cap");
        assert_eq!(observe(&mut pool, "cdn.example", 2, "cloudflare", 60_000, NOW), ObserveOutcome::Added);
        assert_eq!(observe(&mut pool, "cdn.example", 3, "cloudflare", 60_000, NOW), ObserveOutcome::PoolFull);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "cloudflare", 60_000, NOW + 3), ObserveOutcome::Refreshed);
        assert_eq!(pool.snapshot("cdn.example", NOW + 3).unwrap().candidates.len(), 2);
        assert_eq!(observe(&mut pool, "unknown.example", 1, "cloudflare", 60_000, NOW), ObserveOutcome::NotAdmitted);
    }

    #[test]
    fn persisted_health_keeps_ttl_and_advances_cooldown_across_process_downtime() {
        let mut pool = CandidatePool::new(HealingConfig::default());
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "cloudflare", 600_000, NOW), ObserveOutcome::Added);
        assert_eq!(observe(&mut pool, "cdn.example", 1, "google", 600_000, NOW + 10), ObserveOutcome::Refreshed);
        assert!(pool.record_outcome("cdn.example", address(1), NOW + 20, AttemptResult::Success { first_byte_ms: 80 }));
        for offset in 0..3 {
            assert!(pool.record_outcome("cdn.example", address(1), NOW + 30 + offset, AttemptResult::Failure(FailureKind::Timeout)));
        }
        let saved = pool.export_state(NOW + 100);
        let before = pool.snapshot("cdn.example", NOW + 100).unwrap();
        assert_eq!(before.candidates[0].successes, 1);
        assert_eq!(before.candidates[0].failures, 3);
        assert_eq!(before.candidates[0].timeouts, 3);
        assert!(matches!(before.candidates[0].state, CandidateState::Quarantined { .. }));

        let new_now = 9_000_000;
        let mut restored = CandidatePool::new(HealingConfig::default());
        assert_eq!(restored.restore_state(&saved, new_now, 5_000), Ok(1));
        let after = restored.snapshot("cdn.example", new_now).unwrap();
        let health = candidate(&after, 1);
        assert_eq!(health.successes, 1);
        assert_eq!(health.failures, 3);
        assert_eq!(health.timeouts, 3);
        assert_eq!(health.ewma_first_byte_ms, Some(80));
        assert_eq!(health.last_verified_at_ms, Some(new_now - 5_080));
        assert_eq!(health.last_failure_at_ms, Some(new_now - 5_068));
        assert_eq!(health.origins.len(), 2);
        assert_eq!(health.origins[0].expires_at_ms, new_now + 594_900);
        assert_eq!(health.origins[1].expires_at_ms, new_now + 594_910);
        assert!(restored.claim_probes(new_now, 1).is_empty(), "still cooling down");

        // The cooldown ends during an outage while the resolver TTL is still valid.
        let mut later = CandidatePool::new(HealingConfig::default());
        assert_eq!(later.restore_state(&saved, new_now, 120_000), Ok(1));
        assert_eq!(later.claim_probes(new_now, 1).len(), 1, "cooldown is due for a low-priority probe");

        // A longer outage also expires the DNS provenance: no probe without a fresh answer.
        let mut expired = CandidatePool::new(HealingConfig::default());
        assert_eq!(expired.restore_state(&saved, new_now, 700_000), Ok(1));
        let stale = expired.snapshot("cdn.example", new_now).unwrap();
        assert_eq!(stale.candidates[0].state, CandidateState::Stale);
        assert!(expired.claim_probes(new_now, 1).is_empty());
    }

    #[test]
    fn corrupt_oversized_or_unknown_snapshots_never_replace_live_state() {
        let mut pool = CandidatePool::new(HealingConfig::default());
        pool.admit("live.example", AdmissionReason::UserVisited, NOW);
        for (input, expected) in [
            ("{", "healing snapshot is not valid JSON"),
            ("{\"version\":99,\"saved_at_ms\":0,\"domains\":[]}", "unsupported healing snapshot version"),
        ] {
            assert_eq!(pool.restore_state(input, NOW, 0), Err(expected));
            assert!(pool.snapshot("live.example", NOW).is_some());
        }
        let oversized = " ".repeat(MAX_PERSISTED_BYTES + 1);
        assert_eq!(pool.restore_state(&oversized, NOW, 0), Err("healing snapshot exceeds size budget"));
        assert!(pool.snapshot("live.example", NOW).is_some());
    }

    #[test]
    fn imported_snapshots_enforce_pool_budgets_and_drop_invalid_provenance() {
        let mut source = CandidatePool::new(HealingConfig::default());
        source.admit("old.example", AdmissionReason::UserVisited, NOW);
        source.admit("cdn.example", AdmissionReason::RuleOwned, NOW + 10);
        observe(&mut source, "old.example", 1, "cloudflare", 60_000, NOW);
        observe(&mut source, "cdn.example", 2, "cloudflare", 60_000, NOW + 10);
        let mut json: serde_json::Value = serde_json::from_str(&source.export_state(NOW + 20)).unwrap();
        for pair in json["domains"].as_array_mut().unwrap() {
            if pair[0].as_str() == Some("cdn.example") {
                // Forged future timestamps must not become live leases or keep
                // an address quarantined indefinitely.
                let entry = pair[1].as_object_mut().unwrap();
                entry.insert("lookup_started_at_ms".into(), serde_json::json!(u64::MAX));
                let candidates = entry["candidates"].as_object_mut().unwrap();
                let candidate = candidates.values_mut().next().unwrap().as_object_mut().unwrap();
                candidate.insert("last_verified_at_ms".into(), serde_json::json!(u64::MAX));
                candidate.insert("in_flight_since_ms".into(), serde_json::json!(u64::MAX));
                candidate.insert("quarantined_until_ms".into(), serde_json::json!(u64::MAX));
            }
        }
        let forged = serde_json::to_string(&json).unwrap();
        let mut clamped = CandidatePool::new(HealingConfig::default());
        assert_eq!(clamped.restore_state(&forged, NOW + 20, 0), Ok(2));
        let healed = clamped.snapshot("cdn.example", NOW + 20).unwrap();
        let cap = HealingConfig::default().max_quarantine_ms;
        assert_eq!(healed.candidates[0].last_verified_at_ms, Some(NOW + 20));
        assert_eq!(healed.candidates[0].state, CandidateState::Quarantined { until_ms: NOW + 20 + cap });
        assert_eq!(clamped.begin_lookup("cdn.example", NOW + 21), LookupGrant::Granted, "old lookup lease was cleared");

        let valid = source.export_state(NOW + 20);
        let mut bounded = CandidatePool::new(HealingConfig { max_domains: 1, ..HealingConfig::default() });
        assert_eq!(bounded.restore_state(&valid, NOW + 20, 0), Ok(1));
        let only = bounded.snapshots(NOW + 20);
        assert_eq!(only[0].domain, "cdn.example", "most recently accessed name survives the budget");

        let mut tiny = CandidatePool::new(HealingConfig { max_candidates_per_domain: 0, ..HealingConfig::default() });
        assert_eq!(tiny.restore_state(&valid, NOW + 20, 0), Ok(2));
        assert_eq!(tiny.snapshot("cdn.example", NOW + 20).unwrap().candidates.len(), 1, "config is bounded to at least one");
    }

    #[test]
    fn recovery_probe_only_heals_on_verified_certificate_and_backs_off_failures() {
        let mut pool = CandidatePool::new(HealingConfig {
            failure_threshold: 1,
            base_quarantine_ms: 1_000,
            max_quarantine_ms: 8_000,
            probe_lease_ms: 5_000,
            ..HealingConfig::default()
        });
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        observe(&mut pool, "cdn.example", 1, "cloudflare", 600_000, NOW);
        assert!(pool.record_outcome(
            "cdn.example",
            address(1),
            NOW,
            AttemptResult::Failure(FailureKind::Timeout),
        ));
        let due = NOW + 1_000;
        assert_eq!(pool.claim_probes(due, 4).len(), 1);

        // An inconclusive handshake is not evidence that the address is bad.
        // It releases the probe lease, keeps the counters, and defers retry.
        assert!(pool.record_probe_outcome(
            "cdn.example",
            address(1),
            due,
            ProbeOutcome::Inconclusive,
        ));
        let deferred = pool.snapshot("cdn.example", due).unwrap();
        let candidate_after_inconclusive = candidate(&deferred, 1);
        assert_eq!(candidate_after_inconclusive.failures, 1);
        assert_eq!(candidate_after_inconclusive.successes, 0);
        assert_eq!(candidate_after_inconclusive.state, CandidateState::Quarantined { until_ms: due + 1_000 });
        assert_eq!(deferred.earliest_retry_at_ms, Some(due + 1_000));
        assert_eq!(candidate_after_inconclusive.selection, SelectionReason::CoolingDown { until_ms: due + 1_000 });
        assert!(pool.claim_probes(due + 1, 4).is_empty(), "inconclusive probe is not retried immediately");

        let second = due + 1_000;
        assert_eq!(pool.claim_probes(second, 4).len(), 1);
        assert!(pool.record_probe_outcome(
            "cdn.example",
            address(1),
            second,
            ProbeOutcome::Failed(FailureKind::Unreachable),
        ));
        let backed_off = pool.snapshot("cdn.example", second).unwrap();
        let candidate_after_failure = candidate(&backed_off, 1);
        assert_eq!(candidate_after_failure.failures, 2);
        assert_eq!(candidate_after_failure.consecutive_failures, 2);
        assert_eq!(candidate_after_failure.last_failure, Some(FailureKind::Unreachable));
        assert_eq!(candidate_after_failure.state, CandidateState::Quarantined { until_ms: second + 2_000 });
        assert!(pool.claim_probes(second + 1_999, 4).is_empty());

        let third = second + 2_000;
        assert_eq!(pool.claim_probes(third, 4).len(), 1);
        assert!(pool.record_probe_outcome(
            "cdn.example",
            address(1),
            third,
            ProbeOutcome::Verified { first_byte_ms: 85 },
        ));
        let healed = pool.snapshot("cdn.example", third).unwrap();
        let candidate_after_verify = candidate(&healed, 1);
        assert_eq!(candidate_after_verify.state, CandidateState::Healthy);
        assert_eq!(candidate_after_verify.successes, 1);
        assert_eq!(candidate_after_verify.failures, 2, "lifetime evidence stays visible");
        assert_eq!(candidate_after_verify.consecutive_failures, 0);
        assert_eq!(candidate_after_verify.ewma_first_byte_ms, Some(85));
        assert_eq!(candidate_after_verify.last_verified_at_ms, Some(third));
        assert_eq!(healed.selected, Some(address(1)));
        assert_eq!(healed.earliest_retry_at_ms, None);
        assert!(pool.claim_probes(third + 60_000, 4).is_empty(), "a healed address is no longer a recovery target");
    }

    #[test]
    fn recovery_probes_leave_plaintext_candidates_to_normal_dials() {
        let mut pool = CandidatePool::new(HealingConfig {
            failure_threshold: 1,
            base_quarantine_ms: 1_000,
            max_quarantine_ms: 8_000,
            ..HealingConfig::default()
        });
        let tls = address(1);
        let plaintext = SocketAddr::from(([192, 0, 2, 80], 80));
        pool.admit("example.test", AdmissionReason::RuleOwned, NOW);
        pool.observe("example.test", tls, "rules", Duration::from_secs(600), NOW);
        pool.observe("example.test", plaintext, "rules", Duration::from_secs(600), NOW);
        for target in [tls, plaintext] {
            pool.record_outcome("example.test", target, NOW, AttemptResult::Failure(FailureKind::Refused));
        }
        let due = NOW + 1_000;
        let claims = pool.claim_probes(due, 4);
        assert_eq!(claims.iter().map(|claim| claim.addr).collect::<Vec<_>>(), vec![tls]);
        let snapshot = pool.snapshot("example.test", due).unwrap();
        let plain = snapshot.candidates.iter().find(|c| c.addr == plaintext).unwrap();
        assert_eq!(plain.state, CandidateState::RecoveryDue { retry_at_ms: due });
        assert_eq!(plain.selection, SelectionReason::Selected { rank: 1 }, "due address remains a last-resort dial target");
    }
}
