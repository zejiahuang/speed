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
    next_trial: u64,
    events: Vec<ExitEvent>,
}

impl EgressPool {
    /// Build from the existing single primary and an optional ordered backup
    /// list. No background probing is started here: a probe would itself be an
    /// upstream connection and must obey the same lifecycle and budgets.
    pub fn new(primary: Option<ProxyConfig>, backups: &[ProxyConfig]) -> Self {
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
        Self {
            exits,
            next_trial: 1,
            events: Vec::new(),
        }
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

    /// Pick the first usable exit, skipping bits in `excluded` (the exits that
    /// already failed this flow). Closed exits always beat a half-open probe.
    /// An expired cooldown allows exactly one probe at a time.
    pub fn select(&mut self, now: Instant, excluded: u32) -> Option<usize> {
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
        let closed = (0..self.exits.len())
            .find(|&index| {
                excluded & (1u32 << index) == 0
                    && self.exits[index].state == ExitState::Closed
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
        })?;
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

    /// Give back a half-open trial slot when the local side could not even
    /// create the socket. That is not evidence against the remote exit.
    pub fn release_trial(&mut self, index: usize) {
        if let Some(exit) = self.exits.get_mut(index) {
            if matches!(exit.state, ExitState::HalfOpen { trial: Some(_) }) {
                exit.state = ExitState::HalfOpen { trial: None };
            }
        }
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
}
