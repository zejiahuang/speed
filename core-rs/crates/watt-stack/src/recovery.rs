//! Low-priority certificate revalidation for temporarily quarantined addresses.
//!
//! The candidate pool owns the policy: which addresses are due, how many may
//! be probed at once, how long a lease lasts, and how failures back off. This
//! module only runs the bounded background work. Each probe is a separate,
//! read-only TLS handshake to one already-admitted address; it never carries
//! user traffic and never changes a route directly.
//!
//! Results return through a channel and are applied on the relay thread. A
//! report is accepted only for the current claim generation and before its
//! lease expires, so a late result from an abandoned probe cannot clear a newer
//! quarantine or release a newer lease. A probe thread that dies without
//! reporting is recovered by the same lease expiry used by the pool.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::Instant;

use watt_net::probe::{self, Probe};

use crate::healing::{CandidatePool, FailureKind, ProbeOutcome};

type ProbeFn = fn(SocketAddr, &str) -> Probe;

#[derive(Clone, Debug)]
struct ProbeReport {
    domain: String,
    addr: SocketAddr,
    generation: u64,
    outcome: ProbeOutcome,
}

#[derive(Clone, Copy, Debug)]
struct PendingProbe {
    generation: u64,
    expires_at_ms: u64,
}

/// Channel-backed scheduler used by [`crate::tcp::TcpRelay`].
#[derive(Debug)]
pub(crate) struct ProbeRecovery {
    sender: Sender<ProbeReport>,
    receiver: Receiver<ProbeReport>,
    pending: HashMap<(String, SocketAddr), PendingProbe>,
    next_generation: u64,
    probe: ProbeFn,
}

impl ProbeRecovery {
    pub(crate) fn new() -> Self {
        Self::with_probe(probe::check)
    }

    fn with_probe(probe: ProbeFn) -> Self {
        let (sender, receiver) = mpsc::channel();
        Self {
            sender,
            receiver,
            pending: HashMap::new(),
            next_generation: 1,
            probe,
        }
    }

    /// Apply finished probes, then reserve and start any newly due ones.
    /// `enabled` mirrors the relay's certificate-check setting; when it is off
    /// no new work is started, while already-finished reports are still drained.
    pub(crate) fn poll(&mut self, pool: &mut CandidatePool, now_ms: u64, enabled: bool) {
        // Expired claims belong to the pool again. Dropping their generations
        // also ensures any report arriving later is ignored as stale.
        self.pending.retain(|_, pending| pending.expires_at_ms > now_ms);
        loop {
            match self.receiver.try_recv() {
                Ok(report) => self.apply(pool, report, now_ms),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        if !enabled {
            return;
        }

        let max_concurrent = pool.config().max_concurrent_probes;
        let lease_ms = pool.config().probe_lease_ms;
        for claim in pool.claim_probes(now_ms, max_concurrent) {
            let generation = self.next_generation;
            self.next_generation = self.next_generation.wrapping_add(1);
            if self.next_generation == 0 {
                self.next_generation = 1;
            }
            let sender = self.sender.clone();
            let domain = claim.domain.clone();
            let addr = claim.addr;
            let probe = self.probe;
            let started = thread::Builder::new()
                .name("watt-recovery-probe".into())
                .spawn(move || {
                    let at = Instant::now();
                    let verdict = probe(addr, &domain);
                    let elapsed_ms = at.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    let outcome = match verdict {
                        Probe::Covers => ProbeOutcome::Verified { first_byte_ms: elapsed_ms },
                        Probe::DoesNotCover => ProbeOutcome::Failed(FailureKind::Certificate),
                        Probe::Unreachable => ProbeOutcome::Failed(FailureKind::Unreachable),
                        Probe::Inconclusive => ProbeOutcome::Inconclusive,
                    };
                    // If the relay was dropped the receiver is gone and this
                    // detached worker simply ends; there is no state to apply.
                    let _ = sender.send(ProbeReport { domain, addr, generation, outcome });
                });
            match started {
                Ok(_) => {
                    self.pending.insert(
                        (claim.domain, addr),
                        PendingProbe {
                            generation,
                            expires_at_ms: now_ms.saturating_add(lease_ms),
                        },
                    );
                }
                Err(error) => {
                    // Thread creation can fail under pressure. Release the
                    // lease and defer this candidate instead of leaving it
                    // marked Probing until the lease expires.
                    log::debug!(
                        "watt: could not start recovery probe for {} at {}: {error}",
                        claim.domain,
                        addr
                    );
                    pool.record_probe_outcome(
                        &claim.domain,
                        addr,
                        now_ms,
                        ProbeOutcome::Inconclusive,
                    );
                }
            }
        }
    }

    fn apply(&mut self, pool: &mut CandidatePool, report: ProbeReport, now_ms: u64) {
        let key = (report.domain.clone(), report.addr);
        let current = self
            .pending
            .get(&key)
            .is_some_and(|pending| {
                pending.generation == report.generation && pending.expires_at_ms > now_ms
            });
        if !current {
            return;
        }
        self.pending.remove(&key);
        if !pool.record_probe_outcome(&report.domain, report.addr, now_ms, report.outcome) {
            return;
        }
        match report.outcome {
            ProbeOutcome::Verified { first_byte_ms } => log::debug!(
                "watt: recovery probe verified {} at {} in {first_byte_ms} ms",
                report.domain,
                report.addr
            ),
            ProbeOutcome::Failed(kind) => log::debug!(
                "watt: recovery probe for {} at {} failed ({kind:?}); backoff extended",
                report.domain,
                report.addr
            ),
            ProbeOutcome::Inconclusive => log::debug!(
                "watt: recovery probe for {} at {} was inconclusive; retry deferred",
                report.domain,
                report.addr
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::healing::{AdmissionReason, AttemptResult, CandidateState, HealingConfig};
    use std::time::Duration;

    const NOW: u64 = 1_000_000;

    fn quarantined_pool() -> (CandidatePool, SocketAddr) {
        let addr = SocketAddr::from(([192, 0, 2, 1], 443));
        let mut pool = CandidatePool::new(HealingConfig {
            failure_threshold: 1,
            base_quarantine_ms: 1_000,
            max_quarantine_ms: 8_000,
            probe_lease_ms: 5_000,
            ..HealingConfig::default()
        });
        pool.admit("cdn.example", AdmissionReason::RuleOwned, NOW);
        pool.observe("cdn.example", addr, "cloudflare", Duration::from_secs(600), NOW);
        pool.record_outcome("cdn.example", addr, NOW, AttemptResult::Failure(FailureKind::Timeout));
        (pool, addr)
    }

    #[test]
    fn verified_worker_report_heals_and_stale_generation_is_ignored() {
        let (mut pool, addr) = quarantined_pool();
        let due = NOW + 1_000;
        let mut recovery = ProbeRecovery::with_probe(|_, _| Probe::Covers);
        recovery.poll(&mut pool, due, true);
        let snapshot = pool.snapshot("cdn.example", due).unwrap();
        assert_eq!(snapshot.candidates[0].state, CandidateState::Probing);
        assert_eq!(recovery.pending.len(), 1);

        let report = recovery
            .receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("fake probe worker reports promptly");
        assert_eq!(report.addr, addr);
        assert!(matches!(report.outcome, ProbeOutcome::Verified { .. }));

        // A delayed report from an older claim must not touch the current one.
        let mut stale = report.clone();
        stale.generation = report.generation.wrapping_add(1);
        recovery.apply(&mut pool, stale, due + 10);
        assert_eq!(
            pool.snapshot("cdn.example", due + 10).unwrap().candidates[0].state,
            CandidateState::Probing
        );

        recovery.apply(&mut pool, report, due + 20);
        let healed = pool.snapshot("cdn.example", due + 20).unwrap();
        assert_eq!(healed.candidates[0].state, CandidateState::Healthy);
        assert_eq!(healed.selected, Some(addr));
        assert!(recovery.pending.is_empty());
        assert_eq!(
            pool.snapshot("cdn.example", due + 20).unwrap().candidates[0].failures,
            1,
            "the original dial failure remains in lifetime counters"
        );
    }

    #[test]
    fn disabled_scheduler_starts_no_work_and_expired_reports_are_dropped() {
        let (mut pool, _) = quarantined_pool();
        let due = NOW + 1_000;
        let mut recovery = ProbeRecovery::with_probe(|_, _| Probe::Covers);
        recovery.poll(&mut pool, due, false);
        assert!(recovery.pending.is_empty());
        assert_eq!(
            pool.snapshot("cdn.example", due).unwrap().candidates[0].state,
            CandidateState::RecoveryDue { retry_at_ms: due }
        );

        recovery.poll(&mut pool, due, true);
        let report = recovery.receiver.recv_timeout(Duration::from_secs(5)).expect("worker reports");
        // Beyond the lease the pool may already have re-claimed this address;
        // the old worker's result has no authority over that newer claim.
        recovery.apply(&mut pool, report, due + 5_001);
        assert_eq!(
            pool.snapshot("cdn.example", due + 5_001).unwrap().candidates[0].state,
            CandidateState::RecoveryDue { retry_at_ms: due },
            "dropping the stale report leaves the expired lease to normal re-claiming"
        );
    }
}
