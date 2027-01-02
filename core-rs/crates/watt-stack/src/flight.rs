//! Bounded, privacy-conscious connection flight records.
//!
//! A record is written once, when the TCP relay has finished with a flow. It
//! contains routing metadata and byte counts, never payload bytes, credentials,
//! or proxy URLs. The ring is deliberately small: observability must not grow
//! with traffic or displace forwarding memory.

use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};

pub const MAX_FLIGHT_RECORDS: usize = 64;
/// Hard per-connection event budget. A large race or a proxy retry loop must
/// not be able to turn one diagnostic record into unbounded memory.
pub const MAX_FLIGHT_EVENTS: usize = 32;

/// One observed transition in a connection's life. `at_ms` is measured from
/// the client flow being accepted, so the final record is a relative timeline.
/// Detail codes are stable, credential-free machine labels localized by the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlightEvent {
    pub at_ms: u64,
    pub stage: &'static str,
    pub detail: &'static str,
    pub address: Option<IpAddr>,
    pub exit_label: Option<&'static str>,
}

/// The final, measured shape of one relayed TCP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlightRecord {
    pub id: u64,
    /// Milliseconds since the relay epoch when the client's flow was accepted.
    pub opened_ms: u64,
    pub duration_ms: u64,
    pub host: Option<String>,
    pub source: IpAddr,
    pub destination: IpAddr,
    pub reason: &'static str,
    pub steered: bool,
    pub candidates: usize,
    /// Winning socket selected by the per-flow race.
    pub winner: Option<SocketAddr>,
    pub exit_index: Option<usize>,
    pub exit_label: Option<&'static str>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// Stable machine-readable outcome; the UI supplies the localized wording.
    pub outcome: &'static str,
    /// Chronological stage transitions, oldest first, capped at MAX_FLIGHT_EVENTS.
    pub events: Vec<FlightEvent>,
    /// True when an optional transition was dropped because the budget was full.
    pub events_truncated: bool,
}

#[derive(Debug, Default)]
pub struct FlightRecorder {
    records: VecDeque<FlightRecord>,
    dropped: u64,
}

impl FlightRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, record: FlightRecord) {
        if self.records.len() == MAX_FLIGHT_RECORDS {
            self.records.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.records.push_back(record);
    }

    /// Oldest first, so callers can reverse for a newest-first view.
    pub fn records(&self) -> &VecDeque<FlightRecord> {
        &self.records
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn record(id: u64) -> FlightRecord {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let address = SocketAddr::new(ip, 443);
        FlightRecord {
            id,
            opened_ms: id,
            duration_ms: 1,
            host: Some("example.test".into()),
            source: ip,
            destination: ip,
            reason: "rule",
            steered: true,
            candidates: 1,
            winner: None,
            exit_index: None,
            exit_label: None,
            bytes_up: 0,
            bytes_down: 0,
            outcome: "connect_failed",
            events: Vec::new(),
            events_truncated: false,
        }
    }

    #[test]
    fn ring_is_hard_bounded_and_reports_every_eviction() {
        let mut recorder = FlightRecorder::new();
        for id in 0..(MAX_FLIGHT_RECORDS as u64 + 7) {
            recorder.push(record(id));
        }
        assert_eq!(recorder.records().len(), MAX_FLIGHT_RECORDS);
        assert_eq!(recorder.dropped(), 7);
        assert_eq!(recorder.records().front().unwrap().id, 7);
        assert_eq!(recorder.records().back().unwrap().id, MAX_FLIGHT_RECORDS as u64 + 6);
    }
}
