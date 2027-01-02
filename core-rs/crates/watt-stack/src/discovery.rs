//! Bounded, encrypted candidate discovery for names the kernel is already
//! routing or that a user's own handshake just revealed.
//!
//! The resolver pool owns no policy about which names may be queried: callers
//! must first obtain a [`crate::healing::LookupGrant`]. This module adds the
//! transport side, asking independent DoH providers for A and AAAA records and
//! returning each answer with its provider label and record TTL. It never scans
//! addresses or talks to plaintext resolvers.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::dns::{
    Message, CLASS_IN, FLAG_TC, TYPE_A, TYPE_AAAA,
};
use crate::doh::{DohEndpoint, DohResolver, Waiter};
use crate::healing::normalize_domain;

/// Independent providers, each bootstrapped by its own well-known address so a
/// stale system resolver cannot redirect discovery.
pub const DEFAULT_RESOLVERS: [(&str, &str, Ipv4Addr); 3] = [
    ("cloudflare-doh", "https://cloudflare-dns.com/dns-query", Ipv4Addr::new(1, 1, 1, 1)),
    ("google-doh", "https://dns.google/dns-query", Ipv4Addr::new(8, 8, 8, 8)),
    ("quad9-doh", "https://dns.quad9.net/dns-query", Ipv4Addr::new(9, 9, 9, 9)),
];

/// One address together with the TTL the provider attached to its record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveredAddress {
    pub addr: SocketAddr,
    pub ttl_secs: u32,
}

/// Progress from an active discovery. `Finished` is emitted exactly once per
/// started job, after all answers or at the deadline, so the caller can always
/// release its lookup lease.
#[derive(Debug)]
pub enum DiscoveryEvent {
    Answer {
        domain: String,
        source: &'static str,
        outcome: Result<Vec<DiscoveredAddress>, &'static str>,
    },
    Finished {
        domain: String,
    },
}

struct ResolverSlot {
    source: &'static str,
    resolver: DohResolver,
}

struct PendingQuery {
    domain: String,
    source: &'static str,
    qtype: u16,
}

struct DiscoveryJob {
    remaining: usize,
    deadline_ms: u64,
}

/// Owns the resolver transports. Polling is non-blocking; TLS and retries run
/// inside each [`DohResolver`] with its own bounded worker set.
pub struct Discovery {
    slots: Vec<ResolverSlot>,
    pending: HashMap<(usize, Waiter), PendingQuery>,
    jobs: HashMap<String, DiscoveryJob>,
    next_id: u16,
}

impl Discovery {
    pub fn new() -> Self {
        let slots = DEFAULT_RESOLVERS
            .iter()
            .filter_map(|(source, url, bootstrap)| {
                let endpoint = DohEndpoint::parse(url, Some(IpAddr::V4(*bootstrap)))?;
                Some(ResolverSlot {
                    source,
                    resolver: DohResolver::new(endpoint),
                })
            })
            .collect();
        Self {
            slots,
            pending: HashMap::new(),
            jobs: HashMap::new(),
            next_id: 1,
        }
    }

    /// Ask every available provider for A and AAAA records. Returns false when
    /// nothing could be started; the caller must then release its lease.
    pub fn start(&mut self, raw_domain: &str, now_ms: u64, timeout_ms: u64) -> bool {
        let Some(domain) = normalize_domain(raw_domain) else {
            return false;
        };
        if self.jobs.contains_key(&domain) {
            return false;
        }

        let mut started = Vec::new();
        for (slot_index, slot) in self.slots.iter().enumerate() {
            for qtype in [TYPE_A, TYPE_AAAA] {
                let id = self.take_id();
                let Ok(query) = Message::encode_query(&domain, qtype, id) else {
                    continue;
                };
                let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
                let waiter = Waiter {
                    client: SocketAddr::new(loopback, 9),
                    from: loopback,
                    id,
                };
                if slot.resolver.resolve(waiter, &query) {
                    started.push((
                        (slot_index, waiter),
                        PendingQuery {
                            domain: domain.clone(),
                            source: slot.source,
                            qtype,
                        },
                    ));
                }
            }
        }
        if started.is_empty() {
            return false;
        }
        let remaining = started.len();
        self.pending.extend(started);
        self.jobs.insert(
            domain,
            DiscoveryJob {
                remaining,
                deadline_ms: now_ms.saturating_add(timeout_ms.max(1)),
            },
        );
        true
    }

    /// Collect completed answers and expire overdue jobs. Late transport
    /// answers after a timeout are ignored because their pending entry is gone.
    pub fn poll(&mut self, now_ms: u64) -> Vec<DiscoveryEvent> {
        let mut events = Vec::new();
        for (slot_index, slot) in self.slots.iter().enumerate() {
            for answer in slot.resolver.take_ready() {
                let Some(pending) = self.pending.remove(&(slot_index, answer.waiter)) else {
                    continue;
                };
                let outcome = match answer.outcome {
                    Ok(bytes) => parse_response(&bytes, &pending.domain, pending.qtype, answer.waiter.id),
                    Err(reason) => Err(reason),
                };
                events.push(DiscoveryEvent::Answer {
                    domain: pending.domain.clone(),
                    source: pending.source,
                    outcome,
                });
                let completed = match self.jobs.get_mut(&pending.domain) {
                    Some(job) => {
                        job.remaining = job.remaining.saturating_sub(1);
                        job.remaining == 0
                    }
                    None => false,
                };
                if completed {
                    self.jobs.remove(&pending.domain);
                    events.push(DiscoveryEvent::Finished {
                        domain: pending.domain,
                    });
                }
            }
        }

        let expired: Vec<String> = self
            .jobs
            .iter()
            .filter(|(_, job)| now_ms >= job.deadline_ms)
            .map(|(domain, _)| domain.clone())
            .collect();
        for domain in expired {
            self.jobs.remove(&domain);
            self.pending.retain(|_, query| query.domain != domain);
            events.push(DiscoveryEvent::Finished { domain });
        }
        events
    }

    /// Number of domains whose discovery has not yet finished.
    pub fn active_jobs(&self) -> usize {
        self.jobs.len()
    }

    fn take_id(&mut self) -> u16 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }
}

impl Default for Discovery {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Discovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discovery")
            .field("providers", &self.slots.len())
            .field("active_jobs", &self.jobs.len())
            .field("pending_queries", &self.pending.len())
            .finish()
    }
}

/// Validate a DoH answer against the exact question we asked, then retain only
/// address records of the requested family. CNAMEs are skipped, not trusted as
/// addresses; unrelated additional records are never considered.
pub fn parse_response(
    response: &[u8],
    expected_name: &str,
    qtype: u16,
    expected_id: u16,
) -> Result<Vec<DiscoveredAddress>, &'static str> {
    if qtype != TYPE_A && qtype != TYPE_AAAA {
        return Err("unsupported address family");
    }
    let message = Message::parse(response).map_err(|_| "malformed DNS response")?;
    if message.is_query() {
        return Err("not a DNS response");
    }
    if message.id != expected_id {
        return Err("mismatched transaction id");
    }
    if message.opcode() != 0 {
        return Err("unexpected DNS opcode");
    }
    if message.rcode() != 0 {
        return Err("resolver returned an error");
    }
    if message.flags & FLAG_TC != 0 {
        return Err("truncated DNS response");
    }
    if message.questions.len() != 1 {
        return Err("unexpected question count");
    }
    let question = &message.questions[0];
    if question.qclass != CLASS_IN
        || question.qtype != qtype
        || !question.name.eq_ignore_ascii_case(expected_name)
    {
        return Err("response does not match the question");
    }

    let port = 443;
    let mut addresses: Vec<DiscoveredAddress> = Vec::new();
    for record in &message.answers {
        if record.class != CLASS_IN || record.rtype != qtype {
            continue;
        }
        let Some(ip) = record.address() else {
            continue;
        };
        let matches_family = (qtype == TYPE_A && ip.is_ipv4())
            || (qtype == TYPE_AAAA && ip.is_ipv6());
        if !matches_family {
            continue;
        }
        let addr = SocketAddr::new(ip, port);
        if let Some(existing) = addresses.iter_mut().find(|entry| entry.addr == addr) {
            existing.ttl_secs = existing.ttl_secs.max(record.ttl);
        } else {
            addresses.push(DiscoveredAddress {
                addr,
                ttl_secs: record.ttl,
            });
        }
    }
    if addresses.is_empty() {
        return Err("no addresses in response");
    }
    Ok(addresses)
}

/// Convert a validated record TTL into the health pool's duration type.
pub fn ttl_duration(ttl_secs: u32) -> Duration {
    Duration::from_secs(u64::from(ttl_secs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{Question, Record, RecordData, FLAG_QR, FLAG_RA};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn response(id: u16, qtype: u16, answers: Vec<Record>) -> Vec<u8> {
        Message {
            id,
            flags: FLAG_QR | FLAG_RA,
            questions: vec![Question {
                name: "example.test".into(),
                qtype,
                qclass: CLASS_IN,
            }],
            answers,
            authorities: vec![],
            additionals: vec![],
        }
        .encode()
        .unwrap()
    }

    fn record(rtype: u16, ttl: u32, data: RecordData) -> Record {
        Record {
            name: "example.test".into(),
            rtype,
            class: CLASS_IN,
            ttl,
            data,
        }
    }

    #[test]
    fn query_has_one_recursive_question_and_round_trips() {
        let bytes = Message::encode_query("example.test", TYPE_A, 0x1234).unwrap();
        let message = Message::parse(&bytes).unwrap();
        assert!(message.is_query());
        assert_eq!(message.id, 0x1234);
        assert_eq!(message.flags & FLAG_RD, FLAG_RD);
        assert_eq!(message.questions.len(), 1);
        assert_eq!(message.questions[0].name, "example.test");
        assert_eq!(message.questions[0].qtype, TYPE_A);
        assert!(message.answers.is_empty());
    }

    #[test]
    fn extracts_only_requested_family_with_ttl_and_deduplicates() {
        let bytes = response(
            7,
            TYPE_A,
            vec![
                record(TYPE_A, 30, RecordData::A(Ipv4Addr::new(192, 0, 2, 1))),
                record(TYPE_A, 90, RecordData::A(Ipv4Addr::new(192, 0, 2, 1))),
                record(TYPE_A, 60, RecordData::A(Ipv4Addr::new(192, 0, 2, 2))),
                record(TYPE_AAAA, 60, RecordData::Aaaa(Ipv6Addr::LOCALHOST)),
            ],
        );
        let got = parse_response(&bytes, "EXAMPLE.TEST", TYPE_A, 7).unwrap();
        assert_eq!(
            got,
            vec![
                DiscoveredAddress { addr: "192.0.2.1:443".parse().unwrap(), ttl_secs: 90 },
                DiscoveredAddress { addr: "192.0.2.2:443".parse().unwrap(), ttl_secs: 60 },
            ]
        );
    }

    #[test]
    fn preserves_zero_ttl_and_extracts_aaaa() {
        let bytes = response(
            9,
            TYPE_AAAA,
            vec![record(TYPE_AAAA, 0, RecordData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))],
        );
        let got = parse_response(&bytes, "example.test", TYPE_AAAA, 9).unwrap();
        assert_eq!(got[0].ttl_secs, 0);
        assert!(got[0].addr.is_ipv6());
        assert_eq!(got[0].addr.port(), 443);
    }

    #[test]
    fn rejects_wrong_id_question_or_missing_addresses() {
        let valid = response(5, TYPE_A, vec![record(TYPE_A, 60, RecordData::A(Ipv4Addr::LOCALHOST))]);
        assert_eq!(parse_response(&valid, "example.test", TYPE_A, 6), Err("mismatched transaction id"));
        assert_eq!(parse_response(&valid, "other.test", TYPE_A, 5), Err("response does not match the question"));
        assert_eq!(parse_response(&valid, "example.test", TYPE_AAAA, 5), Err("response does not match the question"));
        let empty = response(5, TYPE_A, vec![]);
        assert_eq!(parse_response(&empty, "example.test", TYPE_A, 5), Err("no addresses in response"));
        assert_eq!(parse_response(b"short", "example.test", TYPE_A, 5), Err("malformed DNS response"));
    }
}
