//! Ordered, path-aware Watt rules carried beside the ordinary hosts table.
//!
//! Only root-mode TLS interception interprets this policy. The hosts entries
//! remain the coarse first-writer-wins table for every other data plane.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Maximum rules accepted from one downloaded snapshot. The live Watt list is
/// two orders of magnitude smaller; this is a memory/CPU budget, not a target.
pub const MAX_POLICY_RULES: usize = 4096;
pub const MAX_PATTERNS: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WattPolicy {
    pub version: u32,
    #[serde(default)]
    pub rules: Vec<WattRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum WattKind {
    /// Reverse proxy to a replacement origin, preserving the requested target.
    Local,
    /// Reverse proxy to a different destination, replacing the upstream prefix.
    Redirect,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WattRule {
    pub id: String,
    pub name: String,
    pub parent: Option<u32>,
    pub kind: WattKind,
    /// Host selectors used to find a root (and to validate origins).
    pub hosts: Vec<String>,
    /// Full `https://host/path*` patterns; an internal `*` stays within one
    /// path segment (it does not cross `/` or `.`). A trailing `*` is a
    /// suffix wildcard, but it may only extend a path at a segment boundary.
    pub url_patterns: Vec<String>,
    /// A plain-host rule applies to every path on the host.
    pub host_level: bool,
    pub upstream: String,
    pub port: u16,
    /// Empty for Local; a leading `/...` prefix for Redirect.
    pub path_prefix: String,
    /// `None` sends no SNI, `@domain` uses the requested host, otherwise a name.
    pub sni: Option<String>,
    /// The official rule asks for IgnoreSSLCertVerification. Root mode already
    /// uses an accept-any-origin connector, so this is diagnostic provenance.
    pub insecure: bool,
    /// Raw official FakeUserAgent template. `${origin}` is substituted on use.
    pub user_agent: Option<String>,
}

impl WattPolicy {
    /// Reject a malformed policy before it can steer a TLS connection.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported Watt policy version {}", self.version));
        }
        if self.rules.len() > MAX_POLICY_RULES {
            return Err("Watt policy exceeds the rule budget".to_string());
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.id.is_empty() || rule.id.len() > 128 || rule.id.chars().any(char::is_control) {
                return Err(format!("rule {index}: invalid id"));
            }
            if rule.name.len() > 512 || rule.name.chars().any(char::is_control) {
                return Err(format!("rule {index}: invalid name"));
            }
            if let Some(parent) = rule.parent {
                if parent as usize >= index || self.rules[parent as usize].parent.is_some() {
                    return Err(format!("rule {index}: parent must be an earlier root"));
                }
            }
            if rule.hosts.is_empty() || rule.hosts.len() > MAX_PATTERNS {
                return Err(format!("rule {index}: invalid host count"));
            }
            if !rule.hosts.iter().all(|h| valid_host_pattern(h)) {
                return Err(format!("rule {index}: invalid host pattern"));
            }
            if rule.url_patterns.len() > MAX_PATTERNS
                || !rule.url_patterns.iter().all(|p| valid_url_pattern(p))
            {
                return Err(format!("rule {index}: invalid URL pattern"));
            }
            if rule.host_level != rule.url_patterns.is_empty() {
                return Err(format!("rule {index}: inconsistent match kind"));
            }
            if rule.upstream.len() > 253
                || rule.upstream != rule.upstream.to_ascii_lowercase()
                || !(valid_dial_host(&rule.upstream)
                    || rule.upstream.parse::<IpAddr>().is_ok_and(|a| !a.is_loopback() && !a.is_unspecified()))
            {
                return Err(format!("rule {index}: invalid upstream"));
            }
            if rule.port == 0 {
                return Err(format!("rule {index}: invalid port"));
            }
            if rule.path_prefix.len() > 2048
                || rule.path_prefix.chars().any(|c| c.is_control() || c.is_whitespace())
                || (!rule.path_prefix.is_empty() && !rule.path_prefix.starts_with('/'))
            {
                return Err(format!("rule {index}: invalid destination prefix"));
            }
            if matches!(rule.kind, WattKind::Local) && !rule.path_prefix.is_empty() {
                return Err(format!("rule {index}: local rule has a redirect prefix"));
            }
            if let Some(sni) = &rule.sni {
                if sni != "@domain" && !valid_dns_name(sni) {
                    return Err(format!("rule {index}: unsupported SNI template"));
                }
            }
            if let Some(ua) = &rule.user_agent {
                if ua.is_empty() || ua.len() > 1024 || ua.chars().any(|c| c.is_control()) {
                    return Err(format!("rule {index}: invalid user-agent template"));
                }
            }
        }
        Ok(())
    }

    /// Select the first matching root, then the first matching direct child.
    /// `host` is lowercase without a trailing dot; `url` is the requested
    /// `https://host/path?query` on this connection.
    pub fn match_rule(&self, host: &str, url: &str) -> Option<&WattRule> {
        let root = self.rules.iter().enumerate().find(|(_, rule)| {
            rule.parent.is_none()
                && if rule.host_level {
                    rule.hosts.iter().any(|p| host_pattern_matches(p, host))
                } else {
                    rule.url_patterns.iter().any(|p| url_pattern_matches(p, url))
                }
        });
        let Some((index, rule)) = root else {
            // A host-level child whose parent covers a different host is still a
            // valid specific rule (the official pipelines.actions entry).
            return self.rules.iter().find(|rule| {
                rule.parent.is_some()
                    && rule.host_level
                    && rule.hosts.iter().any(|p| host_pattern_matches(p, host))
            });
        };
        let mut current = index;
        let mut selected = rule;
        loop {
            let child = self.rules.iter().enumerate().find(|(_, candidate)| {
                candidate.parent == Some(current as u32)
                    && (if candidate.host_level {
                        candidate.hosts.iter().any(|p| host_pattern_matches(p, host))
                    } else {
                        candidate.url_patterns.iter().any(|p| url_pattern_matches(p, url))
                    })
            });
            match child {
                Some((next, found)) => {
                    current = next;
                    selected = found;
                }
                None => return Some(selected),
            }
        }
    }
}

fn valid_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn valid_dial_host(host: &str) -> bool {
    valid_dns_name(host) && host != "localhost"
}

fn valid_host_pattern(pattern: &str) -> bool {
    let base = pattern.strip_prefix("*.").unwrap_or(pattern);
    valid_dial_host(base) && !base.contains('*')
}

fn valid_url_pattern(pattern: &str) -> bool {
    if pattern.len() > 2048 || !pattern.starts_with("https://") {
        return false;
    }
    if pattern.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        return false;
    }
    let rest = &pattern[8..];
    let Some((host, _)) = rest.split_once('/') else {
        return false;
    };
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return false;
    }
    true
}

/// Watt `HostPattern` semantics: exact, or a leading `*.` accepting any
/// non-empty prefix (including multiple labels).
pub fn host_pattern_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(suffix) => host.len() > suffix.len() + 1 && host.ends_with(suffix) && host.as_bytes()[host.len() - suffix.len() - 1] == b'.',
        None => pattern == host,
    }
}

/// Prefix-anchored, case-insensitive Watt URL glob. An internal `*` matches
/// zero or more characters in one path segment (not `/` or `.`). A trailing
/// `*` may match the remaining path when it is already at a segment boundary
/// (preceded by `/`) or when the suffix itself starts at one; it never widens
/// `/comment*` into `/comments/...`. A literal pattern remains a plain prefix,
/// so `/app` also matches `/application`. No regex engine or backtracking
/// blow-up: the memo table has one entry per pattern/text position.
pub fn url_pattern_matches(pattern: &str, url: &str) -> bool {
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let t: Vec<u8> = url.bytes().map(|b| b.to_ascii_lowercase()).collect();
    fn go(p: &[u8], t: &[u8], pi: usize, ti: usize, memo: &mut Vec<Vec<i8>>) -> bool {
        if pi == p.len() {
            return true; // anchored at the start, deliberately not at the end
        }
        if memo[pi][ti] != -1 {
            return memo[pi][ti] == 1;
        }
        let ok = if p[pi] == b'*' && pi + 1 == p.len() {
            // A trailing wildcard must either be a whole-segment suffix
            // (`/app/*`) or begin an extension at a path boundary
            // (`/comment*` matching `/comment/edit`, not `/comments/1`).
            pi > 0 && p[pi - 1] == b'/' || ti == t.len() || matches!(t[ti], b'/' | b'?' | b'#')
        } else if p[pi] == b'*' {
            let mut k = ti;
            let mut found = go(p, t, pi + 1, ti, memo);
            while !found && k < t.len() && t[k] != b'/' && t[k] != b'.' {
                k += 1;
                found = go(p, t, pi + 1, k, memo);
            }
            found
        } else {
            ti < t.len() && p[pi] == t[ti] && go(p, t, pi + 1, ti + 1, memo)
        };
        memo[pi][ti] = if ok { 1 } else { 0 };
        ok
    }
    let mut memo = vec![vec![-1i8; t.len() + 1]; p.len() + 1];
    go(&p, &t, 0, 0, &mut memo)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, parent: Option<u32>, kind: WattKind, hosts: &[&str], patterns: &[&str]) -> WattRule {
        WattRule {
            id: id.into(), name: id.into(), parent, kind,
            hosts: hosts.iter().map(|s| s.to_string()).collect(),
            url_patterns: patterns.iter().map(|s| s.to_string()).collect(),
            host_level: patterns.is_empty(), upstream: "origin.example".into(), port: 443,
            path_prefix: String::new(), sni: None, insecure: false, user_agent: None,
        }
    }

    #[test]
    fn wildcard_does_not_cross_dot_and_pattern_is_a_prefix() {
        assert!(url_pattern_matches("https://example.com/app/*/comments", "https://example.com/app/42/comments?x=1"));
        assert!(!url_pattern_matches("https://example.com/app/*/comments", "https://example.com/app/a/b/comments"));
        assert!(url_pattern_matches("https://example.com/app", "https://example.com/application"));
        assert!(!url_pattern_matches("https://example.com/app", "https://other.example/app"));
        assert!(url_pattern_matches("https://example.com/*/comments", "HTTPS://EXAMPLE.COM/X/comments"));
    }

    #[test]
    fn first_matching_root_then_first_child_wins() {
        let mut child = rule("path", Some(0), WattKind::Local, &["community.example", "*.community.example"], &["https://community.example/comment*"]);
        child.upstream = "images.example".into();
        let policy = WattPolicy { version: 1, rules: vec![
            rule("root", None, WattKind::Local, &["community.example"], &[]),
            child,
            rule("later", None, WattKind::Redirect, &["community.example"], &[]),
        ]};
        policy.validate().unwrap();
        let found = policy.match_rule("community.example", "https://community.example/comments/1").unwrap();
        assert_eq!(found.id, "root");
        let found = policy.match_rule("community.example", "https://community.example/comments/1").unwrap();
        assert_eq!(found.upstream, "origin.example");
        let found = policy.match_rule("community.example", "https://community.example/comment/edit").unwrap();
        assert_eq!(found.id, "path");
        assert_eq!(found.upstream, "images.example");
    }

    #[test]
    fn malformed_policy_is_rejected() {
        let mut policy = WattPolicy { version: 1, rules: vec![rule("r", None, WattKind::Redirect, &["example.com"], &[])] };
        policy.rules[0].user_agent = Some("bad\r\nInjected: yes".into());
        assert!(policy.validate().is_err());
        policy.rules[0].user_agent = None;
        policy.rules[0].parent = Some(0);
        assert!(policy.validate().is_err());
    }
}
