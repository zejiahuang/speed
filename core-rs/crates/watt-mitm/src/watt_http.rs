//! HTTP/1.1 handling for ordered Watt rules after root-mode interception.
//!
//! This is deliberately a small origin-form reverse proxy, not a browser. It
//! rewrites only the request fields the official rule describes (authority,
//! optional upstream prefix, SNI and User-Agent), streams the body and response
//! through the existing TLS relay, and closes cleanly at HTTP framing boundaries
//! by asking the upstream for `Connection: close`. WebSocket upgrades are left
//! intact. Other protocols, HTTP/2-to-origin and QUIC are outside this module.

use std::io::{self, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::Ordering;
use std::sync::{Arc};
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, ServerConnection};
use watt_rules::{WattKind, WattPolicy, WattRule};

use crate::proxy::{dial, flush, handshake, relay, Stats, TlsSide};

const MAX_HEAD: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(4);

pub(crate) struct FallbackRoute {
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    pub named: Vec<(String, IpAddr)>,
    pub no_sni: Vec<IpAddr>,
}

#[derive(Debug)]
struct Header {
    name: String,
    lower: String,
    value: String,
}

#[derive(Debug)]
struct Request {
    method: String,
    target: String,
    headers: Vec<Header>,
    host: String,
    user_agent: Option<String>,
    upgrade: bool,
    leftover: Vec<u8>,
}

pub(crate) fn serve(
    mut client: TcpStream,
    mut server_conn: ServerConnection,
    name: String,
    policy: WattPolicy,
    fallback: FallbackRoute,
    client_config: Arc<rustls::ClientConfig>,
    stats: Arc<Stats>,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    let host = name.trim_end_matches('.').to_ascii_lowercase();
    let request = match read_request(&mut server_conn, &mut client) {
        Ok(request) => request,
        Err(err) => {
            log::debug!("mitm-watt: rejected malformed request for {host}: {err}");
            let _ = respond_error(&mut server_conn, &mut client, 400, "Bad Request");
            return Err(err);
        }
    };
    if request.host != host {
        let _ = respond_error(&mut server_conn, &mut client, 421, "Misdirected Request");
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Host does not match the TLS server name"));
    }
    let url = format!("https://{host}{}", request.target);
    let matched = policy.match_rule(&host, &url);
    let mut fallback_addresses = fallback.addresses;
    let mut fallback_port = fallback.port;
    let mut fallback_named = fallback.named;
    let mut fallback_no_sni = fallback.no_sni;
    let mut destination_target = request.target.clone();
    let mut destination_host = request.host.clone();
    let mut requested_sni: Option<String> = None;
    let mut user_agent = request.user_agent.clone();
    let mut replace_user_agent = false;

    let (mut upstream, connected, rule_id, kind) = if let Some(rule) = matched {
        let (stream, address) = match dial_watt_upstream(rule) {
            Some(found) => found,
            None => {
                stats.dial_failures.fetch_add(1, Ordering::Relaxed);
                let _ = respond_error(&mut server_conn, &mut client, 502, "Bad Gateway");
                return Err(io::Error::new(io::ErrorKind::NotConnected, format!("Watt rule {} has no reachable upstream", rule.id)));
            }
        };
        requested_sni = match rule.sni.as_deref() {
            None => None,
            Some("@domain") => Some(host.clone()),
            Some(literal) => Some(literal.to_string()),
        };
        if let Some(template) = &rule.user_agent {
            user_agent = Some(template.replace("${origin}", request.user_agent.as_deref().unwrap_or("")));
            replace_user_agent = true;
        }
        if matches!(rule.kind, WattKind::Redirect) {
            destination_host = rule.upstream.clone();
            if rule.port != 443 {
                destination_host = format!("{destination_host}:{}", rule.port);
            }
            let prefix = rule.path_prefix.trim_end_matches('/');
            destination_target = format!("{prefix}{}", request.target);
            if !destination_target.starts_with('/') {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "redirect produced a non-origin-form target"));
            }
        }
        (stream, address, Some(rule.id.clone()), Some(rule.kind.clone()))
    } else {
        let (stream, address) = match dial(&fallback_addresses, fallback_port) {
            Some(found) => found,
            None => {
                stats.dial_failures.fetch_add(1, Ordering::Relaxed);
                return Err(io::Error::new(io::ErrorKind::NotConnected, format!("no original rule address for {host} accepted a connection")));
            }
        };
        requested_sni = if fallback_no_sni.contains(&address) {
            None
        } else {
            Some(fallback_named.iter().find(|(_, ip)| *ip == address).map(|(h, _)| h.clone()).unwrap_or_else(|| name.clone()))
        };
        (stream, address, None, None)
    };

    let server_name = ServerName::try_from(requested_sni.clone().unwrap_or_else(|| connected.to_string()))
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    let mut upstream_tls = ClientConnection::new(client_config, server_name)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    upstream.set_read_timeout(Some(Duration::from_secs(15)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(15)))?;
    handshake(&mut upstream_tls, &mut upstream)?;

    if requested_sni.is_none() {
        stats.no_sni_upstreams.fetch_add(1, Ordering::Relaxed);
    } else if requested_sni.as_deref() != Some(name.as_str()) {
        stats.named_upstreams.fetch_add(1, Ordering::Relaxed);
    }

    let mut output = Vec::with_capacity(2048);
    output.extend_from_slice(format!("{} {destination_target} HTTP/1.1\r\n", request.method).as_bytes());
    for header in &request.headers {
        match header.lower.as_str() {
            "host" => {
                output.extend_from_slice(format!("Host: {destination_host}\r\n").as_bytes());
            }
            // A rule template replaces the client's header (or adds one when
            // the client omitted it). Without a template every original
            // header is preserved byte for byte.
            "user-agent" if replace_user_agent => {}
            "user-agent" => output.extend_from_slice(format!("{}: {}\r\n", header.name, header.value).as_bytes()),
            "connection" if !request.upgrade => {}
            _ => {
                output.extend_from_slice(format!("{}: {}\r\n", header.name, header.value).as_bytes());
            }
        }
    }
    if replace_user_agent {
        if let Some(ua) = &user_agent {
            output.extend_from_slice(format!("User-Agent: {ua}\r\n").as_bytes());
        }
    }
    if !request.upgrade {
        output.extend_from_slice(b"Connection: close\r\n");
    }
    output.extend_from_slice(b"\r\n");
    output.extend_from_slice(&request.leftover);
    write_all_plain(&mut upstream_tls, &mut upstream, &output)?;

    let sni_log = requested_sni.as_deref().unwrap_or("<none>");
    let ua_rewritten = replace_user_agent;
    log::debug!(
        "mitm-watt: {host}{} -> {destination_host} ({connected}) rule={rule_id:?} kind={kind:?} sni={sni_log} ua_rewritten={ua_rewritten}",
        request.target
    );
    let _ = (&mut fallback_addresses, &mut fallback_port, &mut fallback_named, &mut fallback_no_sni);
    stats.served.fetch_add(1, Ordering::Relaxed);
    // `relay` owns and shuts down the client socket itself.
    relay(client, server_conn, upstream, upstream_tls, stats, stop)
}

/// Resolve and dial a policy upstream. Loopback is refused even if a hostile
/// DNS answer or malformed snapshot tries to point back at this listener.
fn dial_watt_upstream(rule: &WattRule) -> Option<(TcpStream, IpAddr)> {
    let addrs = (rule.upstream.as_str(), rule.port).to_socket_addrs().ok()?;
    for address in addrs {
        if !usable_upstream(address.ip()) {
            continue;
        }
        match TcpStream::connect_timeout(&address, UPSTREAM_TIMEOUT) {
            Ok(stream) => return Some((stream, address.ip())),
            Err(err) => log::debug!("mitm-watt: {} ({}) refused: {err}", rule.upstream, address),
        }
    }
    None
}

fn usable_upstream(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_multicast() && !v4.is_link_local(),
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}

fn read_plain(conn: &mut dyn TlsSide, sock: &mut TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match conn.read_plain(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err),
        }
        if conn.wants_read() {
            match conn.read_tls(sock) {
                Ok(0) => return Ok(0),
                Ok(_) => {
                    conn.process_new_packets()
                        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out reading request headers"));
                }
                Err(err) => return Err(err),
            }
        }
    }
}

fn read_request(conn: &mut ServerConnection, sock: &mut TcpStream) -> io::Result<Request> {
    let mut head = Vec::new();
    let mut leftover = Vec::new();
    loop {
        let mut chunk = [0u8; 8192];
        let n = read_plain(conn, sock, &mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "client closed before sending HTTP headers"));
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            leftover.extend_from_slice(&head[end..]);
            head.truncate(end);
            break;
        }
        if head.len() > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP request headers exceed 64 KiB"));
        }
    }
    parse_request(&head, leftover)
}

fn parse_request(head: &[u8], leftover: Vec<u8>) -> io::Result<Request> {
    if head.iter().any(|b| *b == 0) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "NUL in HTTP headers"));
    }
    let text = std::str::from_utf8(head).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP headers are not UTF-8/ASCII"))?;
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if parts.next().is_some()
        || !matches!(method, "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH")
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || target.is_empty()
        || target.len() > 8192
        || !target.starts_with('/')
        || target.starts_with("//")
        || target.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported or malformed HTTP request line"));
    }
    let mut headers = Vec::new();
    let mut host: Option<String> = None;
    let mut user_agent: Option<String> = None;
    let mut upgrade = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "too many HTTP headers"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP header"));
        };
        let value = value.trim_matches([' ', '\t']);
        if name.is_empty()
            || name.len() > 128
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unsafe HTTP header name or value"));
        }
        let lower = name.to_ascii_lowercase();
        if lower == "host" {
            if host.is_some() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "duplicate Host header"));
            }
            host = Some(normalize_host(value)?);
        } else if lower == "user-agent" {
            user_agent = Some(value.to_string());
        } else if lower == "upgrade" && value.eq_ignore_ascii_case("websocket") {
            upgrade = true;
        }
        headers.push(Header { name: name.to_string(), lower, value: value.to_string() });
    }
    let Some(host) = host else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP/1.1 request has no Host header"));
    };
    Ok(Request { method: method.to_string(), target: target.to_string(), headers, host, user_agent, upgrade, leftover })
}

/// Accept only a DNS authority on the default HTTPS port. The caller compares
/// the returned name with the authenticated ClientHello SNI before routing.
fn normalize_host(raw: &str) -> io::Result<String> {
    if raw.is_empty() || raw.contains('@') || raw.starts_with('[') {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported Host authority"));
    }
    let (host, port) = match raw.rsplit_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Host port"))?;
            (h, Some(port))
        }
        None => (raw, None),
    };
    if port.is_some_and(|p| p != 443) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Host uses a non-HTTPS port"));
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid Host name"));
    }
    Ok(host)
}

fn write_all_plain(conn: &mut dyn TlsSide, sock: &mut TcpStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        match conn.write_plain(data) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "TLS sink refused plaintext")),
            Ok(n) => {
                data = &data[n..];
                flush(conn, sock)?;
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => flush(conn, sock)?,
            Err(err) => return Err(err),
        }
    }
    flush(conn, sock)
}

fn respond_error(conn: &mut ServerConnection, sock: &mut TcpStream, code: u16, reason: &str) -> io::Result<()> {
    let body = format!("{reason}\n");
    let response = format!(
        "HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    write_all_plain(conn, sock, response.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_and_keeps_pipelined_bytes() {
        // parse_request takes the header block and already-separated leftover,
        // exactly as read_request calls it. Bytes after the blank line belong
        // to leftover, not to the header input.
        let raw = b"GET /a?b=1 HTTP/1.1\r\nHost: Example.com:443\r\nUser-Agent: old\r\n\r\n";
        let req = parse_request(raw, b"BODY".to_vec()).unwrap();
        assert_eq!(req.target, "/a?b=1");
        assert_eq!(req.host, "example.com");
        assert_eq!(req.user_agent.as_deref(), Some("old"));
        assert_eq!(req.leftover, b"BODY");
    }

    #[test]
    fn rejects_header_injection_and_wrong_authority() {
        assert!(parse_request(b"GET / HTTP/1.1\r\nHost: example.com\r\nX: ok\r\n bad: folded\r\n\r\n", Vec::new()).is_err());
        assert!(normalize_host("example.com:8443").is_err());
        assert!(normalize_host("user@example.com").is_err());
    }
}
