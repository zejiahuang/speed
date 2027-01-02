#!/usr/bin/env python3
"""Compile the public Watt project list into a hosts table plus ordered policy.

The official response is fetched over HTTPS from api.steampp.net. No credentials
or private Watt endpoints are used. Ordinary hosts lines remain the coarse,
first-writer-wins fallback for every data plane. The extra JSON directive is
interpreted only by the root-mode TLS reverse proxy; it carries Local/Redirect
kind, path patterns and nested rules, FakeServerName, IgnoreSSLCertVerification
provenance and FakeUserAgent templates. ServerAccelerate is not implemented:
it depends on Watt's private server-side token and cannot be reproduced here.

Output is deterministic. Network or schema failures leave the previous snapshot
untouched. Tests use saved fixtures only.
"""
from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

OFFICIAL_ENDPOINT = "https://api.steampp.net/accelerator/projectgroups"
OFFICIAL_HOST = "api.steampp.net"
FETCH_TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MIN_ELIGIBLE_RULES = 20
GROUPS_KEY = "\U0001f993"
CODE_KEY = "\U0001f984"
MESSAGE_KEY = "\U0001f684"
SUCCESS_CODE = 200
POLICY_PREFIX = "detour-watt-policy-v1 "
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class RuleSourceError(ValueError):
    """The upstream document is malformed or not usable as a rules source."""


@dataclass(frozen=True)
class HostPattern:
    host: str
    wildcard: bool = False

    def matches(self, host: str) -> bool:
        return host.endswith("." + self.host) if self.wildcard else host == self.host

    def text(self) -> str:
        return ("*." if self.wildcard else "") + self.host


@dataclass(frozen=True)
class RuleRow:
    upstream: str
    origin: str


@dataclass
class Candidate:
    label: str
    parent: int | None
    kind: str
    hosts: list[HostPattern]
    url_patterns: list[str]
    host_level: bool
    upstream: str
    port: int
    path_prefix: str
    sni: str | None
    insecure: bool
    user_agent: str | None
    new_origins: list[str]


@dataclass
class Conversion:
    rows: list[RuleRow] = field(default_factory=list)
    leaf_rules: int = 0
    policy_rules: list[dict[str, Any]] = field(default_factory=list)
    skipped_rules: Counter[str] = field(default_factory=Counter)
    skipped_origins: Counter[str] = field(default_factory=Counter)
    certificate_bypass_policies: int = 0
    fake_sni_policies: int = 0
    fake_user_agent_policies: int = 0
    redirect_policies: int = 0
    path_rules: int = 0
    self_or_loop_filtered: int = 0

    def report(self) -> str:
        def reasons(counter: Counter[str]) -> str:
            return ", ".join(f"{key}={value}" for key, value in sorted(counter.items())) or "none"

        return (
            f"{len(self.rows)} host rows, {len(self.policy_rules)} root-mode HTTP policy rules "
            f"from {self.leaf_rules} configured entries; skipped rules: {reasons(self.skipped_rules)}; "
            f"skipped origins: {reasons(self.skipped_origins)}; self/loop filtered: {self.self_or_loop_filtered}; "
            f"redirect policies: {self.redirect_policies}; path-scoped policy rules: {self.path_rules}; "
            f"policies carrying Watt IgnoreSSL provenance: {self.certificate_bypass_policies}; "
            f"policies carrying Watt FakeServerName: {self.fake_sni_policies}; "
            f"policies carrying Watt FakeUserAgent: {self.fake_user_agent_policies}"
        )


def normalize_hostname(raw: str) -> str | None:
    value = raw.strip()
    if value.endswith("."):
        value = value[:-1]
    value = value.lower()
    if not value or len(value) > 253 or "." not in value or not value.isascii():
        return None
    if any(not LABEL.fullmatch(label) for label in value.split(".")):
        return None
    return value


def normalize_sni_name(raw: str) -> str | None:
    value = raw.strip().rstrip(".").lower()
    if not value or len(value) > 253 or not value.isascii():
        return None
    if any(not LABEL.fullmatch(label) for label in value.split(".")):
        return None
    return value


def parse_host_pattern(raw: str) -> HostPattern | None:
    value = raw.strip()
    wildcard = value.startswith("*.")
    if wildcard:
        value = value[2:]
    host = normalize_hostname(value)
    return None if host is None else HostPattern(host, wildcard)


def _split_values(raw: Any) -> list[str]:
    return [part.strip() for part in raw.split(";") if part.strip()] if isinstance(raw, str) else []


def _simple_https_host(raw: str) -> str | None:
    if "://" not in raw:
        return None
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return None
    if (parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.port is not None or parsed.query or parsed.fragment
            or parsed.path not in ("", "/")):
        return None
    return normalize_hostname(parsed.hostname)


def parse_match_patterns(raw: Any) -> tuple[list[HostPattern], list[str], bool]:
    """Return host selectors, full HTTPS globs and whether every token is host-level.

    Any malformed token rejects the whole rule. Mixed plain-host and path tokens
    are conservatively rejected by the caller rather than widened to a host.
    """
    tokens = _split_values(raw)
    if not tokens:
        return [], [], False
    hosts: dict[str, HostPattern] = {}
    urls: list[str] = []
    saw_host = saw_url = False
    for token in tokens:
        if "://" in token:
            try:
                parsed = urllib.parse.urlsplit(token)
            except ValueError:
                return [], [], False
            if (parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username is not None
                    or parsed.password is not None or parsed.port not in (None, 443) or parsed.query or parsed.fragment):
                return [], [], False
            host = normalize_hostname(parsed.hostname)
            if host is None:
                return [], [], False
            hosts[host] = HostPattern(host)
            if parsed.path in ("", "/"):
                saw_host = True
            else:
                path = parsed.path
                if len(token) > 2048 or any(ord(c) < 32 or c.isspace() or c == "\\" for c in path):
                    return [], [], False
                urls.append(f"https://{host}{path}")
                saw_url = True
        else:
            pattern = parse_host_pattern(token)
            if pattern is None:
                return [], [], False
            hosts[pattern.text()] = pattern
            saw_host = True
    if saw_host and saw_url:
        return [], [], False
    return list(hosts.values()), sorted(set(urls)), saw_host


def parse_listen_values(raw: Any) -> list[str]:
    origins: set[str] = set()
    for token in _split_values(raw):
        if "*" in token:
            continue
        host = _simple_https_host(token) if "://" in token else normalize_hostname(token)
        if host is not None:
            origins.add(host)
    return sorted(origins)


def normalize_upstream(raw: Any) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    value = raw.strip()
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return normalize_hostname(value)
    if not ip.is_global:
        return None
    return ip.compressed


def parse_redirect(raw: Any) -> tuple[str, str] | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    value = raw.strip()
    try:
        parsed = urllib.parse.urlsplit(value if "://" in value else "https://" + value)
    except ValueError:
        return None
    if (parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.port not in (None, 443) or parsed.query or parsed.fragment):
        return None
    host = normalize_hostname(parsed.hostname)
    path = parsed.path.rstrip("/")
    if host is None or any(ord(c) < 32 or c.isspace() or c == "\\" for c in path):
        return None
    if path and not path.startswith("/"):
        return None
    return host, path


def _port(item: dict[str, Any]) -> int | None:
    raw = item.get("Port", 443)
    if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= 65535:
        return None
    return raw


def _tls_fields(item: dict[str, Any]) -> tuple[str | None, bool, str | None] | str:
    """Return (sni, insecure, user_agent) or an error reason."""
    raw_sni = item.get("FakeServerName")
    sni: str | None = None
    if raw_sni not in (None, ""):
        if not isinstance(raw_sni, str):
            return "invalid_fake_sni"
        if raw_sni == "@domain":
            sni = "@domain"
        elif raw_sni.startswith("@"):
            return "unsupported_fake_sni_template"
        else:
            sni = normalize_sni_name(raw_sni)
            if sni is None:
                return "invalid_fake_sni"
    raw_ignore = item.get("IgnoreSSLCertVerification", False)
    if not isinstance(raw_ignore, bool):
        return "invalid_ignore_ssl_flag"
    raw_ua = item.get("FakeUserAgent")
    ua: str | None = None
    if raw_ua not in (None, ""):
        if (not isinstance(raw_ua, str) or len(raw_ua) > 1024
                or any(ord(c) < 32 or ord(c) == 127 for c in raw_ua)):
            return "invalid_fake_user_agent"
        ua = raw_ua
    return sni, raw_ignore, ua


def convert(payload: Any) -> Conversion:
    if not isinstance(payload, dict) or payload.get(CODE_KEY) != SUCCESS_CODE or not isinstance(payload.get(GROUPS_KEY), list):
        raise RuleSourceError("official response does not have the successful project-groups envelope")
    conv = Conversion()
    candidates: list[Candidate] = []
    owners: list[tuple[HostPattern, int | None]] = []
    claimed: set[str] = set()

    def ancestor_indexes(index: int | None) -> set[int]:
        result: set[int] = set()
        while index is not None:
            result.add(index)
            index = candidates[index].parent
        return result

    def visit(item: Any, path: tuple[str, ...], parent: int | None) -> None:
        if not isinstance(item, dict):
            return
        label = str(item.get("Name") or "/".join(path) or "unnamed")
        configured = any(key in item for key in ("MatchDomainNames", "ListenDomainNames", "ForwardDomainNames"))
        child_parent = parent
        if configured:
            conv.leaf_rules += 1
            patterns, urls, host_level = parse_match_patterns(item.get("MatchDomainNames"))
            origins = parse_listen_values(item.get("ListenDomainNames"))
            reason: str | None = None
            kind = ""
            upstream = ""
            port = _port(item)
            prefix = ""
            sni: str | None = None
            insecure = False
            ua: str | None = None
            proxy_type = item.get("ProxyType")
            if not isinstance(proxy_type, int) or isinstance(proxy_type, bool):
                reason = "proxy_type_missing_or_invalid"
            elif proxy_type not in (0, 1):
                reason = f"proxy_type_{proxy_type}"
            elif not patterns:
                reason = "mixed_or_invalid_match"
            elif not origins:
                reason = "no_concrete_listen_origin"
            elif port is None:
                reason = "invalid_port"
            elif parent is not None and not host_level and candidates[parent].kind == "redirect":
                # A redirected origin is another site; applying the old host's
                # nested paths there would be guesswork, not a Watt rule.
                reason = "child_of_redirect"
            else:
                tls = _tls_fields(item)
                if isinstance(tls, str):
                    reason = tls
                else:
                    sni, insecure, ua = tls
                    raw_forward = item.get("ForwardDomainNames")
                    if proxy_type == 0:
                        kind = "local"
                        upstream = normalize_upstream(raw_forward) or ""
                        if not upstream:
                            reason = "invalid_local_upstream"
                        elif port != 443:
                            reason = "local_non_443_not_supported"
                    else:
                        kind = "redirect"
                        if port != 443:
                            reason = "redirect_non_https_port"
                        else:
                            parsed_redirect = parse_redirect(raw_forward)
                            if parsed_redirect is None:
                                reason = "invalid_redirect_destination"
                            else:
                                upstream, prefix = parsed_redirect
            if reason is None and not host_level and parent is None:
                reason = "path_without_supported_parent"
            # A URL-only token has a host portion that is still useful for
            # precedence. Mixed/invalid rules contribute no patterns.
            if not patterns:
                conv.skipped_rules[reason or "mixed_or_invalid_match"] += 1
                for child in item.get("Items") or []:
                    visit(child, path + (label,), None)
                return

            own_ancestors = ancestor_indexes(parent)
            allowed: list[str] = []
            for origin in origins:
                if not any(pattern.matches(origin) for pattern in patterns):
                    conv.skipped_origins["outside_match_domains"] += 1
                    continue
                owner_found = False
                owner: int | None = None
                for pattern, owner_index in owners:
                    if pattern.matches(origin):
                        owner_found, owner = True, owner_index
                        break
                owned_by_ancestor = owner is not None and owner in own_ancestors
                if not owner_found or owned_by_ancestor:
                    allowed.append(origin)
                else:
                    conv.skipped_origins["claimed_by_earlier_rule"] += 1
            if reason is None and not allowed:
                reason = "claimed_by_earlier_rule"
            if reason is None:
                new_origins = [origin for origin in allowed if origin not in claimed]
                index = len(candidates)
                candidates.append(Candidate(label, parent, kind, patterns, urls, host_level, upstream, port or 443,
                                            prefix, sni, insecure, ua, new_origins))
                claimed.update(new_origins)
                for pattern in patterns:
                    if not any(existing.host == pattern.host and existing.wildcard == pattern.wildcard for existing, _ in owners):
                        owners.append((pattern, index))
                child_parent = index
            else:
                conv.skipped_rules[reason] += 1
                for pattern in patterns:
                    if not any(existing.host == pattern.host and existing.wildcard == pattern.wildcard for existing, _ in owners):
                        owners.append((pattern, None))
                child_parent = None
        for child in item.get("Items") or []:
            visit(child, path + (label,), child_parent)

    for group in payload[GROUPS_KEY]:
        visit(group, (), None)

    all_origin_hosts = {origin for candidate in candidates for origin in candidate.new_origins}
    keep: list[bool] = []
    index_map: dict[int, int] = {}
    for index, candidate in enumerate(candidates):
        parent_ok = candidate.parent is None or keep[candidate.parent]
        # Also refuse a destination *below* an emitted origin. A wildcard or
        # later host entry could otherwise send the upstream connection back
        # through this same table, including an ancestor/child cycle.
        loop = any(candidate.upstream == origin or candidate.upstream.endswith("." + origin)
                   for origin in all_origin_hosts)
        keep.append(parent_ok and not loop)
        if not keep[-1]:
            conv.self_or_loop_filtered += len(candidate.new_origins)
            if parent_ok and loop:
                conv.skipped_rules["self_or_loop_upstream"] += 1
            continue
        policy_parent = index_map[candidate.parent] if candidate.parent is not None else None
        index_map[index] = len(conv.policy_rules)
        conv.policy_rules.append({
            "id": f"w{index}", "name": candidate.label[:512], "parent": policy_parent,
            "kind": candidate.kind, "hosts": sorted(p.text() for p in candidate.hosts),
            "url_patterns": candidate.url_patterns, "host_level": candidate.host_level,
            "upstream": candidate.upstream, "port": candidate.port, "path_prefix": candidate.path_prefix,
            "sni": candidate.sni, "insecure": candidate.insecure, "user_agent": candidate.user_agent,
        })
        conv.rows.extend(RuleRow(candidate.upstream, origin) for origin in candidate.new_origins)
        conv.certificate_bypass_policies += 1 if candidate.insecure else 0
        conv.fake_sni_policies += 1 if candidate.sni is not None else 0
        conv.fake_user_agent_policies += 1 if candidate.user_agent is not None else 0
        conv.redirect_policies += 1 if candidate.kind == "redirect" else 0
        conv.path_rules += 0 if candidate.host_level else 1
    conv.rows.sort(key=lambda row: (row.origin, row.upstream))
    return conv


def render(conversion: Conversion) -> str:
    policy = {"version": 1, "rules": conversion.policy_rules}
    encoded = json.dumps(policy, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    lines = [
        "# Generated from the public Watt accelerator project list. Do not edit by hand.",
        "# Hosts lines are the coarse fallback. The policy directive is interpreted only by root-mode HTTP/TLS interception.",
        "# " + conversion.report(),
        "# " + POLICY_PREFIX + encoded,
    ]
    lines.extend(f"{row.upstream}\t{row.origin}" for row in conversion.rows)
    return "\n".join(lines) + "\n"


class _SameHostHTTPSRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        target = urllib.parse.urlsplit(newurl)
        if target.scheme.lower() != "https" or (target.hostname or "").lower() != OFFICIAL_HOST:
            raise RuleSourceError(f"refusing an unexpected redirect to {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_official() -> Any:
    request = urllib.request.Request(OFFICIAL_ENDPOINT, data=b"{}", method="POST", headers={
        "Accept": "application/json", "Content-Type": "application/json",
        "User-Agent": "speed-watt-rules/1 (+https://github.com/zejiahuang/speed)"})
    opener = urllib.request.build_opener(_SameHostHTTPSRedirect())
    try:
        with opener.open(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
            if response.status != 200 or urllib.parse.urlsplit(response.geturl()).scheme.lower() != "https":
                raise RuleSourceError("official API did not answer with HTTP 200 over HTTPS")
            if response.headers.get_content_type().lower() != "application/json":
                raise RuleSourceError("official API returned unexpected content type")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except RuleSourceError:
        raise
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as error:
        raise RuleSourceError(f"could not fetch official accelerator rules: {error}") from error
    if len(raw) > MAX_RESPONSE_BYTES:
        raise RuleSourceError(f"official response exceeds {MAX_RESPONSE_BYTES} bytes")
    return decode_response(raw)


def decode_response(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise RuleSourceError("official response is not UTF-8") from error

    def reject_constant(value: str) -> None:
        raise RuleSourceError(f"official response contains non-JSON number {value}")

    try:
        return json.loads(text, parse_constant=reject_constant)
    except json.JSONDecodeError as error:
        raise RuleSourceError(f"official response is not valid JSON: {error}") from error


def write_atomic(path: Path, text: str) -> None:
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as output:
            output.write(text)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", type=Path, help="read a saved official JSON response instead of fetching it")
    parser.add_argument("--output", type=Path, help="atomically write the snapshot here (default: stdout)")
    parser.add_argument("--report", action="store_true", help="print conversion statistics to stderr")
    args = parser.parse_args(argv)
    try:
        payload = decode_response(args.input.read_bytes()) if args.input is not None else fetch_official()
        conversion = convert(payload)
        if len(conversion.rows) < MIN_ELIGIBLE_RULES or len(conversion.policy_rules) < MIN_ELIGIBLE_RULES:
            raise RuleSourceError(f"only {len(conversion.rows)} host rows / {len(conversion.policy_rules)} policy rules; refusing a suspiciously small snapshot")
        output = render(conversion)
        if args.output is not None:
            write_atomic(args.output, output)
        else:
            sys.stdout.write(output)
    except (RuleSourceError, OSError) as error:
        print(f"make-watt-rules: {error}", file=sys.stderr)
        return 1
    if args.report:
        print(f"make-watt-rules: {conversion.report()}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
