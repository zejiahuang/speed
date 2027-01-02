#!/usr/bin/env python3
"""Build ``rules/watt.txt`` from Watt Toolkit's official public accelerator API.

The old SteamTools 2.8.6 list embedded in the client is no longer maintained.
Watt Toolkit now reads its entries anonymously from::

    POST https://api.steampp.net/accelerator/projectgroups

This script fetches that document (or reads a saved copy with ``--input``) and
converts the subset that this app can implement honestly into the hosts-style
``<dial name> <TAB> <original domain>`` snapshot read by ``watt-rules``.

What is converted
-----------------
* Only ``ProxyType.Local`` (0) entries: their original hostnames are redirected
  to the single upstream host/IP named by ``ForwardDomainNames``.
* Only entries whose ``MatchDomainNames`` are host-level (an exact host or a
  leading ``*.`` wildcard) and cover each concrete host in ``ListenDomainNames``.
  URL-path-only rules cannot be represented by a domain-to-destination map.
* Rules are processed in the official order. A host claimed by an earlier rule
  is never reassigned by a later, broader rule, even when the earlier rule is
  incompatible and therefore omitted. This keeps an omitted Redirect or
  path-specific rule from silently falling through to a different upstream.
* A destination equal to (or a subdomain of) an emitted original hostname is
  dropped to avoid a routing loop.

What is deliberately not copied
--------------------------------
Watt's HTTP Redirect mode (1), DirectSuccess/DirectFailure (2/3), ServerAccelerate
(4), fake SNI/User-Agent behaviour, URL-path matching and its certificate
verification bypass are not features of this kernel's hosts snapshot. Some
Local entries carry ``IgnoreSSLCertVerification`` or ``FakeServerName``; their
destination mapping is still useful, but this app keeps its own TLS certificate
checks and sends the original server name. An upstream that depends on Watt's
relaxed TLS settings may therefore be rejected at runtime by this app.

The output is deterministic and has no volatile fetch timestamp, so the daily
workflow creates a commit only when routing actually changes. Network failures
and malformed/incomplete responses raise an error and never replace the last
known-good committed snapshot.

Examples::

    python3 tools/make-watt-rules.py --output rules/watt.txt
    python3 tools/make-watt-rules.py --input saved-response.json --report

Tests use only saved fixtures and need no network or third-party packages.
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
from typing import Any, Iterable

OFFICIAL_ENDPOINT = "https://api.steampp.net/accelerator/projectgroups"
OFFICIAL_HOST = "api.steampp.net"
FETCH_TIMEOUT_SECONDS = 30
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
# Refuse to replace the snapshot with a suspiciously small response. The
# official document has dozens of usable entries; this is a floor, not a count
# pinned to one release.
MIN_ELIGIBLE_RULES = 20

# MessagePack-style wrapper used by the public API (zebra/unicorn/horse).
GROUPS_KEY = "\U0001f993"
CODE_KEY = "\U0001f984"
MESSAGE_KEY = "\U0001f684"
SUCCESS_CODE = 200

LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class RuleSourceError(ValueError):
    """The upstream document is malformed or not usable as a rules source."""


@dataclass(frozen=True)
class HostPattern:
    """An exact hostname or a leading-wildcard hostname pattern."""

    host: str
    wildcard: bool = False

    def matches(self, host: str) -> bool:
        if self.wildcard:
            return host.endswith("." + self.host)
        return host == self.host


@dataclass(frozen=True)
class RuleRow:
    upstream: str
    origin: str


@dataclass
class Conversion:
    rows: list[RuleRow] = field(default_factory=list)
    leaf_rules: int = 0
    skipped_rules: Counter[str] = field(default_factory=Counter)
    skipped_origins: Counter[str] = field(default_factory=Counter)
    certificate_bypass_rows: int = 0
    fake_sni_rows: int = 0
    fake_user_agent_rows: int = 0
    self_or_loop_filtered: int = 0

    def report(self) -> str:
        def reasons(counter: Counter[str]) -> str:
            return ", ".join(f"{key}={value}" for key, value in sorted(counter.items())) or "none"

        return (
            f"{len(self.rows)} rules from {self.leaf_rules} leaf entries; "
            f"skipped rules: {reasons(self.skipped_rules)}; "
            f"skipped origins: {reasons(self.skipped_origins)}; "
            f"self/loop filtered: {self.self_or_loop_filtered}; "
            f"rows retaining app TLS checks despite Watt IgnoreSSL: {self.certificate_bypass_rows}; "
            f"rows with a Watt fake SNI: {self.fake_sni_rows}; "
            f"rows with a Watt fake User-Agent: {self.fake_user_agent_rows}"
        )


def normalize_hostname(raw: str) -> str | None:
    """Return a lowercase concrete ASCII DNS name, or ``None``.

    Only the hostname syntax the kernel accepts is admitted here. URLs,
    wildcards, ports, paths and non-ASCII names are intentionally rejected.
    """
    value = raw.strip()
    if value.endswith("."):
        value = value[:-1]
    value = value.lower()
    if not value or len(value) > 253 or "." not in value or not value.isascii():
        return None
    labels = value.split(".")
    if any(not LABEL.fullmatch(label) for label in labels):
        return None
    return value


def parse_host_pattern(raw: str) -> HostPattern | None:
    value = raw.strip()
    wildcard = value.startswith("*.")
    if wildcard:
        value = value[2:]
    host = normalize_hostname(value)
    if host is None:
        return None
    return HostPattern(host=host, wildcard=wildcard)


def _split_values(raw: Any) -> list[str]:
    if not isinstance(raw, str):
        return []
    return [part.strip() for part in raw.split(";") if part.strip()]


def _simple_https_host(raw: str) -> str | None:
    """Extract the host from a bare ``https://host`` entry, not a URL path."""
    if "://" not in raw:
        return None
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return None
    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        return None
    return parsed.hostname.lower()


def parse_match_patterns(raw: Any) -> tuple[list[HostPattern], bool]:
    """Return host patterns and whether the rule is purely host-level.

    The boolean is false for URL-path rules, malformed tokens or an empty list.
    Valid host portions of a path rule are still returned so the rule can reserve
    its hosts against later, broader rules.
    """
    patterns: list[HostPattern] = []
    host_level = True
    tokens = _split_values(raw)
    if not tokens:
        return patterns, False
    for token in tokens:
        pattern: HostPattern | None
        if "://" in token:
            try:
                parsed = urllib.parse.urlsplit(token)
            except ValueError:
                parsed = None
            if (
                parsed is None
                or parsed.scheme.lower() not in ("http", "https")
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.port is not None
                or parsed.query
                or parsed.fragment
            ):
                host_level = False
                continue
            pattern = parse_host_pattern(parsed.hostname)
            # A scheme-qualified match is URL-scoped in Watt. Only a plain
            # HTTPS origin (no path) can be widened to a whole-host rule here.
            if parsed.scheme.lower() != "https" or parsed.path not in ("", "/"):
                host_level = False
        elif "/" in token:
            pattern = parse_host_pattern(token.split("/", 1)[0])
            host_level = False
        else:
            pattern = parse_host_pattern(token)
        if pattern is None:
            host_level = False
        elif pattern not in patterns:
            patterns.append(pattern)
    return patterns, host_level and bool(patterns)


def parse_listen_values(raw: Any) -> tuple[list[str], list[HostPattern], int]:
    """Return concrete origins, wildcard claims and the malformed-token count."""
    origins: list[str] = []
    wildcards: list[HostPattern] = []
    malformed = 0
    for token in _split_values(raw):
        if "://" in token:
            host = _simple_https_host(token)
            if host is None:
                malformed += 1
                continue
            token = host
        if token.startswith("*."):
            pattern = parse_host_pattern(token)
            if pattern is None:
                malformed += 1
            else:
                wildcards.append(pattern)
            continue
        origin = normalize_hostname(token)
        if origin is None or origin in origins:
            if origin is None:
                malformed += 1
            continue
        origins.append(origin)
    return origins, wildcards, malformed


def normalize_upstream(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if not value or "://" in value or "/" in value or any(ch.isspace() for ch in value):
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return normalize_hostname(value)
    # A rule must not send traffic into the device itself or a non-routable
    # special-purpose range. The official snapshot currently uses public IPv4.
    if not address.is_global:
        return None
    return address.compressed


def _iter_leaves(payload: Any) -> Iterable[tuple[tuple[str, ...], dict[str, Any]]]:
    """Validate the wrapper and yield leaf DTOs in their official order."""
    if not isinstance(payload, dict):
        raise RuleSourceError("official response is not a JSON object")
    if type(payload.get(CODE_KEY)) is not int or payload[CODE_KEY] != SUCCESS_CODE:
        raise RuleSourceError("official response does not report success code 200")
    groups = payload.get(GROUPS_KEY)
    if not isinstance(groups, list) or not groups:
        raise RuleSourceError("official response has no accelerator groups")
    count = 0

    def walk(item: Any, path: tuple[str, ...]) -> Iterable[tuple[tuple[str, ...], dict[str, Any]]]:
        nonlocal count
        if not isinstance(item, dict):
            raise RuleSourceError("accelerator group/item is not an object")
        name = item.get("Name")
        if not isinstance(name, str) or not name.strip():
            raise RuleSourceError("accelerator group/item has no name")
        count += 1
        if count > 5000:
            raise RuleSourceError("official response has an unreasonable number of groups/items")
        children = item.get("Items")
        if children is None:
            children = []
        if not isinstance(children, list):
            raise RuleSourceError(f"Items of {name!r} is not a list")
        if children:
            for child in children:
                yield from walk(child, path + (name.strip(),))
        else:
            yield path + (name.strip(),), item

    for group in groups:
        yield from walk(group, ())


def convert(payload: Any) -> Conversion:
    """Convert a decoded official project-groups response into a snapshot."""
    result = Conversion()
    # Patterns and concrete origins from every earlier leaf, including entries
    # that are skipped. Later broad rules must not steal their traffic.
    prior_claims: list[HostPattern] = []
    claimed_origins: set[str] = set()
    pending: list[tuple[str, str, dict[str, Any]]] = []

    for path, item in _iter_leaves(payload):
        result.leaf_rules += 1
        label = " / ".join(path)
        match_patterns, host_level = parse_match_patterns(item.get("MatchDomainNames"))
        origins, listen_wildcards, malformed_listen = parse_listen_values(item.get("ListenDomainNames"))

        proxy_type = item.get("ProxyType")
        forward_values = _split_values(item.get("ForwardDomainNames"))
        upstream = normalize_upstream(forward_values[0]) if len(forward_values) == 1 else None

        reason: str | None = None
        if type(proxy_type) is not int or proxy_type != 0:
            reason = f"proxy_type_{proxy_type if type(proxy_type) is int else 'missing_or_invalid'}"
        elif not host_level:
            reason = "match_not_host_level"
        elif len(forward_values) != 1 or upstream is None:
            reason = "invalid_or_multiple_forward"
        elif not origins:
            reason = "no_concrete_listen_origin"
        elif malformed_listen:
            # Keep the rule usable when at least one concrete origin is clean;
            # the malformed entries are reported individually below.
            pass
        if reason is not None:
            result.skipped_rules[reason] += 1
            if malformed_listen:
                result.skipped_origins["malformed_listen_token"] += malformed_listen
            # Still reserve everything this incompatible entry claims.
            prior_claims.extend(match_patterns)
            prior_claims.extend(listen_wildcards)
            prior_claims.extend(HostPattern(origin) for origin in origins)
            continue

        assert upstream is not None
        added = 0
        for origin in origins:
            if origin in claimed_origins or any(pattern.matches(origin) for pattern in prior_claims):
                result.skipped_origins["claimed_by_earlier_rule"] += 1
                continue
            if not any(pattern.matches(origin) for pattern in match_patterns):
                result.skipped_origins["outside_match_domains"] += 1
                continue
            claimed_origins.add(origin)
            pending.append((upstream, origin, item))
            added += 1
        if malformed_listen:
            result.skipped_origins["malformed_listen_token"] += malformed_listen
        if added == 0:
            result.skipped_rules["no_usable_origin_after_precedence"] += 1
        prior_claims.extend(match_patterns)
        prior_claims.extend(listen_wildcards)
        prior_claims.extend(HostPattern(origin) for origin in origins)

    # A forwarded name that is itself hijacked by the emitted snapshot would make
    # the proxy dial a name that loops back into this same rule set.
    origin_rules = sorted(claimed_origins)

    def would_loop(upstream: str) -> bool:
        return any(upstream == origin or upstream.endswith("." + origin) for origin in origin_rules)

    for upstream, origin, item in pending:
        if would_loop(upstream):
            result.self_or_loop_filtered += 1
            continue
        result.rows.append(RuleRow(upstream=upstream, origin=origin))
        if item.get("IgnoreSSLCertVerification") is True:
            result.certificate_bypass_rows += 1
        fake_sni = item.get("FakeServerName")
        if isinstance(fake_sni, str) and fake_sni.strip():
            result.fake_sni_rows += 1
        fake_ua = item.get("FakeUserAgent")
        if isinstance(fake_ua, str) and fake_ua.strip():
            result.fake_user_agent_rows += 1

    result.rows.sort(key=lambda row: row.origin)
    if len(result.rows) < MIN_ELIGIBLE_RULES:
        raise RuleSourceError(
            f"refusing an incomplete snapshot: {len(result.rows)} usable rules, "
            f"expected at least {MIN_ELIGIBLE_RULES}; {result.report()}"
        )
    return result


def render(conversion: Conversion) -> str:
    lines = [
        "# Watt Toolkit accelerator snapshot, generated from the official public API.",
        "# Source: https://api.steampp.net/accelerator/projectgroups (Local destinations only).",
        "# <dial name> <TAB> <original domain>; see tools/make-watt-rules.py.",
        f"# {len(conversion.rows)} rules; URL-path rules, redirects and TLS bypasses are not copied.",
    ]
    lines.extend(f"{row.upstream}\t{row.origin}" for row in conversion.rows)
    return "\n".join(lines) + "\n"


class _SameHostHTTPSRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a few redirects, but never downgrade HTTPS or leave the API host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        target = urllib.parse.urlsplit(newurl)
        if target.scheme.lower() != "https" or (target.hostname or "").lower() != OFFICIAL_HOST:
            raise RuleSourceError(f"refusing an unexpected redirect to {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_official() -> Any:
    """Fetch and decode the official response; any anomaly raises."""
    request = urllib.request.Request(
        OFFICIAL_ENDPOINT,
        data=b"{}",
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "speed-watt-rules/1 (+https://github.com/zejiahuang/speed)",
        },
    )
    opener = urllib.request.build_opener(_SameHostHTTPSRedirect())
    try:
        with opener.open(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
            if response.status != 200:
                raise RuleSourceError(f"official API returned HTTP {response.status}")
            if urllib.parse.urlsplit(response.geturl()).scheme.lower() != "https":
                raise RuleSourceError("official API response did not arrive over HTTPS")
            content_type = response.headers.get_content_type().lower()
            if content_type != "application/json":
                raise RuleSourceError(f"official API returned unexpected content type {content_type!r}")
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
    """Replace the output in one step so an interrupted run keeps the old file."""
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
        if args.input is not None:
            payload = decode_response(args.input.read_bytes())
        else:
            payload = fetch_official()
        conversion = convert(payload)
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
