#!/usr/bin/env python3
"""Generate ``rules/watt.txt`` from SteamTools 2.8.6's built-in accelerator list.

Watt Toolkit's 3.x client loads its acceleration items from a private backend, and
the /3 document this project used until now lived on a host with no DNS records
any more. What remains public and reproducible is 2.8.6's built-in list: per
item a set of hostnames and the substitute upstream the client dials. This turns
that list into the ``<dial name> <TAB> <domain>`` shape the kernel reads.

Each ``ToDomain`` is resolved once and replaced by the first CNAME in its chain,
because that is the property-specific edge hostname the origin answers to
(measured: the store edge answers 200 when asked for its own edge name, and
resets when asked for ``store.steampowered.com``). A ``ProxyIPAddres`` is used as
a literal address.

Not part of the app's build: the output is a committed snapshot, so a release
does not depend on DNS at build time. Re-run it when the snapshot needs to
change.

    python3 tools/make-watt-rules.py /path/to/SteamTools-2.8.6 > rules/watt.txt
"""

from __future__ import annotations

import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

DOH = "https://dns.alidns.com/resolve?name={}&type=A"


def models(text: str) -> list[str]:
    """Split the C# source into ``new ProxyDomainModel{...}`` blocks."""
    out: list[str] = []
    marker = "new ProxyDomainModel"
    at = 0
    while True:
        start = text.find(marker, at)
        if start < 0:
            return out
        brace = text.find("{", start)
        depth = 0
        for i in range(brace, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    out.append(text[brace + 1 : i])
                    at = i + 1
                    break
        else:
            return out


def string_list(block: str, name: str) -> list[str]:
    m = re.search(rf"\b{name}\s*=\s*new List<string>\s*\{{(.*?)\}}", block, re.S)
    if not m:
        single = re.search(rf'\b{name}\s*=\s*"([^"]*)"', block)
        return [single.group(1)] if single else []
    return [v for v in re.findall(r'"([^"]*)"', m.group(1)) if v.strip()]


def single(block: str, name: str) -> str:
    m = re.search(rf'\b{name}\s*=\s*"([^"]*)"', block)
    return m.group(1).strip() if m else ""


def first_cname(name: str) -> str:
    """The first name in the DNS CNAME chain, or the name itself.

    The *first* CNAME is the property-specific edge hostname
    (``steamstore-a.akamaihd.net``); the names after it are the CDN's internal
    network maps (``a1737.b.akamai.net``), which are shared by many properties
    and mean nothing to a TLS handshake.
    """
    try:
        with urllib.request.urlopen(DOH.format(urllib.parse.quote(name)), timeout=10) as r:
            data = json.load(r)
    except Exception:
        return name
    cnames = [a["data"].rstrip(".") for a in data.get("Answer", []) if a.get("type") == 5]
    return cnames[0] if cnames else name


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    root = Path(sys.argv[1])
    candidates = list(root.glob("**/Services/ProxyService.cs"))
    if not candidates:
        print("ProxyService.cs not found", file=sys.stderr)
        return 1
    text = "\n".join(
        re.sub(r"//.*$", "", line) for line in candidates[0].read_text(encoding="utf-8-sig").split("\n")
    )

    rows: dict[str, str] = {}
    for block in models(text):
        if re.search(r"\bIsRedirect\s*=\s*true", block):
            continue
        upstream = single(block, "ToDomain")
        if not upstream:
            upstream = single(block, "ProxyIPAddres")
        if not upstream:
            continue
        if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", upstream):
            upstream = first_cname(upstream)

        for host in string_list(block, "Hosts") + string_list(block, "Domains"):
            host = host.strip()
            pinned = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+)\s+(\S+)", host)
            if pinned:
                # A hostname pinned to its own address in Watt's hosts file (the
                # Discord media entries pinned to 1.0.0.1) is deliberately *not*
                # proxied; keep that behaviour by dropping it.
                continue
            host = host.lower()
            if not host or host in rows:
                continue
            rows[host] = upstream

    # A domain that maps to itself, or to another domain in this same document, is
    # a loop in root mode: the hosts file sends it to the proxy, and the proxy dials
    # a name the hosts file has just hijacked. Watt never hits this because its
    # proxy forwards by Host header; drop those rows rather than ship them.
    rows = {host: up for host, up in rows.items() if up != host and up not in rows}

    print("# Watt Toolkit's accelerator list, generated from SteamTools 2.8.6.")
    print("# <dial name> <TAB> <original domain>; see tools/make-watt-rules.py.")
    for host in sorted(rows):
        print(f"{rows[host]}\t{host}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
