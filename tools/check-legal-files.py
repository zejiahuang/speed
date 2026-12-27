#!/usr/bin/env python3
"""Static release guard for the project licence and third-party notices.

This does not compile anything and does not replace the unit tests. It catches
an accidentally missing licence text or documentation that forgets the
non-default rule sources and their separate terms.
"""

from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def read(relative: str) -> str:
    path = ROOT / relative
    if not path.is_file():
        raise ValueError(f"missing required file: {relative}")
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        raise ValueError(f"required file is empty: {relative}")
    return text


def require(text: str, marker: str, relative: str) -> None:
    if marker not in text:
        raise ValueError(f"{relative}: missing required text: {marker!r}")


def main() -> int:
    try:
        licence = read("LICENSE")
        for marker in (
            "GNU GENERAL PUBLIC LICENSE",
            "Version 3, 29 June 2007",
            "END OF TERMS AND CONDITIONS",
        ):
            require(licence, marker, "LICENSE")

        for relative in ("README.md", "README.en.md"):
            text = read(relative)
            require(text, "(LICENSE)", relative)
            require(text, "DISCLAIMER.md", relative)

        disclaimer = read("DISCLAIMER.md")
        for marker in ("Mulan PSL v2", "CC BY-NC-ND 4.0", "2026-12-31"):
            require(disclaimer, marker, "DISCLAIMER.md")

        notices = read("THIRD_PARTY_NOTICES.md")
        for marker in (
            "maxiaof/github-hosts",
            "Mulan PSL v2",
            "CC BY-NC-ND 4.0",
            "BeyondDimension/SteamTools",
        ):
            require(notices, marker, "THIRD_PARTY_NOTICES.md")

        source = read("android/app/src/main/java/dev/detour/core/RuleSource.kt")
        require(
            source,
            "raw.githubusercontent.com/maxiaof/github-hosts/master/hosts",
            "RuleSource.kt",
        )
        require(
            source,
            "fun rootSource(): RuleSource = defaults().first { it.id == WATT_ID }",
            "RuleSource.kt",
        )
    except (OSError, UnicodeError, ValueError) as error:
        print(f"legal-files check failed: {error}", file=sys.stderr)
        return 1

    print("legal-files check passed: GPL text, notices, rule-source attribution")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
