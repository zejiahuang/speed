#!/usr/bin/env python3
"""Offline tests for tools/make-watt-rules.py (standard library only)."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("make-watt-rules.py")
SPEC = importlib.util.spec_from_file_location("make_watt_rules", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
watt = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = watt
SPEC.loader.exec_module(watt)


def leaf(name: str, match: str, forward: str, listen: str, **extra: object) -> dict[str, object]:
    item: dict[str, object] = {
        "Name": name,
        "Port": 443,
        "MatchDomainNames": match,
        "ForwardDomainNames": forward,
        "ListenDomainNames": listen,
        "ProxyType": 0,
        "IgnoreSSLCertVerification": False,
        "FakeServerName": "",
        "FakeUserAgent": "",
        "Items": [],
    }
    item.update(extra)
    return item


def document(*items: dict[str, object]) -> dict[str, object]:
    return {watt.GROUPS_KEY: [{"Name": "Group", "Items": list(items)}], watt.CODE_KEY: 200}


def convert_small(payload: object) -> object:
    with patch.object(watt, "MIN_ELIGIBLE_RULES", 0):
        return watt.convert(payload)


class ConversionTests(unittest.TestCase):
    def test_local_destination_with_multiple_listen_hosts(self) -> None:
        payload = document(
            leaf(
                "Images",
                "cdn.example.com;images.example.com;",
                "edge.example.net",
                "CDN.example.com.;images.example.com;cdn.example.com",
            )
        )
        result = convert_small(payload)
        self.assertEqual(
            result.rows,
            [
                watt.RuleRow("edge.example.net", "cdn.example.com"),
                watt.RuleRow("edge.example.net", "images.example.com"),
            ],
        )
        text = watt.render(result)
        self.assertIn("edge.example.net\tcdn.example.com\n", text)
        self.assertIn("edge.example.net\timages.example.com\n", text)
        self.assertNotIn("\r", text)

    def test_nested_groups_are_traversed_and_output_is_sorted(self) -> None:
        inner = {"Name": "Nested", "Items": [leaf("Z", "z.example.com", "z-edge.example.net", "z.example.com")]}
        payload = {
            watt.GROUPS_KEY: [
                {"Name": "Outer", "Items": [inner, leaf("A", "a.example.com", "a-edge.example.net", "a.example.com")]}
            ],
            watt.CODE_KEY: 200,
        }
        result = convert_small(payload)
        self.assertEqual([row.origin for row in result.rows], ["a.example.com", "z.example.com"])
        self.assertEqual(result.leaf_rules, 2)

    def test_incompatible_proxy_modes_are_never_converted(self) -> None:
        items = [
            leaf(f"Mode {mode}", f"m{mode}.example.com", "edge.example.net", f"m{mode}.example.com", ProxyType=mode)
            for mode in (1, 2, 3, 4, 5)
        ]
        result = convert_small(document(*items))
        self.assertEqual(result.rows, [])
        self.assertEqual(result.skipped_rules["proxy_type_1"], 1)
        self.assertEqual(result.skipped_rules["proxy_type_4"], 1)
        self.assertEqual(result.skipped_rules["proxy_type_5"], 1)
        self.assertEqual(result.skipped_rules["no_usable_origin_after_precedence"], 0)

    def test_missing_or_boolean_proxy_type_is_not_treated_as_zero(self) -> None:
        missing = leaf("Missing", "missing.example.com", "edge.example.net", "missing.example.com")
        del missing["ProxyType"]
        boolean = leaf("Bool", "bool.example.com", "edge.example.net", "bool.example.com", ProxyType=False)
        result = convert_small(document(missing, boolean))
        self.assertEqual(result.rows, [])
        self.assertEqual(result.skipped_rules["proxy_type_missing_or_invalid"], 2)
        self.assertEqual(result.skipped_rules.get("proxy_type_0", 0), 0)

    def test_path_scoped_rule_is_omitted_but_reserves_its_host(self) -> None:
        path_rule = leaf(
            "Only one path",
            "https://community.example.com/*/discussions",
            "path-edge.example.net",
            "community.example.com",
        )
        broad = leaf("Catch all", "*.example.com", "broad-edge.example.net", "community.example.com;other.example.com")
        result = convert_small(document(path_rule, broad))
        self.assertEqual(result.rows, [watt.RuleRow("broad-edge.example.net", "other.example.com")])
        self.assertEqual(result.skipped_rules["match_not_host_level"], 1)
        self.assertEqual(result.skipped_origins["claimed_by_earlier_rule"], 1)

    def test_earlier_redirect_shadows_same_host_in_later_broad_rule(self) -> None:
        redirect = leaf("Login redirect", "login.example.com", "pass.example.net", "login.example.com", ProxyType=1)
        broad = leaf(
            "Whole site",
            "example.com;*.example.com",
            "site-edge.example.net",
            "example.com;login.example.com;www.example.com",
        )
        result = convert_small(document(redirect, broad))
        self.assertEqual(
            result.rows,
            [
                watt.RuleRow("site-edge.example.net", "example.com"),
                watt.RuleRow("site-edge.example.net", "www.example.com"),
            ],
        )
        self.assertEqual(result.skipped_origins["claimed_by_earlier_rule"], 1)

    def test_earlier_specific_local_rule_wins_over_later_broad_rule(self) -> None:
        specific = leaf("API", "api.example.com", "api-edge.example.net", "api.example.com")
        broad = leaf("Web", "example.com;*.example.com", "web-edge.example.net", "example.com;api.example.com;www.example.com")
        result = convert_small(document(specific, broad))
        by_origin = {row.origin: row.upstream for row in result.rows}
        self.assertEqual(by_origin["api.example.com"], "api-edge.example.net")
        self.assertEqual(by_origin["www.example.com"], "web-edge.example.net")
        self.assertEqual(by_origin["example.com"], "web-edge.example.net")

    def test_wildcard_must_cover_listen_host_and_does_not_cover_apex(self) -> None:
        payload = document(
            leaf(
                "Wildcard",
                "*.wild.example.com",
                "edge.example.net",
                "www.wild.example.com;deep.www.wild.example.com;wild.example.com;notwild.example.com;*.other.example.com",
            )
        )
        result = convert_small(payload)
        self.assertEqual(
            [row.origin for row in result.rows],
            ["deep.www.wild.example.com", "www.wild.example.com"],
        )
        self.assertEqual(result.skipped_origins["outside_match_domains"], 2)

    def test_simple_https_wrapper_is_accepted_but_http_or_a_path_is_not(self) -> None:
        items = [
            leaf("Pipeline", "https://pipe.example.com", "pipe-edge.example.net", "https://pipe.example.com"),
            leaf("Plain HTTP", "http://plain.example.com", "edge.example.net", "plain.example.com"),
            leaf("URL path", "https://path.example.com/assets", "edge.example.net", "path.example.com"),
            leaf("Listen path", "listen.example.com", "edge.example.net", "https://listen.example.com/assets"),
        ]
        result = convert_small(document(*items))
        self.assertEqual(result.rows, [watt.RuleRow("pipe-edge.example.net", "pipe.example.com")])
        self.assertEqual(result.skipped_rules["match_not_host_level"], 2)
        self.assertEqual(result.skipped_origins["malformed_listen_token"], 1)

    def test_malformed_listen_entries_do_not_discard_clean_hosts(self) -> None:
        payload = document(
            leaf(
                "Mixed listen list",
                "good.example.com;*.bad.example.com",
                "edge.example.net",
                "good.example.com;https://bad.example.com/path;*.bad.example.com;under.bad.example.com",
            )
        )
        result = convert_small(payload)
        self.assertEqual(
            [row.origin for row in result.rows],
            ["good.example.com", "under.bad.example.com"],
        )
        self.assertEqual(result.skipped_origins["malformed_listen_token"], 1)

    def test_bad_forward_values_are_rejected(self) -> None:
        items = [
            leaf("Scheme", "a.example.com", "https://edge.example.net", "a.example.com"),
            leaf("Port", "b.example.com", "edge.example.net:8443", "b.example.com"),
            leaf("Path", "c.example.com", "edge.example.net/path", "c.example.com"),
            leaf("Multiple", "d.example.com", "one.example.net;two.example.net", "d.example.com"),
            leaf("Empty", "e.example.com", "", "e.example.com"),
            leaf("Private address", "f.example.com", "10.0.0.1", "f.example.com"),
            leaf("Loopback", "g.example.com", "127.0.0.1", "g.example.com"),
            leaf("Wildcard upstream", "h.example.com", "*.edge.example.net", "h.example.com"),
        ]
        result = convert_small(document(*items))
        self.assertEqual(result.rows, [])
        self.assertEqual(result.skipped_rules["invalid_or_multiple_forward"], len(items))

    def test_public_ipv4_is_kept_as_a_literal_destination(self) -> None:
        result = convert_small(document(leaf("IP", "github.example.com", "20.207.73.82", "github.example.com")))
        self.assertEqual(result.rows, [watt.RuleRow("20.207.73.82", "github.example.com")])

    def test_self_loop_and_destination_under_an_emitted_rule_are_dropped(self) -> None:
        items = [
            leaf("Self", "self.example.com", "self.example.com", "self.example.com"),
            leaf("Points at a rule", "alias.example.com", "self.example.com", "alias.example.com"),
            leaf("Points below a rule", "below.example.com", "cdn.self.example.com", "below.example.com"),
            leaf("Clean", "clean.example.com", "edge.example.net", "clean.example.com"),
        ]
        result = convert_small(document(*items))
        self.assertEqual(result.rows, [watt.RuleRow("edge.example.net", "clean.example.com")])
        self.assertEqual(result.self_or_loop_filtered, 3)

    def test_watt_tls_notes_are_counted_not_silently_claimed_as_supported(self) -> None:
        payload = document(
            leaf(
                "Relaxed",
                "relaxed.example.com",
                "edge.example.net",
                "relaxed.example.com",
                IgnoreSSLCertVerification=True,
                FakeServerName="other.example.net",
            ),
            leaf("Strict", "strict.example.com", "edge.example.net", "strict.example.com"),
        )
        result = convert_small(payload)
        self.assertEqual(len(result.rows), 2)
        self.assertEqual(result.certificate_bypass_rows, 1)
        self.assertEqual(result.fake_sni_rows, 1)
        self.assertEqual(result.fake_user_agent_rows, 0)
        self.assertIn("TLS bypasses are not copied", watt.render(result))

    def test_duplicate_origins_inside_one_rule_are_emitted_once(self) -> None:
        result = convert_small(document(leaf("Dup", "dup.example.com", "edge.example.net", "dup.example.com;dup.example.com")))
        self.assertEqual(len(result.rows), 1)


class SourceValidationTests(unittest.TestCase):
    def test_wrapper_failures_raise(self) -> None:
        bad_payloads = [
            [],
            {},
            {watt.GROUPS_KEY: [], watt.CODE_KEY: 200},
            {watt.GROUPS_KEY: [{"Name": "G", "Items": []}], watt.CODE_KEY: 500},
            {watt.GROUPS_KEY: [{"Name": "G", "Items": []}], watt.CODE_KEY: "200"},
            {watt.GROUPS_KEY: [{"Name": "G", "Items": {}}], watt.CODE_KEY: 200},
            {watt.GROUPS_KEY: [{"Name": "", "Items": []}], watt.CODE_KEY: 200},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload), self.assertRaises(watt.RuleSourceError):
                watt.convert(payload)

    def test_incomplete_document_is_refused(self) -> None:
        payload = document(leaf("Only one", "one.example.com", "edge.example.net", "one.example.com"))
        with patch.object(watt, "MIN_ELIGIBLE_RULES", 2), self.assertRaises(watt.RuleSourceError):
            watt.convert(payload)

    def test_decoder_rejects_html_non_json_numbers_and_bad_utf8(self) -> None:
        for raw in (b"<html>maintenance</html>", b'{"x": NaN}', b"\xff\xfe"):
            with self.subTest(raw=raw), self.assertRaises(watt.RuleSourceError):
                watt.decode_response(raw)
        self.assertEqual(watt.decode_response(b"\xef\xbb\xbf" + json.dumps({watt.CODE_KEY: 200}).encode()), {watt.CODE_KEY: 200})

    def test_atomic_writer_uses_lf_and_replaces_content(self) -> None:
        # Keep scratch files directly in this existing directory. Some sandboxed
        # Windows test runners cannot provision write access to new directories.
        target = Path(__file__).with_name(f".watt-write-{uuid.uuid4().hex}.txt")
        self.addCleanup(lambda: target.unlink(missing_ok=True))
        with self.subTest("atomic replacement"):
            watt.write_atomic(target, "one.example.com\ttwo.example.com\n")
            watt.write_atomic(target, "new.example.com\ttwo.example.com\n")
            self.assertEqual(target.read_bytes(), b"new.example.com\ttwo.example.com\n")
            self.assertEqual(list(target.parent.glob(target.name + ".*.tmp")), [])

    def test_cli_input_mode_writes_output_and_report(self) -> None:
        token = uuid.uuid4().hex
        source = Path(__file__).with_name(f".watt-response-{token}.json")
        target = Path(__file__).with_name(f".watt-cli-{token}.txt")
        self.addCleanup(lambda: source.unlink(missing_ok=True))
        self.addCleanup(lambda: target.unlink(missing_ok=True))
        with self.subTest("saved response to output file"):
            payload = {
                watt.GROUPS_KEY: [
                    {
                        "Name": "G",
                        "Items": [
                            leaf(f"Rule {i}", f"r{i}.example.com", "edge.example.net", f"r{i}.example.com") for i in range(3)
                        ],
                    }
                ],
                watt.CODE_KEY: 200,
            }
            source.write_text(json.dumps(payload), encoding="utf-8")
            with patch.object(watt, "MIN_ELIGIBLE_RULES", 3):
                self.assertEqual(watt.main(["--input", str(source), "--output", str(target)]), 0)
            self.assertEqual(target.read_text(encoding="utf-8").count("\n"), 7)
            self.assertTrue(target.read_text(encoding="utf-8").endswith("edge.example.net\tr2.example.com\n"))


if __name__ == "__main__":
    unittest.main()
