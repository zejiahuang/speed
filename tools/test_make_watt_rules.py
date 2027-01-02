#!/usr/bin/env python3
"""Offline tests for tools/make-watt-rules.py (standard library only)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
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
        "Name": name, "Port": 443, "MatchDomainNames": match,
        "ForwardDomainNames": forward, "ListenDomainNames": listen,
        "ProxyType": 0, "IgnoreSSLCertVerification": False,
        "FakeServerName": "", "FakeUserAgent": "", "Items": [],
    }
    item.update(extra)
    return item


def document(*items: dict[str, object]) -> dict[str, object]:
    return {watt.GROUPS_KEY: [{"Name": "Group", "Items": list(items)}], watt.CODE_KEY: 200}


def convert_small(payload: object) -> watt.Conversion:
    with patch.object(watt, "MIN_ELIGIBLE_RULES", 0):
        return watt.convert(payload)


def policy_of(result: watt.Conversion) -> dict[str, object]:
    directive = next(line for line in watt.render(result).splitlines() if line.startswith("# " + watt.POLICY_PREFIX))
    return json.loads(directive[len("# " + watt.POLICY_PREFIX):])


class ConversionTests(unittest.TestCase):
    def test_local_destination_with_multiple_listen_hosts(self) -> None:
        result = convert_small(document(leaf("Images", "cdn.example.com;images.example.com;", "edge.example.net",
                                             "CDN.example.com.;images.example.com;cdn.example.com")))
        self.assertEqual(result.rows, [watt.RuleRow("edge.example.net", "cdn.example.com"),
                                       watt.RuleRow("edge.example.net", "images.example.com")])
        text = watt.render(result)
        self.assertIn("edge.example.net\tcdn.example.com\n", text)
        self.assertNotIn("\r", text)
        self.assertEqual(policy_of(result), {"version": 1, "rules": [{
            "id": "w0", "name": "Images", "parent": None, "kind": "local", "hosts": ["cdn.example.com", "images.example.com"],
            "url_patterns": [], "host_level": True, "upstream": "edge.example.net", "port": 443, "path_prefix": "",
            "sni": None, "insecure": False, "user_agent": None}]})

    def test_nested_groups_are_traversed_and_output_is_sorted(self) -> None:
        inner = {"Name": "Nested", "Items": [leaf("Z", "z.example.com", "z-edge.example.net", "z.example.com")]}
        payload = {watt.GROUPS_KEY: [{"Name": "Outer", "Items": [
            inner, leaf("A", "a.example.com", "a-edge.example.net", "a.example.com")]}], watt.CODE_KEY: 200}
        result = convert_small(payload)
        self.assertEqual([row.origin for row in result.rows], ["a.example.com", "z.example.com"])
        self.assertEqual(result.leaf_rules, 2)

    def test_local_and_redirect_are_supported_other_proxy_types_are_not(self) -> None:
        items = [leaf("Local", "local.example.com", "edge.example.net", "local.example.com", ProxyType=0),
                 leaf("Redirect", "redirect.example.com", "https://other.example.net/prefix", "redirect.example.com", ProxyType=1)]
        items += [leaf(f"Mode {mode}", f"m{mode}.example.com", "edge.example.net", f"m{mode}.example.com", ProxyType=mode)
                  for mode in (2, 3, 4, 5)]
        result = convert_small(document(*items))
        self.assertEqual([(r.upstream, r.origin) for r in result.rows], [("edge.example.net", "local.example.com"),
                                                                         ("other.example.net", "redirect.example.com")])
        self.assertEqual(result.redirect_policies, 1)
        self.assertEqual(result.skipped_rules["proxy_type_4"], 1)
        self.assertEqual(result.skipped_rules["proxy_type_5"], 1)
        self.assertEqual(result.skipped_rules["proxy_type_2"], 1)
        rules = policy_of(result)["rules"]
        self.assertEqual([(r["id"], r["kind"], r["upstream"], r["path_prefix"]) for r in rules],
                         [("w0", "local", "edge.example.net", ""), ("w1", "redirect", "other.example.net", "/prefix")])

    def test_missing_or_boolean_proxy_type_is_not_treated_as_zero(self) -> None:
        missing = leaf("Missing", "missing.example.com", "edge.example.net", "missing.example.com")
        del missing["ProxyType"]
        boolean = leaf("Bool", "bool.example.com", "edge.example.net", "bool.example.com", ProxyType=False)
        result = convert_small(document(missing, boolean))
        self.assertEqual(result.rows, [])
        self.assertEqual(result.skipped_rules["proxy_type_missing_or_invalid"], 2)

    def test_path_rule_without_parent_is_omitted_but_reserves_its_host(self) -> None:
        path_rule = leaf("Only one path", "https://community.example.com/*/discussions", "path-edge.example.net", "community.example.com")
        broad = leaf("Catch all", "*.example.com", "broad-edge.example.net", "community.example.com;other.example.com")
        result = convert_small(document(path_rule, broad))
        self.assertEqual(result.rows, [watt.RuleRow("broad-edge.example.net", "other.example.com")])
        self.assertEqual(result.skipped_rules["path_without_supported_parent"], 1)
        self.assertEqual(result.skipped_origins["claimed_by_earlier_rule"], 1)

    def test_nested_path_children_keep_parent_order_and_override_tls(self) -> None:
        child_one = leaf("Discussions", "https://community.example.com/discussions/*;https://community.example.com/*/eventcomments",
                         "images.example.net", "community.example.com", IgnoreSSLCertVerification=True,
                         FakeUserAgent="${origin} Googlebot/2.1")
        child_two = leaf("Unlocked", "https://community.example.com/discussions/*", "unlocked.example.net", "community.example.com")
        parent = leaf("Community", "community.example.com;www.community.example.com", "store.example.net", "community.example.com;www.community.example.com",
                      FakeServerName="store-cdn.example.net", FakeUserAgent="Chrome/150.0; ${origin}", Items=[child_one, child_two])
        result = convert_small(document(parent))
        self.assertEqual([r.origin for r in result.rows], ["community.example.com", "www.community.example.com"])
        self.assertTrue(all(r.upstream == "store.example.net" for r in result.rows))
        rules = policy_of(result)["rules"]
        self.assertEqual([r["id"] for r in rules], ["w0", "w1", "w2"])
        self.assertEqual([r["parent"] for r in rules], [None, 0, 0])
        self.assertEqual(rules[1]["url_patterns"], ["https://community.example.com/*/eventcomments", "https://community.example.com/discussions/*"])
        self.assertTrue(rules[1]["insecure"])
        self.assertEqual(rules[1]["user_agent"], "${origin} Googlebot/2.1")
        self.assertEqual(rules[2]["upstream"], "unlocked.example.net")
        self.assertEqual(result.path_rules, 2)
        self.assertEqual(result.fake_sni_policies, 1)
        self.assertEqual(result.certificate_bypass_policies, 1)
        self.assertEqual(result.fake_user_agent_policies, 2)

    def test_earlier_redirect_shadows_same_host_in_later_broad_rule(self) -> None:
        redirect = leaf("Login redirect", "login.example.com", "https://pass.example.net", "login.example.com", ProxyType=1)
        broad = leaf("Whole site", "example.com;*.example.com", "site-edge.example.net", "example.com;login.example.com;www.example.com")
        result = convert_small(document(redirect, broad))
        self.assertEqual(result.rows, [watt.RuleRow("site-edge.example.net", "example.com"),
                                       watt.RuleRow("pass.example.net", "login.example.com"),
                                       watt.RuleRow("site-edge.example.net", "www.example.com")])
        self.assertEqual(result.skipped_origins["claimed_by_earlier_rule"], 1)

    def test_earlier_specific_local_rule_wins_over_later_broad_rule(self) -> None:
        specific = leaf("API", "api.example.com", "api-edge.example.net", "api.example.com")
        broad = leaf("Web", "example.com;*.example.com", "web-edge.example.net", "example.com;api.example.com;www.example.com")
        result = convert_small(document(specific, broad))
        self.assertEqual({row.origin: row.upstream for row in result.rows}, {
            "api.example.com": "api-edge.example.net", "www.example.com": "web-edge.example.net", "example.com": "web-edge.example.net"})

    def test_wildcard_must_cover_listen_host_and_does_not_cover_apex(self) -> None:
        result = convert_small(document(leaf("Wildcard", "*.wild.example.com", "edge.example.net",
                                             "www.wild.example.com;deep.www.wild.example.com;wild.example.com;notwild.example.com;*.other.example.com")))
        self.assertEqual([row.origin for row in result.rows], ["deep.www.wild.example.com", "www.wild.example.com"])
        self.assertEqual(result.skipped_origins["outside_match_domains"], 2)

    def test_simple_https_wrapper_is_accepted_but_http_or_a_listen_path_is_not(self) -> None:
        items = [leaf("Pipeline", "https://pipe.example.com", "pipe-edge.example.net", "https://pipe.example.com"),
                 leaf("Plain HTTP", "http://plain.example.com", "edge.example.net", "plain.example.com"),
                 leaf("URL path", "https://path.example.com/assets", "edge.example.net", "path.example.com"),
                 leaf("Listen path", "listen.example.com", "edge.example.net", "https://listen.example.com/assets")]
        result = convert_small(document(*items))
        self.assertEqual(result.rows, [watt.RuleRow("pipe-edge.example.net", "pipe.example.com")])
        self.assertEqual(result.skipped_rules["mixed_or_invalid_match"], 1)
        self.assertEqual(result.skipped_rules["path_without_supported_parent"], 1)
        self.assertEqual(result.skipped_rules["no_concrete_listen_origin"], 1)

    def test_mixed_plain_and_url_patterns_are_rejected_not_widened(self) -> None:
        result = convert_small(document(leaf("Mixed", "example.com;https://example.com/assets", "edge.example.net", "example.com")))
        self.assertEqual(result.rows, [])
        self.assertEqual(result.skipped_rules["mixed_or_invalid_match"], 1)

    def test_bad_forward_values_are_rejected(self) -> None:
        items = [leaf("Scheme", "a.example.com", "https://edge.example.net", "a.example.com"),
                 leaf("Port", "b.example.com", "edge.example.net:8443", "b.example.com"),
                 leaf("Path", "c.example.com", "edge.example.net/path", "c.example.com"),
                 leaf("Multiple", "d.example.com", "one.example.net;two.example.net", "d.example.com"),
                 leaf("Empty", "e.example.com", "", "e.example.com"),
                 leaf("Private address", "f.example.com", "10.0.0.1", "f.example.com"),
                 leaf("Loopback", "g.example.com", "127.0.0.1", "g.example.com"),
                 leaf("Wildcard upstream", "h.example.com", "*.edge.example.net", "h.example.com")]
        result = convert_small(document(*items))
        self.assertEqual(result.rows, [])
        self.assertEqual(result.skipped_rules["invalid_local_upstream"], len(items))

    def test_public_ipv4_is_kept_as_a_literal_destination(self) -> None:
        result = convert_small(document(leaf("IP", "github.example.com", "20.207.73.82", "github.example.com")))
        self.assertEqual(result.rows, [watt.RuleRow("20.207.73.82", "github.example.com")])

    def test_self_loop_and_destination_under_an_emitted_rule_are_dropped(self) -> None:
        items = [leaf("Self", "self.example.com", "self.example.com", "self.example.com"),
                 leaf("Points at a rule", "alias.example.com", "self.example.com", "alias.example.com"),
                 leaf("Points below a rule", "below.example.com", "cdn.self.example.com", "below.example.com"),
                 leaf("Clean", "clean.example.com", "edge.example.net", "clean.example.com")]
        result = convert_small(document(*items))
        self.assertEqual(result.rows, [watt.RuleRow("edge.example.net", "clean.example.com")])
        self.assertEqual(result.self_or_loop_filtered, 3)

    def test_tls_fields_are_preserved_as_explicit_policy_not_hosts_columns(self) -> None:
        relaxed = leaf("Relaxed", "relaxed.example.com", "edge.example.net", "relaxed.example.com",
                       IgnoreSSLCertVerification=True, FakeServerName="other.example.net", FakeUserAgent="Chrome/150.0; ${origin}")
        strict = leaf("Strict", "strict.example.com", "edge.example.net", "strict.example.com")
        result = convert_small(document(relaxed, strict))
        self.assertEqual(len(result.rows), 2)
        self.assertEqual(result.certificate_bypass_policies, 1)
        self.assertEqual(result.fake_sni_policies, 1)
        self.assertEqual(result.fake_user_agent_policies, 1)
        text = watt.render(result)
        self.assertNotIn("FakeServerName", "\n".join(line for line in text.splitlines() if not line.startswith("# ")))
        relaxed_rule, strict_rule = policy_of(result)["rules"]
        self.assertEqual((relaxed_rule["sni"], relaxed_rule["insecure"], relaxed_rule["user_agent"]),
                         ("other.example.net", True, "Chrome/150.0; ${origin}"))
        self.assertEqual((strict_rule["sni"], strict_rule["insecure"], strict_rule["user_agent"]), (None, False, None))

    def test_sni_templates_and_invalid_tls_flags(self) -> None:
        items = [leaf("Domain", "a.example.com", "edge.example.net", "a.example.com", FakeServerName="@domain"),
                 leaf("Literal single label", "b.example.com", "edge.example.net", "b.example.com", FakeServerName="github"),
                 leaf("Random", "c.example.com", "edge.example.net", "c.example.com", FakeServerName="@random"),
                 leaf("Bad flag", "d.example.com", "edge.example.net", "d.example.com", IgnoreSSLCertVerification="true"),
                 leaf("Header injection", "e.example.com", "edge.example.net", "e.example.com", FakeUserAgent="ok\r\nX-Evil: 1")]
        result = convert_small(document(*items))
        rules = {r["id"]: r for r in policy_of(result)["rules"]}
        self.assertEqual(rules["w0"]["sni"], "@domain")
        self.assertEqual(rules["w1"]["sni"], "github")
        self.assertEqual(result.skipped_rules["unsupported_fake_sni_template"], 1)
        self.assertEqual(result.skipped_rules["invalid_ignore_ssl_flag"], 1)
        self.assertEqual(result.skipped_rules["invalid_fake_user_agent"], 1)

    def test_redirect_prefix_and_non_https_destinations(self) -> None:
        items = [leaf("Prefix", "a.example.com", "https://cdn.example.net/assets/", "a.example.com", ProxyType=1, FakeServerName="@domain"),
                 leaf("Port", "b.example.com", "https://cdn.example.net", "b.example.com", ProxyType=1, Port=8443),
                 leaf("Downgrade", "c.example.com", "http://cdn.example.net", "c.example.com", ProxyType=1),
                 leaf("Local port", "d.example.com", "edge.example.net", "d.example.com", Port=8443)]
        result = convert_small(document(*items))
        self.assertEqual(result.rows, [watt.RuleRow("cdn.example.net", "a.example.com")])
        rule = policy_of(result)["rules"][0]
        self.assertEqual((rule["kind"], rule["upstream"], rule["path_prefix"], rule["sni"]), ("redirect", "cdn.example.net", "/assets", "@domain"))
        self.assertEqual(result.skipped_rules["redirect_non_https_port"], 1)
        self.assertEqual(result.skipped_rules["invalid_redirect_destination"], 1)
        self.assertEqual(result.skipped_rules["local_non_443_not_supported"], 1)

    def test_redirect_does_not_inherit_path_children_from_original_host(self) -> None:
        child = leaf("Old path", "https://login.example.com/oauth/*", "edge.example.net", "login.example.com")
        parent = leaf("Redirect", "login.example.com", "https://passport.example.net", "login.example.com", ProxyType=1, Items=[child])
        result = convert_small(document(parent))
        self.assertEqual(len(result.rows), 1)
        self.assertEqual(result.skipped_rules["child_of_redirect"], 1)
        self.assertEqual(len(policy_of(result)["rules"]), 1)

    def test_duplicate_origins_inside_one_rule_are_emitted_once(self) -> None:
        result = convert_small(document(leaf("Dup", "dup.example.com", "edge.example.net", "dup.example.com;dup.example.com")))
        self.assertEqual(len(result.rows), 1)


class SourceValidationTests(unittest.TestCase):
    def test_wrapper_failures_raise(self) -> None:
        bad_payloads = [[], {}, {watt.GROUPS_KEY: [], watt.CODE_KEY: 500}, {watt.GROUPS_KEY: [{"Name": "G", "Items": []}], watt.CODE_KEY: "200"},
                        {watt.GROUPS_KEY: {}, watt.CODE_KEY: 200}]
        for payload in bad_payloads:
            with self.subTest(payload=payload), self.assertRaises(watt.RuleSourceError):
                watt.convert(payload)

    def test_incomplete_document_is_refused_by_cli(self) -> None:
        token = uuid.uuid4().hex
        source = Path(__file__).with_name(f".watt-small-{token}.json")
        self.addCleanup(lambda: source.unlink(missing_ok=True))
        source.write_text(json.dumps(document(leaf("Only one", "one.example.com", "edge.example.net", "one.example.com"))), encoding="utf-8")
        with patch.object(watt, "MIN_ELIGIBLE_RULES", 2), contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.assertEqual(watt.main(["--input", str(source)]), 1)
        self.assertIn("refusing a suspiciously small snapshot", stderr.getvalue())

    def test_decoder_rejects_html_non_json_numbers_and_bad_utf8(self) -> None:
        for raw in (b"<html>maintenance</html>", b'{"x": NaN}', b"\xff\xfe"):
            with self.subTest(raw=raw), self.assertRaises(watt.RuleSourceError):
                watt.decode_response(raw)
        self.assertEqual(watt.decode_response(b"\xef\xbb\xbf" + json.dumps({watt.CODE_KEY: 200}).encode()), {watt.CODE_KEY: 200})

    def test_atomic_writer_uses_lf_and_replaces_content(self) -> None:
        target = Path(__file__).with_name(f".watt-write-{uuid.uuid4().hex}.txt")
        self.addCleanup(lambda: target.unlink(missing_ok=True))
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
        payload = {watt.GROUPS_KEY: [{"Name": "G", "Items": [
            leaf(f"Rule {i}", f"r{i}.example.com", "edge.example.net", f"r{i}.example.com") for i in range(3)]}], watt.CODE_KEY: 200}
        source.write_text(json.dumps(payload), encoding="utf-8")
        with patch.object(watt, "MIN_ELIGIBLE_RULES", 3):
            self.assertEqual(watt.main(["--input", str(source), "--output", str(target)]), 0)
        self.assertEqual(target.read_text(encoding="utf-8").count("\n"), 7)
        self.assertTrue(target.read_text(encoding="utf-8").endswith("edge.example.net\tr2.example.com\n"))


if __name__ == "__main__":
    unittest.main()
