"""Comprehensive tests for cspgap."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout

from cspgap.analyzer import analyze_policy, analyze_target
from cspgap.cli import main
from cspgap.parser import ExtractedPolicy, extract_policies_from_file, parse_csp


def _run_policy(raw: str, delivery: str = "header", report_only: bool = False):
    ext = ExtractedPolicy(
        source="<test>",
        line=1,
        delivery=delivery,
        report_only=report_only,
        raw=raw,
    )
    return analyze_policy(ext)


class TestParser(unittest.TestCase):
    def test_parse_case_insensitive_and_duplicates(self) -> None:
        p = parse_csp("Default-Src 'self'; script-src 'self'; SCRIPT-SRC 'none';")
        self.assertEqual(p.directives["default-src"], ["'self'"])
        self.assertEqual(p.directives["script-src"], ["'self'"])
        self.assertEqual(len(p.duplicates), 1)
        self.assertEqual(p.duplicates[0][0], "script-src")
        self.assertEqual(p.duplicates[0][1], ["'none'"])

    def test_extract_html_meta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "index.html"
            f.write_text(
                '<html><head><meta http-equiv="Content-Security-Policy" '
                'content="default-src \'self\'; frame-ancestors \'none\'"></head></html>',
                encoding="utf-8",
            )
            found = extract_policies_from_file(f)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0].delivery, "meta")
            self.assertFalse(found[0].report_only)

    def test_extract_nginx_multiline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "nginx.conf"
            f.write_text(
                'server {\n'
                '  # add_header Content-Security-Policy "default-src *";\n'
                '  add_header Content-Security-Policy "default-src \'self\';" "object-src \'none\';" always;\n'
                '}\n',
                encoding="utf-8",
            )
            found = extract_policies_from_file(f)
            self.assertEqual(len(found), 1)
            self.assertIn("object-src 'none'", found[0].raw)
            self.assertEqual(found[0].line, 3)

    def test_extract_vercel_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "vercel.json"
            f.write_text(
                json.dumps(
                    {
                        "headers": [
                            {
                                "source": "/api/(.*)",
                                "headers": [
                                    {
                                        "key": "Content-Security-Policy",
                                        "value": "default-src 'none'",
                                    }
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            found = extract_policies_from_file(f)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0].context, "/api/(.*)")

    def test_extract_netlify_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "_headers"
            f.write_text(
                "/*\n"
                "  Content-Security-Policy-Report-Only: default-src 'self'\n",
                encoding="utf-8",
            )
            found = extract_policies_from_file(f)
            self.assertEqual(len(found), 1)
            self.assertTrue(found[0].report_only)
            self.assertEqual(found[0].context, "/*")


class TestAnalyzerRules(unittest.TestCase):
    def test_clean_strict_policy_has_no_findings(self) -> None:
        rep = _run_policy(
            "default-src 'none'; script-src 'nonce-xyz789' 'strict-dynamic'; "
            "style-src 'self'; img-src 'self'; connect-src 'self'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        self.assertEqual(rep.findings, [])

    def test_no_fallback_gap_on_default_src_only(self) -> None:
        rep = _run_policy("default-src 'self'; object-src 'none'")
        rules = {(f.rule, f.directive) for f in rep.findings}
        self.assertIn(("no-fallback-gap", "base-uri"), rules)
        self.assertIn(("no-fallback-gap", "form-action"), rules)
        self.assertIn(("no-fallback-gap", "frame-ancestors"), rules)
        self.assertIsNone(rep.effective["base-uri"].resolved_from)
        self.assertEqual(rep.effective["script-src-elem"].resolved_from, "default-src")

    def test_unquoted_keyword_detected(self) -> None:
        rep = _run_policy(
            "default-src self; object-src none; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        unquoted = [f for f in rep.findings if f.rule == "unquoted-keyword"]
        self.assertEqual(len(unquoted), 2)
        self.assertEqual({f.directive for f in unquoted}, {"default-src", "object-src"})

    def test_duplicate_directive_detected(self) -> None:
        rep = _run_policy(
            "default-src 'self'; script-src 'self'; script-src 'none'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        dups = [f for f in rep.findings if f.rule == "duplicate-directive"]
        self.assertEqual(len(dups), 1)
        self.assertEqual(dups[0].directive, "script-src")

    def test_meta_ignored_directives(self) -> None:
        rep = _run_policy(
            "default-src 'self'; frame-ancestors 'none'; report-uri /r; sandbox; object-src 'none'; base-uri 'none'; form-action 'self'",
            delivery="meta",
        )
        ignored = {f.directive for f in rep.findings if f.rule == "meta-ignored-directive"}
        self.assertEqual(ignored, {"frame-ancestors", "report-uri", "sandbox"})
        self.assertIsNone(rep.effective["frame-ancestors"].resolved_from)

    def test_unknown_directive_fuzzy_suggestion(self) -> None:
        rep = _run_policy(
            "default_src 'self'; default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        unk = [f for f in rep.findings if f.rule == "unknown-directive"]
        self.assertEqual(len(unk), 1)
        self.assertIn("default-src", unk[0].hint)

    def test_strict_dynamic_without_nonce_blocks_all(self) -> None:
        rep = _run_policy(
            "default-src 'self'; script-src 'strict-dynamic' 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        rules = [f.rule for f in rep.findings]
        self.assertIn("strict-dynamic-blocks-all", rules)

    def test_strict_dynamic_with_nonce_and_hosts_flags_ignored_hosts(self) -> None:
        rep = _run_policy(
            "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic' 'self' https://cdn.jsdelivr.net; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        rules = {f.rule for f in rep.findings}
        self.assertIn("strict-dynamic-ignores-hosts", rules)
        self.assertNotIn("bypass-host-in-script", rules)

    def test_nonce_neutralizes_unsafe_inline(self) -> None:
        rep = _run_policy(
            "default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        rules = {f.rule for f in rep.findings}
        self.assertIn("nonce-neutralizes-unsafe-inline", rules)
        self.assertNotIn("script-unsafe-source", rules)

    def test_unsafe_inline_without_nonce_is_high(self) -> None:
        rep = _run_policy(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        highs = [f for f in rep.findings if f.rule == "script-unsafe-source" and f.severity == "high"]
        self.assertEqual(len(highs), 1)

    def test_bypass_host_in_script_src(self) -> None:
        rep = _run_policy(
            "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net https://*.googleapis.com; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        bypasses = [f for f in rep.findings if f.rule == "bypass-host-in-script"]
        self.assertEqual(len(bypasses), 2)

    def test_elem_attr_loosens_script_src(self) -> None:
        rep = _run_policy(
            "default-src 'self'; script-src 'self'; script-src-attr 'unsafe-inline'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        rules = {f.rule for f in rep.findings}
        self.assertIn("elem-attr-loosens-script", rules)

    def test_comma_splits_header_policy(self) -> None:
        rep = _run_policy("default-src 'self', https://cdn.example.com")
        rules = {f.rule for f in rep.findings}
        self.assertIn("comma-splits-policy", rules)
        self.assertIn("unknown-directive", rules)

    def test_none_combined_with_other_sources(self) -> None:
        rep = _run_policy(
            "default-src 'self'; object-src 'none' 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        rules = {f.rule for f in rep.findings}
        self.assertIn("none-combined-with-sources", rules)

    def test_worker_src_fallback_chain(self) -> None:
        rep = _run_policy("default-src 'none'; child-src 'self'")
        self.assertEqual(rep.effective["worker-src"].resolved_from, "child-src")
        rep2 = _run_policy("default-src 'none'; script-src 'self'")
        self.assertEqual(rep2.effective["worker-src"].resolved_from, "script-src")

    def test_multi_header_conflict_and_report_only(self) -> None:
        ext1 = ExtractedPolicy("<cli>", 1, "header", False, "default-src 'self'; script-src https://a.example")
        ext2 = ExtractedPolicy("<cli>", 2, "header", False, "default-src 'self'; script-src https://b.example")
        trep = analyze_target("<cli>", [ext1, ext2])
        self.assertIn("multi-header-conflict", {f.rule for f in trep.cross_findings})

        ext_ro = ExtractedPolicy("<cli>", 1, "header", True, "default-src 'self'")
        trep_ro = analyze_target("<cli>", [ext_ro])
        self.assertIn("report-only-unenforced", {f.rule for f in trep_ro.cross_findings})


class TestCLI(unittest.TestCase):
    def test_cli_json_and_fail_on(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "--policy",
                    "default-src 'self'",
                    "--format",
                    "json",
                    "--fail-on",
                    "high",
                ]
            )
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertEqual(len(data["targets"]), 1)
        findings = data["targets"][0]["policies"][0]["findings"]
        self.assertTrue(any(f["rule"] == "no-fallback-gap" for f in findings))

    def test_cli_clean_passes_fail_on(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "--policy",
                    "default-src 'none'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
                    "--fail-on",
                    "low",
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("0 finding(s)", buf.getvalue())

    def test_cli_explain_and_effective(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(
                [
                    "--policy",
                    "default-src 'self'",
                    "--effective",
                    "--explain",
                    "base-uri",
                ]
            )
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("explain base-uri: UNRESTRICTED", out)
        self.assertIn("Effective directives:", out)


if __name__ == "__main__":
    unittest.main()
