"""Command-line interface for cspgap."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from . import __version__
from .analyzer import SEVERITY_ORDER, TargetReport, analyze_target
from .parser import ExtractedPolicy, discover_files, extract_policies_from_file
from .spec import FALLBACK_CHAINS

KEY_EFFECTIVE_DIRECTIVES = (
    "default-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "object-src",
    "style-src",
    "connect-src",
    "worker-src",
    "frame-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
)


def _format_text(
    reports: list[TargetReport],
    show_effective: bool = False,
    explain: str | None = None,
) -> str:
    lines: list[str] = []
    total_counts = {"high": 0, "medium": 0, "low": 0}

    for trep in reports:
        lines.append(f"=== {trep.target} ({len(trep.policies)} policy/policies) ===")
        for idx, prep in enumerate(trep.policies, start=1):
            ext = prep.extracted
            mode = "report-only" if ext.report_only else "enforce"
            ctx = f" [{ext.context}]" if ext.context else ""
            lines.append(f"  Policy #{idx} (line {ext.line}, {ext.delivery}, {mode}){ctx}:")
            if explain:
                key = explain.lower()
                eff = prep.effective.get(key)
                if eff is None:
                    lines.append(f"    explain {key}: not a fallback-tracked directive (known: {', '.join(sorted(FALLBACK_CHAINS))})")
                else:
                    chain_str = " -> ".join(eff.chain)
                    if eff.resolved_from is None:
                        lines.append(f"    explain {key}: UNRESTRICTED (chain: {chain_str})")
                    else:
                        via = "direct" if eff.resolved_from == key else f"via {eff.resolved_from}"
                        lines.append(f"    explain {key}: {' '.join(eff.sources) or '<empty>'} ({via}; chain: {chain_str})")
            if show_effective:
                lines.append("    Effective directives:")
                for d in KEY_EFFECTIVE_DIRECTIVES:
                    eff = prep.effective[d]
                    if eff.resolved_from is None:
                        lines.append(f"      {d:<18} UNRESTRICTED (no fallback)")
                    else:
                        via = "" if eff.resolved_from == d else f"  <- {eff.resolved_from}"
                        lines.append(f"      {d:<18} {' '.join(eff.sources)}{via}")
            if not prep.findings:
                lines.append("    OK: no gaps found.")
            else:
                for f in prep.findings:
                    total_counts[f.severity] += 1
                    lines.append(f"    [{f.severity.upper():<6}] {f.rule} ({f.directive}): {f.message}")
                    if f.hint:
                        lines.append(f"             hint: {f.hint}")
        for cf in trep.cross_findings:
            total_counts[cf.severity] += 1
            lines.append(f"  [{cf.severity.upper():<6}] {cf.rule} ({cf.directive}): {cf.message}")
            if cf.hint:
                lines.append(f"           hint: {cf.hint}")
        lines.append("")

    total = sum(total_counts.values())
    lines.append(
        f"Summary: {total} finding(s) — "
        f"{total_counts['high']} high, {total_counts['medium']} medium, {total_counts['low']} low."
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cspgap",
        description=(
            "Offline W3C CSP Level 3 semantic auditor: replays directive fallback chains, "
            "<meta> delivery restrictions, duplicate/unquoted traps, and bypass hosts."
        ),
    )
    p.add_argument(
        "paths",
        nargs="*",
        help="Files or directories to scan (HTML, nginx.conf, vercel.json, _headers, .headers, .csp).",
    )
    p.add_argument(
        "--policy",
        action="append",
        default=[],
        help="Inline Content-Security-Policy string to audit (may be repeated for multi-header intersection).",
    )
    p.add_argument(
        "--meta",
        action="store_true",
        help="Treat --policy input as delivered via an HTML <meta> tag.",
    )
    p.add_argument(
        "--report-only",
        action="store_true",
        help="Treat --policy input as Content-Security-Policy-Report-Only.",
    )
    p.add_argument(
        "--effective",
        action="store_true",
        help="Print the resolved effective directive table for each policy.",
    )
    p.add_argument(
        "--explain",
        metavar="DIRECTIVE",
        help="Explain the exact W3C CSP3 fallback chain and resolution for one directive.",
    )
    p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    p.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high"),
        default="none",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: none).",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.paths and not args.policy:
        parser.error("Provide at least one file/directory path or --policy string.")

    target_reports: list[TargetReport] = []

    if args.policy:
        extracted = [
            ExtractedPolicy(
                source="<cli>",
                line=idx,
                delivery="meta" if args.meta else "header",
                report_only=args.report_only,
                raw=raw,
            )
            for idx, raw in enumerate(args.policy, start=1)
        ]
        target_reports.append(analyze_target("<cli>", extracted))

    if args.paths:
        input_paths = [Path(p) for p in args.paths]
        missing = [str(p) for p in input_paths if not p.exists()]
        if missing:
            print(f"cspgap: path not found: {', '.join(missing)}", file=sys.stderr)
            return 2
        files = discover_files(input_paths)
        for fpath in files:
            extracted = extract_policies_from_file(fpath)
            if extracted:
                target_reports.append(analyze_target(str(fpath), extracted))

    if args.format == "json":
        payload = {
            "version": __version__,
            "targets": [r.to_dict() for r in target_reports],
        }
        print(json.dumps(payload, indent=2))
    else:
        if not target_reports:
            print("No Content-Security-Policy definitions found.")
        else:
            print(_format_text(target_reports, show_effective=args.effective, explain=args.explain))

    threshold = SEVERITY_ORDER[args.fail_on]
    if threshold > 0:
        for trep in target_reports:
            for finding in trep.all_findings:
                if SEVERITY_ORDER[finding.severity] >= threshold:
                    return 1
    return 0
