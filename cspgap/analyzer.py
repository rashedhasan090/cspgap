"""Semantic W3C CSP Level 3 analyzer: fallback resolution, traps, and multi-policy intersection."""

from __future__ import annotations

from dataclasses import dataclass, field
import difflib
from typing import Any

from .parser import ExtractedPolicy, ParsedPolicy, parse_csp, split_header_policies
from .spec import (
    FALLBACK_CHAINS,
    KNOWN_DIRECTIVES,
    META_IGNORED_DIRECTIVES,
    NO_FALLBACK_DIRECTIVES,
    OPEN_SCHEMES,
    QUOTED_KEYWORDS,
    is_nonce_or_hash,
    match_bypass_host,
)

SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Finding:
    rule: str
    severity: str  # "high", "medium", "low"
    directive: str
    message: str
    hint: str = ""
    source: str = ""
    line: int = 0
    context: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "rule": self.rule,
            "severity": self.severity,
            "directive": self.directive,
            "message": self.message,
        }
        if self.hint:
            d["hint"] = self.hint
        if self.source:
            d["source"] = self.source
        if self.line:
            d["line"] = self.line
        if self.context:
            d["context"] = self.context
        return d


@dataclass
class EffectiveDirective:
    directive: str
    resolved_from: str | None  # None means unrestricted (no directive in chain was set)
    sources: list[str]
    chain: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "directive": self.directive,
            "resolved_from": self.resolved_from,
            "sources": list(self.sources),
            "chain": list(self.chain),
        }


@dataclass
class PolicyReport:
    extracted: ExtractedPolicy
    parsed_policies: list[ParsedPolicy]
    effective: dict[str, EffectiveDirective]
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.extracted.source,
            "line": self.extracted.line,
            "delivery": self.extracted.delivery,
            "report_only": self.extracted.report_only,
            "context": self.extracted.context,
            "raw": self.extracted.raw,
            "effective": {k: v.to_dict() for k, v in self.effective.items()},
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class TargetReport:
    """Aggregated report for a single target (e.g., one file/route or CLI invocation)."""

    target: str
    policies: list[PolicyReport]
    cross_findings: list[Finding] = field(default_factory=list)

    @property
    def all_findings(self) -> list[Finding]:
        out: list[Finding] = []
        for p in self.policies:
            out.extend(p.findings)
        out.extend(self.cross_findings)
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "policies": [p.to_dict() for p in self.policies],
            "cross_findings": [f.to_dict() for f in self.cross_findings],
        }


def resolve_effective(parsed: ParsedPolicy, delivery: str) -> dict[str, EffectiveDirective]:
    """Compute effective sources for every tracked directive under CSP3 fallback rules."""
    active: dict[str, list[str]] = {}
    for name, vals in parsed.directives.items():
        if delivery == "meta" and name in META_IGNORED_DIRECTIVES:
            continue
        active[name] = vals

    effective: dict[str, EffectiveDirective] = {}
    for directive, chain in FALLBACK_CHAINS.items():
        resolved_from: str | None = None
        sources: list[str] = []
        for candidate in chain:
            if candidate in active:
                resolved_from = candidate
                sources = list(active[candidate])
                break
        effective[directive] = EffectiveDirective(
            directive=directive,
            resolved_from=resolved_from,
            sources=sources,
            chain=chain,
        )
    return effective


def _lower_set(sources: list[str]) -> set[str]:
    return {s.lower() for s in sources}


def _has_nonce_or_hash(sources: list[str]) -> bool:
    return any(is_nonce_or_hash(s) for s in sources)


def _analyze_single_parsed(
    parsed: ParsedPolicy,
    extracted: ExtractedPolicy,
    effective: dict[str, EffectiveDirective],
) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule: str, severity: str, directive: str, message: str, hint: str = "") -> None:
        findings.append(
            Finding(
                rule=rule,
                severity=severity,
                directive=directive,
                message=message,
                hint=hint,
                source=extracted.source,
                line=extracted.line,
                context=extracted.context,
            )
        )

    # 1. Duplicate directives in same policy (2nd+ silently ignored by browsers)
    for dup_name, dup_vals in parsed.duplicates:
        add(
            "duplicate-directive",
            "high",
            dup_name,
            f"Directive '{dup_name}' appears more than once; browsers silently ignore the duplicate ({' '.join(dup_vals) or '<empty>'}).",
            "Merge all intended sources into the first occurrence of the directive.",
        )

    # 2. <meta>-ignored directives
    if extracted.delivery == "meta":
        for name in parsed.directive_order:
            if name in META_IGNORED_DIRECTIVES:
                add(
                    "meta-ignored-directive",
                    "high",
                    name,
                    f"Directive '{name}' is silently ignored by browsers inside an HTML <meta> CSP tag.",
                    f"Deliver '{name}' via an HTTP Content-Security-Policy response header instead.",
                )

    # 3. Unknown / misspelled directives
    for name in parsed.directive_order:
        if name not in KNOWN_DIRECTIVES:
            close = difflib.get_close_matches(name, sorted(KNOWN_DIRECTIVES), n=1, cutoff=0.65)
            hint = f"Did you mean '{close[0]}'?" if close else "Check spelling against the W3C CSP Level 3 directive list."
            add(
                "unknown-directive",
                "medium",
                name,
                f"Unrecognized CSP directive '{name}' will be silently ignored by browsers.",
                hint,
            )

    # 4. Unquoted keywords (e.g., self instead of 'self') and 'none' mixed with other sources
    for name in parsed.directive_order:
        vals = parsed.directives[name]
        lower_vals = _lower_set(vals)
        for tok in vals:
            low = tok.lower()
            if low in QUOTED_KEYWORDS:
                add(
                    "unquoted-keyword",
                    "high",
                    name,
                    f"Keyword '{tok}' in '{name}' is missing single quotes; browsers treat it as a literal hostname '{tok}'!",
                    f"Quote it as '{low}'.",
                )
        if "'none'" in lower_vals and len(vals) > 1:
            add(
                "none-combined-with-sources",
                "medium",
                name,
                f"Directive '{name}' combines 'none' with other sources ({' '.join(vals)}); 'none' is ignored when other sources are present.",
                "Use either 'none' alone or remove 'none'.",
            )

    # 5. Non-fallback directives left unrestricted while default-src is set
    has_default = "default-src" in parsed.directives
    for nf in NO_FALLBACK_DIRECTIVES:
        if nf == "frame-ancestors" and extracted.delivery == "meta":
            # Cannot be enforced via <meta>; already handled if present, don't nag to add it to <meta>
            continue
        if effective[nf].resolved_from is None:
            sev = "high" if nf == "base-uri" else "medium"
            if has_default:
                msg = (
                    f"'{nf}' is unrestricted because it does NOT fall back to 'default-src' "
                    "(W3C CSP3 §6)."
                )
            else:
                msg = f"'{nf}' is omitted and unrestricted."
            hints = {
                "base-uri": "Add base-uri 'none' or base-uri 'self' to block <base href> injection.",
                "form-action": "Add form-action 'self' (or explicit targets) to prevent form exfiltration.",
                "frame-ancestors": "Add frame-ancestors 'none' or 'self' to prevent clickjacking.",
            }
            add("no-fallback-gap", sev, nf, msg, hints[nf])

    # 6. object-src missing / not 'none'
    obj_eff = effective["object-src"]
    obj_lower = _lower_set(obj_eff.sources)
    if obj_eff.resolved_from is None:
        add(
            "missing-object-src",
            "high",
            "object-src",
            "'object-src' is completely unrestricted (neither 'object-src' nor 'default-src' is set).",
            "Add object-src 'none' to block <object>/<embed> plugin execution.",
        )
    elif obj_lower != {"'none'"}:
        via = f" (inherited from {obj_eff.resolved_from})" if obj_eff.resolved_from != "object-src" else ""
        add(
            "missing-object-src",
            "medium",
            "object-src",
            f"'object-src' resolves to {' '.join(obj_eff.sources)}{via} instead of 'none'.",
            "Set object-src 'none' unless legacy plugins are explicitly required.",
        )

    # 7. Executable script directives: script-src, script-src-elem, script-src-attr, worker-src
    script_directives = ("script-src", "script-src-elem", "script-src-attr", "worker-src")
    reported_inherited: set[tuple[str, str]] = set()  # avoid duplicating identical findings inherited from same parent

    for sd in script_directives:
        eff = effective[sd]
        if eff.resolved_from is None:
            if sd == "script-src":
                add(
                    "script-unrestricted",
                    "high",
                    sd,
                    "'script-src' is unrestricted (neither 'script-src' nor 'default-src' is set).",
                    "Define script-src with nonces/hashes or a strict allowlist.",
                )
            continue

        # Only evaluate once per unique resolved_from source directive unless it's explicitly defined
        owner = eff.resolved_from
        vals = eff.sources
        lows = _lower_set(vals)
        has_nh = _has_nonce_or_hash(vals)
        has_sd = "'strict-dynamic'" in lows
        has_unsafe_inline = "'unsafe-inline'" in lows

        if (owner, "strict-dynamic") not in reported_inherited and has_sd:
            reported_inherited.add((owner, "strict-dynamic"))
            if not has_nh:
                add(
                    "strict-dynamic-blocks-all",
                    "high",
                    owner,
                    f"'{owner}' uses 'strict-dynamic' without any 'nonce-...' or 'sha256-...' hash; browsers will block ALL scripts (including 'self' and allowlisted hosts).",
                    "Pair 'strict-dynamic' with a per-request 'nonce-...' or script hash.",
                )
            else:
                ignored_tokens = [
                    t for t in vals
                    if t.lower() == "'self'" or (not t.startswith("'") and not t.endswith(":"))
                ]
                if ignored_tokens:
                    add(
                        "strict-dynamic-ignores-hosts",
                        "low",
                        owner,
                        f"'{owner}' includes 'strict-dynamic' alongside {', '.join(ignored_tokens)}; CSP3 browsers ignore 'self' and host allowlists when 'strict-dynamic' is active.",
                        "Keep host allowlists only if intentional for legacy CSP1/CSP2 browsers; otherwise remove them to avoid misleading reviewers.",
                    )

        if (owner, "unsafe-inline") not in reported_inherited and has_unsafe_inline:
            reported_inherited.add((owner, "unsafe-inline"))
            if has_nh or has_sd:
                add(
                    "nonce-neutralizes-unsafe-inline",
                    "low",
                    owner,
                    f"'{owner}' contains 'unsafe-inline' alongside a nonce/hash/'strict-dynamic'; CSP2+ browsers ignore 'unsafe-inline'.",
                    "Remove 'unsafe-inline' unless you explicitly need fallback for pre-CSP2 browsers.",
                )
            else:
                add(
                    "script-unsafe-source",
                    "high",
                    owner,
                    f"'{owner}' allows 'unsafe-inline' without a nonce or hash, permitting arbitrary inline XSS.",
                    "Replace 'unsafe-inline' with per-request nonces or script hashes.",
                )

        if (owner, "unsafe-eval") not in reported_inherited and "'unsafe-eval'" in lows:
            reported_inherited.add((owner, "unsafe-eval"))
            add(
                "script-unsafe-source",
                "high",
                owner,
                f"'{owner}' allows 'unsafe-eval', enabling string-to-code execution via eval()/Function().",
                "Remove 'unsafe-eval' and refactor dynamic code execution.",
            )

        if (owner, "open-schemes") not in reported_inherited:
            bad_schemes = [t for t in vals if t.lower() in OPEN_SCHEMES]
            if bad_schemes and not has_sd:
                reported_inherited.add((owner, "open-schemes"))
                add(
                    "script-unsafe-source",
                    "high",
                    owner,
                    f"'{owner}' allows overly broad scheme/wildcard source(s): {', '.join(bad_schemes)}.",
                    "Restrict script sources to explicit trusted origins or nonces/hashes.",
                )

        # Known bypass hosts (only active when 'strict-dynamic' is NOT ignoring host allowlists)
        if sd in ("script-src", "script-src-elem") and (owner, "bypass-hosts") not in reported_inherited and not has_sd:
            reported_inherited.add((owner, "bypass-hosts"))
            for tok in vals:
                hit = match_bypass_host(tok)
                if hit:
                    domain, reason = hit
                    add(
                        "bypass-host-in-script",
                        "high",
                        owner,
                        f"'{owner}' allowlists '{tok}' (matches {domain}): {reason}.",
                        "Avoid allowlisting shared CDNs/JSONP hosts in script-src; use 'strict-dynamic' with nonces or self-host.",
                    )

    # 8. script-src-elem / script-src-attr loosening script-src
    if "script-src" in parsed.directives:
        base_lows = _lower_set(parsed.directives["script-src"])
        base_has_inline = "'unsafe-inline'" in base_lows and not _has_nonce_or_hash(parsed.directives["script-src"])
        for sub in ("script-src-elem", "script-src-attr"):
            if sub in parsed.directives:
                sub_vals = parsed.directives[sub]
                sub_lows = _lower_set(sub_vals)
                sub_has_inline = "'unsafe-inline'" in sub_lows and not _has_nonce_or_hash(sub_vals)
                loosened: list[str] = []
                if sub_has_inline and not base_has_inline:
                    loosened.append("'unsafe-inline'")
                for s in ("*", "data:", "http:", "https:"):
                    if s in sub_lows and s not in base_lows:
                        loosened.append(s)
                if loosened:
                    add(
                        "elem-attr-loosens-script",
                        "high",
                        sub,
                        f"'{sub}' overrides 'script-src' with looser source(s): {', '.join(loosened)}.",
                        f"Tighten '{sub}' so it does not punch a hole in 'script-src'.",
                    )

    return findings


def analyze_policy(extracted: ExtractedPolicy) -> PolicyReport:
    """Parse and analyze a single ExtractedPolicy (handling comma-split multi-policies)."""
    parts = split_header_policies(extracted.raw) if extracted.delivery == "header" else [extracted.raw]
    parsed_list = [parse_csp(p) for p in parts] if parts else [parse_csp("")]
    findings: list[Finding] = []

    if len(parsed_list) > 1:
        findings.append(
            Finding(
                rule="comma-splits-policy",
                severity="high",
                directive="(header)",
                message=(
                    f"Header contains {len(parsed_list)} comma-separated policies; browsers enforce their "
                    "intersection, and a stray comma between sources creates a separate broken policy."
                ),
                hint="Separate sources with spaces (not commas) and directives with semicolons.",
                source=extracted.source,
                line=extracted.line,
                context=extracted.context,
            )
        )

    # Effective directives for the first (or primary) policy; if multiple, report first and check each
    primary_eff = resolve_effective(parsed_list[0], extracted.delivery)
    for idx, parsed in enumerate(parsed_list):
        eff = primary_eff if idx == 0 else resolve_effective(parsed, extracted.delivery)
        findings.extend(_analyze_single_parsed(parsed, extracted, eff))

    return PolicyReport(
        extracted=extracted,
        parsed_policies=parsed_list,
        effective=primary_eff,
        findings=findings,
    )


def analyze_target(target: str, extracted_list: list[ExtractedPolicy]) -> TargetReport:
    """Analyze all policies extracted from a single target/route, including cross-header interactions."""
    reports = [analyze_policy(e) for e in extracted_list]
    cross_findings: list[Finding] = []

    # Group by route/context to detect report-only-only and multi-header intersection traps
    by_context: dict[str, list[PolicyReport]] = {}
    for rep in reports:
        by_context.setdefault(rep.extracted.context, []).append(rep)

    for ctx, group in by_context.items():
        enforcing = [r for r in group if not r.extracted.report_only]
        report_only = [r for r in group if r.extracted.report_only]

        if report_only and not enforcing:
            first = report_only[0].extracted
            cross_findings.append(
                Finding(
                    rule="report-only-unenforced",
                    severity="low",
                    directive="(header)",
                    message="Only Content-Security-Policy-Report-Only is set; no enforcing CSP protects this target.",
                    hint="Promote to Content-Security-Policy once violation reports are clean.",
                    source=first.source,
                    line=first.line,
                    context=ctx,
                )
            )

        if len(enforcing) > 1:
            # Check for conflicting directives across multiple enforcing headers (intersection semantics)
            for directive in ("script-src", "default-src", "connect-src", "frame-ancestors"):
                sets: list[set[str]] = []
                for rep in enforcing:
                    eff = rep.effective.get(directive)
                    if eff and eff.resolved_from is not None:
                        sets.append(_lower_set(eff.sources))
                if len(sets) >= 2:
                    inter = set.intersection(*sets)
                    if not inter:
                        first = enforcing[0].extracted
                        cross_findings.append(
                            Finding(
                                rule="multi-header-conflict",
                                severity="medium",
                                directive=directive,
                                message=(
                                    f"Multiple enforcing CSP headers define disjoint sources for '{directive}'; "
                                    "browser intersection semantics will block ALL matching loads."
                                ),
                                hint="Consolidate into a single Content-Security-Policy header or ensure overlapping sources.",
                                source=first.source,
                                line=first.line,
                                context=ctx,
                            )
                        )

    return TargetReport(target=target, policies=reports, cross_findings=cross_findings)
