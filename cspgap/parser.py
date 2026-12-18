"""Extract and parse Content-Security-Policy definitions from configs, HTML, and headers."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import json
from pathlib import Path
import re


@dataclass
class ExtractedPolicy:
    """A single CSP policy string extracted from a source file or CLI flag."""

    source: str
    line: int
    delivery: str  # "header" or "meta"
    report_only: bool
    raw: str
    context: str = ""  # e.g. route pattern in vercel.json or _headers


@dataclass
class ParsedPolicy:
    """Structured result of parsing one CSP policy string per W3C CSP3 §2.2."""

    raw: str
    directives: dict[str, list[str]] = field(default_factory=dict)
    directive_order: list[str] = field(default_factory=list)
    duplicates: list[tuple[str, list[str]]] = field(default_factory=list)


def split_header_policies(raw: str) -> list[str]:
    """Split a CSP header value on unquoted commas per RFC 9110 / CSP3 §2.2."""
    parts = [p.strip() for p in raw.split(",")]
    return [p for p in parts if p]


def parse_csp(raw: str) -> ParsedPolicy:
    """Parse one CSP policy string according to W3C CSP3 §2.2.1.

    Per spec, directive names are ASCII-case-insensitive, and if a directive
    appears more than once in the same policy, browsers silently ignore all
    subsequent occurrences.
    """
    directives: dict[str, list[str]] = {}
    directive_order: list[str] = []
    duplicates: list[tuple[str, list[str]]] = []

    for segment in raw.split(";"):
        stripped = segment.strip()
        if not stripped:
            continue
        tokens = stripped.split()
        name = tokens[0].lower()
        values = tokens[1:]
        if name in directives:
            duplicates.append((name, values))
            continue
        directives[name] = values
        directive_order.append(name)

    return ParsedPolicy(
        raw=raw,
        directives=directives,
        directive_order=directive_order,
        duplicates=duplicates,
    )


class _MetaCSPParser(HTMLParser):
    def __init__(self, source: str) -> None:
        super().__init__(convert_charrefs=True)
        self.source = source
        self.policies: list[ExtractedPolicy] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        http_equiv = attr_map.get("http-equiv", "").strip().lower()
        if http_equiv not in ("content-security-policy", "content-security-policy-report-only"):
            return
        content = attr_map.get("content", "").strip()
        if not content:
            return
        line, _ = self.getpos()
        self.policies.append(
            ExtractedPolicy(
                source=self.source,
                line=line,
                delivery="meta",
                report_only=(http_equiv == "content-security-policy-report-only"),
                raw=content,
            )
        )


def _extract_html(path: Path, text: str) -> list[ExtractedPolicy]:
    parser = _MetaCSPParser(str(path))
    parser.feed(text)
    parser.close()
    return parser.policies


def _extract_vercel_json(path: Path, text: str) -> list[ExtractedPolicy]:
    policies: list[ExtractedPolicy] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return policies
    headers_blocks = data.get("headers")
    if not isinstance(headers_blocks, list):
        return policies
    for block in headers_blocks:
        if not isinstance(block, dict):
            continue
        route = str(block.get("source", ""))
        hdrs = block.get("headers")
        if not isinstance(hdrs, list):
            continue
        for hdr in hdrs:
            if not isinstance(hdr, dict):
                continue
            key = str(hdr.get("key", "")).strip().lower()
            val = str(hdr.get("value", "")).strip()
            if key in ("content-security-policy", "content-security-policy-report-only") and val:
                policies.append(
                    ExtractedPolicy(
                        source=str(path),
                        line=1,
                        delivery="header",
                        report_only=(key == "content-security-policy-report-only"),
                        raw=val,
                        context=route,
                    )
                )
    return policies


_NGINX_START_RE = re.compile(
    r"add_header\s+[\"']?(Content-Security-Policy(?:-Report-Only)?)[\"']?\s+",
    re.IGNORECASE,
)


def _scan_nginx_statement(text: str, start: int) -> tuple[str, int]:
    """Scan from start to the terminating unquoted ';' of an nginx add_header directive."""
    i = start
    n = len(text)
    in_quote: str | None = None
    chunks: list[str] = []
    cur: list[str] = []
    saw_quoted = False

    while i < n:
        ch = text[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote:
                chunks.append("".join(cur))
                cur = []
                in_quote = None
                i += 1
                continue
            cur.append(ch)
            i += 1
        else:
            if ch in ('"', "'"):
                in_quote = ch
                saw_quoted = True
                i += 1
                continue
            if ch == ";":
                if not saw_quoted:
                    raw = text[start:i].strip()
                    if raw.lower().endswith(" always"):
                        raw = raw[:-7].strip()
                    return raw, i + 1
                return " ".join(c.strip() for c in chunks if c.strip()), i + 1
            i += 1
    return "".join(chunks).strip(), n


def _extract_nginx(path: Path, text: str) -> list[ExtractedPolicy]:
    policies: list[ExtractedPolicy] = []
    cleaned_lines = [
        "" if line.lstrip().startswith("#") else line for line in text.splitlines()
    ]
    cleaned = "\n".join(cleaned_lines)
    pos = 0
    while True:
        match = _NGINX_START_RE.search(cleaned, pos)
        if not match:
            break
        header_name = match.group(1).lower()
        line_no = cleaned[: match.start()].count("\n") + 1
        value, end_pos = _scan_nginx_statement(cleaned, match.end())
        pos = max(end_pos, match.end() + 1)
        if not value:
            continue
        policies.append(
            ExtractedPolicy(
                source=str(path),
                line=line_no,
                delivery="header",
                report_only=(header_name == "content-security-policy-report-only"),
                raw=value,
            )
        )
    return policies


_HTTP_HEADER_RE = re.compile(
    r"^\s*(Content-Security-Policy(?:-Report-Only)?)\s*:\s*(.+?)\s*$",
    re.IGNORECASE,
)


def _extract_headers_file(path: Path, text: str) -> list[ExtractedPolicy]:
    """Extract CSP from HTTP header dumps or Netlify/Cloudflare _headers files."""
    policies: list[ExtractedPolicy] = []
    current_route = ""
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _HTTP_HEADER_RE.match(line)
        if m:
            hdr = m.group(1).lower()
            val = m.group(2).strip()
            policies.append(
                ExtractedPolicy(
                    source=str(path),
                    line=idx,
                    delivery="header",
                    report_only=(hdr == "content-security-policy-report-only"),
                    raw=val,
                    context=current_route,
                )
            )
        elif not line[0].isspace() and ":" not in stripped and stripped.startswith("/"):
            current_route = stripped
    return policies


SUPPORTED_FILENAMES = frozenset({"_headers", "vercel.json", "nginx.conf"})
SUPPORTED_SUFFIXES = frozenset({".html", ".htm", ".conf", ".headers", ".http", ".csp"})


def extract_policies_from_file(path: Path) -> list[ExtractedPolicy]:
    """Detect format by filename/extension and extract all CSP policies."""
    text = path.read_text(encoding="utf-8", errors="replace")
    name = path.name.lower()
    suffix = path.suffix.lower()

    if suffix in (".html", ".htm"):
        return _extract_html(path, text)
    if name == "vercel.json":
        return _extract_vercel_json(path, text)
    if name == "nginx.conf" or suffix == ".conf":
        found = _extract_nginx(path, text)
        if found:
            return found
        return _extract_headers_file(path, text)
    if name == "_headers" or suffix in (".headers", ".http"):
        return _extract_headers_file(path, text)
    if suffix == ".csp":
        policies: list[ExtractedPolicy] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            m = _HTTP_HEADER_RE.match(s)
            if m:
                policies.append(
                    ExtractedPolicy(
                        source=str(path),
                        line=idx,
                        delivery="header",
                        report_only=(m.group(1).lower() == "content-security-policy-report-only"),
                        raw=m.group(2).strip(),
                    )
                )
            else:
                policies.append(
                    ExtractedPolicy(
                        source=str(path),
                        line=idx,
                        delivery="header",
                        report_only=False,
                        raw=s,
                    )
                )
        return policies

    # Fallback: try HTTP header lines, then nginx, then HTML meta
    found = _extract_headers_file(path, text)
    if found:
        return found
    found = _extract_nginx(path, text)
    if found:
        return found
    if "<meta" in text.lower():
        return _extract_html(path, text)
    return []


def discover_files(paths: list[Path]) -> list[Path]:
    """Expand directories into supported files while keeping explicit file paths."""
    result: list[Path] = []
    for p in paths:
        if p.is_file():
            result.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if not child.is_file():
                    continue
                if any(part.startswith(".") and part not in (".", "..") for part in child.parts):
                    continue
                if child.name.lower() in SUPPORTED_FILENAMES or child.suffix.lower() in SUPPORTED_SUFFIXES:
                    result.append(child)
    return result
