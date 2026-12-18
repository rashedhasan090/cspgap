"""W3C Content Security Policy Level 3 specification tables and helpers."""

from __future__ import annotations

import re

# Directives that NEVER fall back to default-src (CSP3 §6).
NO_FALLBACK_DIRECTIVES: tuple[str, ...] = (
    "base-uri",
    "form-action",
    "frame-ancestors",
)

# Exact W3C CSP Level 3 fallback chains (most-specific to least-specific).
FALLBACK_CHAINS: dict[str, tuple[str, ...]] = {
    "default-src": ("default-src",),
    "script-src": ("script-src", "default-src"),
    "script-src-elem": ("script-src-elem", "script-src", "default-src"),
    "script-src-attr": ("script-src-attr", "script-src", "default-src"),
    "style-src": ("style-src", "default-src"),
    "style-src-elem": ("style-src-elem", "style-src", "default-src"),
    "style-src-attr": ("style-src-attr", "style-src", "default-src"),
    "worker-src": ("worker-src", "child-src", "script-src", "default-src"),
    "frame-src": ("frame-src", "child-src", "default-src"),
    "child-src": ("child-src", "default-src"),
    "connect-src": ("connect-src", "default-src"),
    "font-src": ("font-src", "default-src"),
    "img-src": ("img-src", "default-src"),
    "media-src": ("media-src", "default-src"),
    "object-src": ("object-src", "default-src"),
    "manifest-src": ("manifest-src", "default-src"),
    "fenced-frame-src": ("fenced-frame-src",),
    "base-uri": ("base-uri",),
    "form-action": ("form-action",),
    "frame-ancestors": ("frame-ancestors",),
}

# Full set of recognized CSP2/CSP3 directives.
KNOWN_DIRECTIVES: frozenset[str] = frozenset(
    set(FALLBACK_CHAINS.keys())
    | {
        "sandbox",
        "report-uri",
        "report-to",
        "upgrade-insecure-requests",
        "block-all-mixed-content",
        "require-trusted-types-for",
        "trusted-types",
        "navigate-to",
        "prefetch-src",
        "plugin-types",
        "referrer",
        "webrtc",
        "require-sri-for",
    }
)

# Directives that browsers silently ignore when delivered via <meta http-equiv="Content-Security-Policy"> (CSP3 §3.1).
META_IGNORED_DIRECTIVES: frozenset[str] = frozenset(
    {
        "frame-ancestors",
        "report-uri",
        "sandbox",
    }
)

# Keywords that MUST be single-quoted in CSP source lists.
# Unquoted "self" is parsed by browsers as the hostname "self"!
QUOTED_KEYWORDS: frozenset[str] = frozenset(
    {
        "self",
        "none",
        "unsafe-inline",
        "unsafe-eval",
        "strict-dynamic",
        "unsafe-hashes",
        "report-sample",
        "wasm-unsafe-eval",
        "unsafe-allow-redirects",
    }
)

NONCE_RE = re.compile(r"^'nonce-[A-Za-z0-9+/=_-]+'$", re.IGNORECASE)
HASH_RE = re.compile(r"^'sha(?:256|384|512)-[A-Za-z0-9+/=_-]+'$", re.IGNORECASE)

# Well-known CSP bypass hosts when allowed in script-src / script-src-elem:
# JSONP endpoints, open script CDNs, or user-controlled storage/hosting domains.
BYPASS_HOST_PATTERNS: tuple[tuple[str, str], ...] = (
    ("cdn.jsdelivr.net", "Hosts arbitrary npm/GitHub packages usable as CSP script gadgets"),
    ("unpkg.com", "Hosts arbitrary npm packages usable as CSP script gadgets"),
    ("cdnjs.cloudflare.com", "Hosts legacy libraries (e.g., AngularJS) usable for CSP bypass"),
    ("ajax.googleapis.com", "Hosts AngularJS and legacy JSONP/script gadgets"),
    ("googleapis.com", "Includes JSONP endpoints and AngularJS CDN"),
    ("raw.githubusercontent.com", "Serves arbitrary user-uploaded scripts"),
    ("gist.githubusercontent.com", "Serves arbitrary user-uploaded scripts"),
    ("s3.amazonaws.com", "Shared multi-tenant storage bucket domain"),
    ("storage.googleapis.com", "Shared multi-tenant storage bucket domain"),
    ("cloudfront.net", "Wildcard CloudFront allows attacker-controlled distributions"),
    ("appspot.com", "Wildcard App Engine allows attacker-controlled apps"),
    ("firebaseapp.com", "Wildcard Firebase hosting allows attacker-controlled apps"),
    ("azureedge.net", "Wildcard Azure CDN allows attacker-controlled endpoints"),
    ("vercel.app", "Wildcard Vercel allows attacker-controlled deployments"),
    ("netlify.app", "Wildcard Netlify allows attacker-controlled deployments"),
    ("pastebin.com", "Serves arbitrary user-uploaded text/scripts"),
)

OPEN_SCHEMES: frozenset[str] = frozenset({"data:", "blob:", "http:", "https:", "filesystem:", "*"})


def is_nonce_or_hash(token: str) -> bool:
    return bool(NONCE_RE.match(token) or HASH_RE.match(token))


def extract_hostname(source: str) -> str | None:
    """Return lowercased hostname from a CSP host-source expression, or None if not a host."""
    s = source.strip().lower()
    if not s or s.startswith("'") or s == "*" or s.endswith(":"):
        return None
    # Strip scheme if present (e.g., https://cdn.example.com/path)
    if "://" in s:
        s = s.split("://", 1)[1]
    # Strip path
    s = s.split("/", 1)[0]
    # Strip port
    if ":" in s:
        s = s.split(":", 1)[0]
    return s or None


def match_bypass_host(source: str) -> tuple[str, str] | None:
    """Return (matched_domain, reason) if a CSP host-source matches a known script bypass host."""
    host = extract_hostname(source)
    if not host:
        return None
    clean = host[2:] if host.startswith("*.") else host
    for domain, reason in BYPASS_HOST_PATTERNS:
        if clean == domain or clean.endswith("." + domain):
            return domain, reason
        # Wildcard like *.googleapis.com or *.amazonaws.com covering domain
        if host.startswith("*.") and (domain == clean or domain.endswith("." + clean)):
            return domain, reason
    return None
