# cspgap

An offline, zero-dependency Python CLI that replays **W3C Content Security Policy Level 3** directive fallback chains, delivery-mechanism restrictions, and subtle parser traps across config files, HTML `<meta>` tags, and raw HTTP headers.

## What's novel

Most CSP linters grep for `'unsafe-inline'` or `'unsafe-eval'`. Real CSP bugs happen in the gap between what a policy *looks* like it says and what browsers actually enforce under W3C CSP3:

- **Non-fallback gaps (`base-uri`, `form-action`, `frame-ancestors`)**: Setting `default-src 'self'` does **not** restrict `base-uri`, `form-action`, or `frame-ancestors`. `cspgap` resolves the full CSP3 fallback graph (`worker-src -> child-src -> script-src -> default-src`, `script-src-elem -> script-src -> default-src`, etc.) and flags directives left silently unrestricted.
- **Unquoted keywords**: Writing `default-src self` instead of `default-src 'self'` is valid syntax—browsers treat unquoted `self` as the literal hostname `https://self`.
- **Silent duplicate directives**: Per CSP3 §2.2.1, when a directive appears twice in one header (common when reverse proxies or templates append rules), browsers silently ignore the second occurrence.
- **Comma-split headers**: A stray comma between sources (`script-src 'self', https://cdn.example.com`) splits the header into two intersected policies under RFC 9110, turning the second source into an unknown directive.
- **`<meta>` delivery traps**: `frame-ancestors`, `report-uri`, and `sandbox` are silently ignored by browsers when delivered via `<meta http-equiv="Content-Security-Policy">`.
- **`'strict-dynamic'` & nonce interactions**: Detects `'strict-dynamic'` without a nonce/hash (which blocks *all* scripts, including `'self'`), host allowlists silently ignored by `'strict-dynamic'`, and `'unsafe-inline'` neutralized by nonces/hashes.
- **Known script bypass hosts**: Flags JSONP / user-content / open CDN hosts (`cdn.jsdelivr.net`, `unpkg.com`, `cdnjs.cloudflare.com`, `*.googleapis.com`, `raw.githubusercontent.com`, `*.s3.amazonaws.com`, etc.) when active in `script-src` or `script-src-elem`.
- **Multi-header intersection conflicts**: Detects multiple enforcing `Content-Security-Policy` headers on the same target with disjoint source lists (which block all loads).

Supports raw `--policy` strings, **HTML** (`<meta http-equiv="Content-Security-Policy">`), **nginx** (`add_header`), **Vercel** (`vercel.json`), **Netlify / Cloudflare Pages** (`_headers`), and HTTP header dumps (`.headers`, `.http`, `.csp`).

## Install

Requires Python 3.9+ (uses only the Python standard library).

```bash
git clone https://github.com/rashedhasan090/cspgap.git
cd cspgap
pip install -e .
```

Or run directly without installing:

```bash
python3 -m cspgap --help
```

## Usage

```bash
# Audit an inline CSP string and show resolved fallback table
cspgap --policy "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net" --effective

# Explain the exact W3C CSP3 fallback chain for one directive
cspgap --policy "default-src 'self'" --explain base-uri

# Audit a <meta> CSP tag
cspgap --policy "default-src 'self'; frame-ancestors 'none'" --meta

# Scan a directory of configs/HTML and fail CI on high-severity gaps
cspgap examples/ --fail-on high

# Machine-readable JSON output
cspgap examples/ --format json
```

## Example output

```text
$ cspgap examples/nginx.conf --effective --explain base-uri
=== examples/nginx.conf (1 policy/policies) ===
  Policy #1 (line 10, header, enforce):
    explain base-uri: UNRESTRICTED (chain: base-uri)
    Effective directives:
      default-src        self
      script-src         'self' https://cdn.jsdelivr.net
      script-src-elem    'self' https://cdn.jsdelivr.net  <- script-src
      script-src-attr    'self' https://cdn.jsdelivr.net  <- script-src
      object-src         'none'
      style-src          self  <- default-src
      connect-src        self  <- default-src
      worker-src         'self' https://cdn.jsdelivr.net  <- script-src
      frame-src          self  <- default-src
      base-uri           UNRESTRICTED (no fallback)
      form-action        UNRESTRICTED (no fallback)
      frame-ancestors    UNRESTRICTED (no fallback)
    [HIGH  ] duplicate-directive (script-src): Directive 'script-src' appears more than once; browsers silently ignore the duplicate ('none').
             hint: Merge all intended sources into the first occurrence of the directive.
    [HIGH  ] unquoted-keyword (default-src): Keyword 'self' in 'default-src' is missing single quotes; browsers treat it as a literal hostname 'self'!
             hint: Quote it as 'self'.
    [HIGH  ] no-fallback-gap (base-uri): 'base-uri' is unrestricted because it does NOT fall back to 'default-src' (W3C CSP3 §6).
             hint: Add base-uri 'none' or base-uri 'self' to block <base href> injection.
    [MEDIUM] no-fallback-gap (form-action): 'form-action' is unrestricted because it does NOT fall back to 'default-src' (W3C CSP3 §6).
             hint: Add form-action 'self' (or explicit targets) to prevent form exfiltration.
    [MEDIUM] no-fallback-gap (frame-ancestors): 'frame-ancestors' is unrestricted because it does NOT fall back to 'default-src' (W3C CSP3 §6).
             hint: Add frame-ancestors 'none' or 'self' to prevent clickjacking.
    [HIGH  ] bypass-host-in-script (script-src): 'script-src' allowlists 'https://cdn.jsdelivr.net' (matches cdn.jsdelivr.net): Hosts arbitrary npm/GitHub packages usable as CSP script gadgets.
             hint: Avoid allowlisting shared CDNs/JSONP hosts in script-src; use 'strict-dynamic' with nonces or self-host.
```

## Rules

| Rule | Severity | What it catches |
|---|---|---|
| `unquoted-keyword` | `high` | Unquoted `self`, `none`, `unsafe-inline`, `strict-dynamic`, etc. |
| `duplicate-directive` | `high` | Repeated directive in one policy (2nd+ silently ignored by browsers) |
| `comma-splits-policy` | `high` | Stray comma splitting a header into multiple intersected policies |
| `meta-ignored-directive` | `high` | `frame-ancestors`, `report-uri`, or `sandbox` inside an HTML `<meta>` tag |
| `no-fallback-gap` | `high` / `medium` | `base-uri`, `form-action`, or `frame-ancestors` omitted (no `default-src` fallback) |
| `missing-object-src` | `high` / `medium` | `object-src` unrestricted or not set to `'none'` |
| `script-unrestricted` | `high` | Neither `script-src` nor `default-src` is set |
| `script-unsafe-source` | `high` | Effective `'unsafe-inline'`, `'unsafe-eval'`, `*`, `data:`, `blob:`, `http:`, `https:` in script/worker directives |
| `bypass-host-in-script` | `high` | Known JSONP/CDN/user-content bypass host in active `script-src` / `script-src-elem` |
| `strict-dynamic-blocks-all` | `high` | `'strict-dynamic'` without a nonce or hash (blocks every script) |
| `elem-attr-loosens-script` | `high` | `script-src-elem` or `script-src-attr` looser than `script-src` |
| `unknown-directive` | `medium` | Misspelled or unrecognized directive (with fuzzy suggestion) |
| `none-combined-with-sources` | `medium` | `'none'` paired with other sources in the same directive |
| `multi-header-conflict` | `medium` | Multiple enforcing CSP headers with disjoint sources on the same directive |
| `strict-dynamic-ignores-hosts` | `low` | `'self'` or host allowlists silently ignored under `'strict-dynamic'` |
| `nonce-neutralizes-unsafe-inline` | `low` | `'unsafe-inline'` ignored by CSP2+ browsers because a nonce/hash is present |
| `report-only-unenforced` | `low` | Only `Content-Security-Policy-Report-Only` is present |

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
