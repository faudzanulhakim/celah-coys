# CELAH

**Find the CVE cracks in your public domain, evidence included.**

CELAH is an open-source, no-login web app that scans a public domain,
fingerprints the exposed technologies and versions, and shows the
matching CVEs together with the version evidence. Anyone can use a
public instance or self-host one in minutes.

The UI is bilingual (Indonesian/English): it defaults to your browser
language, and the ID | EN toggle in the header switches it manually.
Your choice is stored in your browser's localStorage.

## Language architecture

The server is language-neutral: it never decides which language you
read. Human-readable text in a scan result — notes, evidence
descriptions, and status explanations — is sent bilingually as
`{ "id": "...", "en": "..." }` pairs, and the ID | EN toggle in the UI
picks which side to render. Switching language re-renders the same
report instantly; no rescan is needed.

Machine-readable values are always English enum codes, identical in
both UI languages and stable for API/CLI consumers:

| Field | Values |
| --- | --- |
| `verdict` | `danger`, `possible`, `safe`, `unverified` |
| `confidence` (per finding) | `confirmed`, `possible` |
| `versionConfidence` (per component) | `strong`, `medium`, `unknown` |
| `method` (SPA detection) | `bundle-analysis`, `headless-render` |

Reports stored by older versions remain readable: the client
normalizes legacy report shapes on open, so an old shared link or a
history entry from before this scheme still renders in either
language.

## Features

- **No-login scan** — enter a public domain, one Scan button, four
  inspection stages with visible progress.
- **Broad fingerprinting** — 300+ detection patterns for frameworks,
  libraries, CMSs (including WordPress plugins/themes), runtimes,
  servers, and build tools, from checkable evidence only: versioned
  file names, file banners, generator meta, distinctive HTML markers,
  asset paths, distinctive headers/cookies.
- **Headless render + JS bundle analysis** — with `CELAH_RENDER=1`
  (default in the GHCR image, which ships system Chromium) the homepage
  is really rendered by headless Chromium with CELAH's honest user
  agent: every browser request is intercepted and anti-SSRF validated,
  downloads are denied, there are no clicks or form submits, and
  framework markers/versions are read from the rendered DOM. If render
  is off or fails, SPA detection falls back to JS bundle analysis and
  the report labels the method honestly. Chromium makes the image
  significantly larger (hundreds of MB); set `CELAH_RENDER=0` to skip
  rendering.
- **Subdomain surface from the CT log** — subdomain names come only
  from public certificates in the crt.sh Certificate Transparency log
  (cached 24 hours, no guessing or enumeration); the top 40 get a
  light surface check, with interesting ones (live, versioned stack,
  public admin/login titles) flagged first. A crt.sh failure never fails the main report,
  and subdomain CVEs are only proven by a full scan per subdomain.
- **CVE matching** — OSV/GHSA for npm packages (GHSA aliases shown
  explicitly), WPVulnerability advisories for WordPress/PHP/nginx/Apache,
  and NVD via a hand-curated CPE map for non-ecosystem components
  (nginx, Apache httpd, PHP, OpenSSL, Node.js, IIS, LiteSpeed, Tomcat,
  WordPress core), deduplicated across sources with the sources listed
  per finding, enriched with CISA KEV active-exploitation status and
  FIRST EPSS exploitation probability. NVD responses are cached 24
  hours in SQLite; `NVD_API_KEY` is optional.
- **Honest confidence labels** — Confirmed affected, Likely affected,
  Unverified, Not affected, End-of-life. A server banner never becomes
  a confirmed CVE (distro backports), and a component without version
  evidence is claimed neither vulnerable nor safe.
- **Detailed report** — verdict, a crack branch per finding scaled by
  CVSS/EPSS/KEV, exact version evidence, affected range, fixed
  version, references, security headers, TLS, redirects, third-party
  scripts + SRI, `security.txt`, robots.txt, PWA manifest, referenced
  service worker, favicon hash, public source maps, API/GraphQL/
  WebSocket references the site itself points to (recorded only, never
  called), third-party services (analytics/payment/chat/fonts/captcha),
  and the sitemap pages checked.
- **Deep check / pentest starter** — a security-posture findings engine
  on top of CVE fingerprinting, usable as the first stage of an
  authorized pentest: HTTPS/TLS (http-to-https redirect probe, HSTS,
  certificate expiry, mixed content), security headers (CSP weaknesses,
  clickjacking, nosniff, Referrer/Permissions/COOP/COEP), per-cookie
  flags and `__Host-`/`__Secure-` prefix misuse, CORS, third-party
  script/style SRI, `target=_blank` without noopener, risky forms,
  information disclosure (version banners, public source maps,
  directory-listing/debug markers on already-fetched pages), a
  distinctive secret-pattern scan of already-fetched bundles (hits are
  masked, full values are never stored; publishable/Firebase public
  keys are not flagged), DNS/email posture (SPF/DMARC/CAA/DNSSEC and
  dangling-CNAME takeover *candidates*, never confirmed), and the
  referenced API/GraphQL/WebSocket surface. Every finding carries
  severity, confidence, evidence, remediation, and a CWE and/or OWASP
  mapping. A combined **priority queue** ranks CVEs (KEV/EPSS/severity),
  posture findings, and interesting subdomains into one "test these
  first" list, separate from the surface score. Download a **pentest
  starter brief** (Markdown) with scope, stack inventory, findings,
  interesting subdomains, API references, and a manual
  authorized-testing checklist CELAH itself does not perform; the same
  deep-check section is in the PDF. Public mode stays polite: public or
  site-referenced surface only, honest user agent, no payloads, no
  brute force, no directory enumeration, no WAF bypass.
- **Tokenized report links** — reports are shared via a random token,
  with no public listing. Copy a summary, download JSON, export PDF,
  and get an SVG badge.
- **No-login domain monitoring** — save the stack as a baseline with a
  secret owner token; CELAH periodically re-checks advisory sources
  and sends a webhook only when a new CVE matches.
- **Verified owner mode** — prove you own a domain (DNS TXT
  `_celah-verify.<domain>`, `/.well-known/celah-verify.txt`, or a
  `celah-verify` meta tag; single-use token, verification valid 30
  days, secret owner token stays in your browser and only its hash is
  stored server-side), allowlist CELAH's exact user agent
  `CELAH/0.1 (+https://github.com/faudzanulhakim/celah-coys)` in your
  own WAF, then run a deep scan of your own domain: up to 30 sitemap
  pages, a larger asset inventory, and versions of already-detected
  plugins/themes only. Verified-owner deep scans additionally run a
  curated exposed-file check (`.git/HEAD`, `.env`, `.svn/entries`,
  backup archives/dumps, config backups, `phpinfo`, `server-status`)
  with content-signature validation so SPA fallbacks are not false
  positives — results are redacted to existence + signature, never
  file contents — and OPTIONS-only CORS/method checks on API endpoints
  the site itself references, with no payloads. These checks are
  hard-gated and never run in public mode. No impersonation, no WAF
  bypass — the permission comes from the owner, and verification can
  be revoked any time.
- **Dynamic badge** — an SVG status badge from the latest scan per
  domain or per report token, ready for a README/website.
- **Public API** — a full scan in one endpoint for CI/CD and
  integrations, plus a CLI (see below).
- **Built-in anti-abuse** — per-IP rate limit, concurrent-scan cap,
  result cache, layered anti-SSRF (see [SECURITY.md](SECURITY.md)).

## Privacy: history and report retention

- **History lives only in your browser.** Scan history is stored in
  localStorage in the browser that ran the scan. There is no shared
  history list — other visitors cannot see your scans, and clearing
  browser storage clears your history.
- **Server reports are temporary.** A report stored on the server is
  deleted automatically after 24 hours by default
  (`REPORT_RETENTION_HOURS=24`; set `0` to disable). A shared report
  link stops working once its report is deleted, so download the
  JSON/PDF if you need a lasting copy.
- Reports are only reachable through their random token; there is no
  way to list or guess other people's reports.

## Running it

### Docker (recommended)

Prebuilt image from GHCR, no build needed:

```bash
docker run -d --name celah -p 3000:3000 -v celah-data:/data ghcr.io/faudzanulhakim/celah:latest
```

Or build from source:

```bash
git clone https://github.com/faudzanulhakim/celah-coys.git
cd celah-coys
docker compose up -d --build
```

Open `http://localhost:3000`. SQLite data lives in the `celah-data`
volume. Change the port with `PORT=8080 docker compose up -d`.

### Locally with Bun

Requires [Bun](https://bun.sh) 1.3+.

```bash
bun install
bun run build
bun run start        # http://localhost:3000
```

Development: `bun run dev` (builds the client once, watches the
server). Typecheck: `bun run typecheck`.

## Deploying on a VPS + reverse proxy

Run the container, then terminate TLS in Caddy/Nginx:

```bash
TRUST_PROXY=1 docker compose up -d --build
```

Caddy example:

```caddyfile
celah.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

Nginx example:

```nginx
server {
    listen 443 ssl;
    server_name celah.example.com;
    # ssl_certificate ...; ssl_certificate_key ...;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Set `TRUST_PROXY=1` only when that proxy is the sole entry point, so
the per-IP rate limit reads `X-Forwarded-For` correctly. For a public
instance, run CELAH on a network with no access to internal services —
read the connection-pinning limits in [SECURITY.md](SECURITY.md).

## Configuration

See [.env.example](.env.example). The main ones:

| Env | Default | Meaning |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port |
| `HOST` | `0.0.0.0` | Bind address |
| `DATA_DIR` | `./data` | SQLite directory |
| `RATE_LIMIT_PER_HOUR` | `10` | Real scans per IP per hour (`0` = unlimited) |
| `MAX_CONCURRENT_SCANS` | `3` | Global maximum concurrent scans |
| `SCAN_CACHE_TTL_MS` | `3600000` | Same-domain scan result cache (`0` = off) |
| `TRUST_PROXY` | `0` | Trust `X-Forwarded-For` from the reverse proxy |
| `MONITOR_REFRESH_MS` | `3600000` | Monitoring check interval (`0` = off) |
| `REPORT_RETENTION_HOURS` | `24` | Hours before a server report is auto-deleted (`0` = off) |
| `CELAH_RENDER` | `1` in the GHCR image, off otherwise | Headless Chromium render (`0` = bundle analysis only) |
| `CELAH_CHROMIUM_PATH` | auto-detected | Path to the system Chromium binary |
| `NVD_API_KEY` | unset | Optional NVD API key for a roomier rate limit |

## API

```bash
# Full scan (three stages on the server)
curl -X POST https://celah.example.com/api/scan \
  -H 'content-type: application/json' \
  -d '{"target":"example.com"}'

# Open a tokenized report
curl https://celah.example.com/api/report/<token>

# Health check
curl https://celah.example.com/healthz
```

The scan response contains `result` (verdict, findings, components,
evidence) and `shareToken` for the report link. The same rate limit
and cache as the UI apply.

## CLI

`cli/celah.ts` is a thin client for a CELAH server, built for CI/CD
gates:

```bash
# Scan against a CELAH server (default: $CELAH_API or http://localhost:3000)
bun cli/celah.ts scan example.com --api https://celah.example.com

# Full JSON report
bun cli/celah.ts scan example.com --json

# Fail the build on actively exploited (KEV) findings, or on any CVE
bun cli/celah.ts scan example.com --fail-on-kev
bun cli/celah.ts scan example.com --fail-on-cve
```

Exit codes: `0` ok, `1` threshold exceeded (`--fail-on-kev` /
`--fail-on-cve`), `2` usage or network error.

CI example (GitHub Actions), gating a deploy on KEV findings:

```yaml
- name: CELAH scan
  run: bun cli/celah.ts scan example.com --api https://celah.example.com --fail-on-kev
```

## Badge

Status badge from a domain's latest scan:

```markdown
[![CELAH](https://celah.example.com/badge/example.com.svg)](https://celah.example.com)
```

Or a badge bound to one tokenized report:

```markdown
[![CELAH](https://celah.example.com/badge/token/<token>.svg)](https://celah.example.com/?report=<token>)
```

Badges render in English by default; append `?lang=id` for Indonesian.
A domain that has never been scanned shows an "Unverified" badge, not
a claim of safety.

## Honest limitations

- CELAH only reads the polite public surface: the homepage, referenced
  assets, a few sitemap pages, `security.txt`, and known identity
  paths. No brute force, no directory enumeration, no exploit
  payloads, no credentials.
- Non-public targets (localhost, private addresses, internal
  suffixes) are always rejected.
- Components whose version is not exposed, or an origin layer behind a
  CDN/WAF, are marked **Unverified** — not safe.
- Pinning fetches to the validated IP is not available in the Bun
  runtime yet; mitigations and deploy recommendations are in
  [SECURITY.md](SECURITY.md).
- CVE data comes from OSV/GHSA, WPVulnerability, NVD, CISA KEV, and FIRST EPSS;
  its freshness follows those sources.

## Contributing

Issues and pull requests are welcome. Non-negotiable principles:

1. **Evidence before claims** — versions and CVEs only from checkable
   evidence; new detection patterns must be distinctive and
   anti-false-positive.
2. **Empty means empty** — no invented findings, versions, or scores.
3. **Polite to the target** — no brute force, payloads, or enumeration.
4. Run `bun run typecheck` and prove detection changes with a real
   scan against a public domain before opening a PR.

See `BLUEPRINT.md` for product direction and `DESIGN.md` for the
visual system.

## License

[MIT](LICENSE)
