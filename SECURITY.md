# CELAH Security

CELAH accepts public URLs from anyone without a login, so its main
attack surface is SSRF and abuse as a mass-scanning tool. This document
is honest about what is enforced and where the limits are.

## What is enforced

- Only public `http`/`https` targets. `localhost`, internal suffixes
  (`.local`, `.internal`, `.lan`, and similar), private literal IPs,
  loopback, link-local, CGNAT, multicast, and documentation/benchmarking
  ranges are rejected.
- Hostnames are resolved before fetching; if **any** resolved address is
  non-public, the target is rejected. Every redirect is re-validated
  under the same rules, up to 5 redirects.
- After a fetch, the hostname is resolved again; if it now points to a
  non-public address, the response is discarded (DNS-rebinding
  detection).
- The TLS certificate probe is pinned to a validated public address with
  the original hostname as SNI; non-public hosts are never probed.
- Monitoring webhooks must be public HTTPS and pass the same anti-SSRF
  validation; payloads never contain the owner token.
- Response size limits, per-fetch timeouts, and a cap on how many assets
  are inspected.
- Per-IP scan rate limit, a global concurrent-scan cap, a same-domain
  result cache, and a general per-IP request limit (see the README).
- Reports open only through a random 64-hex token; there is no public
  report listing. Deleting a report and managing monitoring require a
  separate owner token.
- Security headers on web responses: CSP, `X-Content-Type-Options`,
  `X-Frame-Options: DENY`, `Referrer-Policy`.
- The deep-check layer is read-only and polite in public mode: posture
  findings come from responses/pages/bundles already fetched, plus one
  same-host `http://` redirect probe. No exploitation payloads, brute
  force, directory enumeration, port scanning, WAF bypass, or browser
  impersonation. Secret-pattern hits in fetched bundles are masked to
  the first/last few characters; full values are never stored or
  displayed, and publishable/Firebase public keys are not flagged.
- Exposed-file signature checks (`.git/HEAD`, `.env`, backups, …) and
  OPTIONS checks on referenced API endpoints run **only** for domains
  verified in owner mode, behind a single gate that public mode cannot
  pass. Exposed-file results are redacted to existence + signature;
  file contents are never stored or shown.

## Known limits

- **Fetch connection pinning is not complete.** Bun's `fetch` offers no
  custom DNS lookup option, so HTTP(S) connections to a target resolve
  the hostname independently of our validation. Mitigations are layered
  (validate before fetch, re-validate every redirect, re-resolve after
  fetch and discard the response if it turned non-public), but an
  attacker controlling the target's DNS could in theory answer public
  during validation, private during connection, and public again during
  the re-check. For sensitive public deployments, run CELAH on an
  isolated network with no access to internal services or cloud
  metadata, or behind an egress proxy that rejects private addresses.
- CELAH only sees the public surface: the homepage, referenced assets, a
  few sitemap pages, `security.txt`, and known identity paths.
  Components behind a CDN/WAF or that do not expose a version are marked
  **Unverified**, not safe.
- A server banner never becomes a confirmed CVE, because distro
  backports can patch without changing the reported version.

## Reporting a vulnerability

Open an issue in this repository with the `security` label, or contact
the repository owner privately for findings that should not be public
yet. Include minimal reproduction steps and the impact; do not include
other users' data.
