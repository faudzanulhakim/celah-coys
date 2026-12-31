# CELAH — Public-Domain CVE Detection Web App

> A change of direction from LOOPGUARD (2026-12-30): not a local tool,
> but a **web app** for detecting CVE vulnerabilities in public domains
> and web apps.
>
> Final name: **CELAH** (2026-12-30). Domain and trademark availability
> have not been checked yet; check before any public repository or
> release.
>
> Tagline: **Find the CVE cracks in your public domain, evidence
> included.**

## 1. The product in one sentence

The user enters a public domain; the app fingerprints the technology
visible from the outside (web server, framework, CMS plus
plugins/themes, JavaScript libraries, third-party scripts), determines
versions from checkable evidence, and renders the CVEs matching those
versions together with severity, active-exploitation status, and the
fixed version.

Example result:

```text
DANGER  WordPress 6.4.2 · plugin Contact Form 7 5.8.3
        CVE-2024-XXXXX · High 8.8 · actively exploited (KEV)
        Version evidence: /wp-content/plugins/contact-form-7/readme.txt → Stable tag: 5.8.3
        Fix: update the plugin to 5.8.4+
```

## 2. How it differs from what already exists

Technology fingerprinting and CVE matching are not new: Wappalyzer and
WhatWeb identify stacks, Retire.js flags vulnerable JS libraries, WPScan
checks WordPress, and Nuclei runs CVE templates. The value of this
product is not its technology list, but three things:

1. **Evidence behind every claim.** Each CVE shows where the version is
   known from (header, file, asset hash, plugin readme), the affected
   version range, and why the CVE's conditions hold on this domain. No
   version evidence, no CVE verdict.
2. **Anti-false-positive.** An old server banner does not automatically
   become a dozen CVEs: distro backport patches, versions hidden by a
   CDN/WAF, and unused libraries must lower confidence, not raise the
   alarm.
3. **Continuous monitoring, not one-off scans.** A verified domain's
   stack is stored; when a newly published CVE matches that stack, the
   user is alerted without repeated aggressive scanning.

Difference from VANTHEX: this is not a pentest toolkit and not OSINT.
One function only — CVEs from a domain's public surface — kept simple
and neat for website owners and small teams.

## 3. Users

- Website owners, small businesses, and agencies who want to know
  whether their site runs vulnerable components.
- Developers shipping web apps who want a quick check before or after
  deploying.
- IT infrastructure teams monitoring many company domains.
- Bug bounty hunters doing initial triage of in-scope domains (the
  verified/permission mode still applies).

## 4. Two scan modes

### Quick mode (public, no login)

- Fetches only what is genuinely public: the homepage, referenced
  JS/CSS assets, response headers, the TLS certificate, public DNS.
- A small number of known identity paths (e.g. `/wp-json/`, the favicon)
  under a strict rate limit.
- No brute force, no directory enumeration, no exploit payloads.
- Result: the detected stack plus CVEs matching the visible version
  evidence.

### Verified mode (domain owner)

- Ownership verification via DNS TXT, a `/.well-known/` file, or a meta
  tag.
- Unlocks deeper checks: CMS plugin/theme enumeration, a subdomain
  inventory from public sources, scan history, new-CVE monitoring, and
  alerts.
- Light scheduled scans; an unchanged stack is not rescanned
  aggressively, only matched against new CVEs.

Quick mode must never become a tool for aggressively mapping other
people's sites: per-domain and per-user-IP rate limits, a fair queue,
and non-public targets blocked.

## 5. What is detected

| Layer | Examples | Version evidence source |
| --- | --- | --- |
| Edge/server | nginx, Apache, IIS, Cloudflare | `Server` header, error pages, TLS |
| Runtime/framework | PHP, Laravel, Next.js, Nuxt, Django, Rails, Express | Headers, cookies, asset patterns, public version endpoints |
| CMS | WordPress, Drupal, Joomla, Magento | Generator meta, `/wp-json/`, public version files |
| CMS plugins/themes | Contact Form 7, Elementor, WooCommerce | `readme.txt`, file headers, asset hashes |
| JS libraries | jQuery, React, Angular, Vue, Lodash, Bootstrap | CDN file names, version comments, file hashes, public source maps |
| Third-party scripts | analytics, chat widgets, payment JS | Script URL plus version, SRI present or not |
| End-of-life | PHP 7.4, jQuery 1.x, old WordPress | Detected version vs endoflife.date data |

Out of scope: port scanning, exploitation, WAF bypass, credential
testing, and business-logic vulnerabilities. That is pentest territory,
not this product.

## 6. How it works

```text
Public domain
   │
   ├─► Target validation: public DNS, private/loopback IPs blocked (anti-SSRF)
   ├─► Fetch the page + referenced assets (rate-limited, no heavy JS execution)
   ├─► Fingerprint: headers, HTML, cookies, asset URLs, file hashes, identity paths
   ├─► Determine version + evidence + confidence level
   ├─► Match CVEs: OSV/GHSA/NVD per product+version, filter ranges & conditions
   ├─► Enrich: CISA KEV, EPSS, end-of-life, fixed version
   └─► Render: verdict + CVE cards + evidence + fix steps
```

The fingerprint engine is built in-house with signatures as declarative
data. No ready-made scanner is invoked; standard libraries and public
data sources are allowed.

## 7. CVE rendering

One CVE, one flat block. The results page is simple and neat: a
one-line summary on top, findings sorted by risk, details opened on
click.

```text
DANGER   jQuery 1.12.4 · loaded on the homepage
         CVE-2020-11022 · Medium 6.9 · EPSS 0.31
         XSS through unsanitized HTML in .html()
         Evidence: /assets/jquery-1.12.4.min.js (hash matches the official release)
         Fix: upgrade jQuery to 3.5.0+
```

Rendering rules:

- First line: verdict, component, version, where it was found.
- CVE line: ID, severity, CVSS, KEV/EPSS when present.
- One plain-language sentence of impact.
- Version evidence always visible, clickable for the raw detail.
- A concrete fix: the safe version and the update step.
- Safe/EOL/update-available components are summarized separately, never
  mixed into the CVE alarm.

## 8. Confidence levels (anti-false-positive)

| Label | Meaning |
| --- | --- |
| **Confirmed affected** | Version proven strongly, inside the affected range, CVE conditions met |
| **Likely affected** | Version from medium evidence (banner/header), range matches, but backport/conditions cannot be confirmed |
| **Unverified** | Product detected, version not proven — no CVE is claimed |
| **Not affected** | Version proven outside the range or already at the fixed version |
| **End-of-life** | Not a specific CVE, but the version no longer receives security patches |

Hard rules:

- An `Apache/2.4.6` banner on a distro with backports must never render
  as a dozen confirmed CVEs; at most `Likely` with a backport note.
- A library present in a bundle but not proven to be used is labeled as
  such, not escalated to danger.
- A version from a file name that could be spoofed/minified without a
  matching hash is medium evidence, not strong.
- A CDN/WAF hiding the origin makes the server layer `Unverified`, not
  safe.
- CVE data shows its last synchronization date; stale results are
  labeled with the data's age.

## 9. Data sources

- **OSV.dev + GitHub Advisory Database** — ecosystem package/version
  matching (npm, Packagist, PyPI, and others).
- **NVD** — non-ecosystem product CVEs (servers, CMSs) via CPE, with a
  hand-curated product mapping so nothing is mismatched.
- **WPScan/CMS advisories** — WordPress plugin/theme data; check the
  source license before commercial use.
- **CISA KEV** — actively exploited. **FIRST EPSS** — prioritization.
- **endoflife.date** — version support status.

Periodic synchronization into a local product database; a scan does not
depend on an external API at that moment.

## 10. Web pages

```text
/                 Domain input + Scan button + example result
/report/<id>      Summary, findings list, CVE detail, report export
/domain           The user's verified domains + monitoring status
/domain/<id>      Stored stack, history, new-CVE alerts
```

One primary button on the front page. No busy dashboard, no stacked
cards, no excessive explanatory text. Reports can be exported as
HTML/PDF and shared through a restricted link.

## 11. Architecture

- **Responsive, lightweight web frontend**, no heavy framework unless
  needed.
- **API + worker queue** for scans; scans run asynchronously with honest
  progress (the stage actually running, not an information-free
  spinner).
- **Fingerprint engine** with declarative signatures plus a safe asset
  fetcher.
- **Database** for domains, stacks, scan results, and the CVE cache;
  scheduled **CVE synchronization**.
- **Monitoring** matches new CVEs against stored stacks and sends
  alerts.

The product's own security (mandatory, because it accepts URLs from the
public):

- Anti-SSRF: DNS resolution validated, private/loopback/link-local IPs
  blocked, redirects re-validated, response size and time limits.
- Rate limits per user, per IP, and per target domain; the queue cannot
  be flooded by one party.
- An honest user agent with an explanation page and an opt-out path for
  domain owners.
- Other people's scan results are never published; result links use a
  random token.
- Target page content is not stored beyond the evidence needed.

## 12. MVP scope

In:

- Public quick mode plus DNS TXT verified mode.
- Fingerprinting: server headers, PHP/Laravel, Next.js/Nuxt, WordPress
  core plus popular plugins/themes, popular JS libraries, third-party
  scripts plus SRI.
- CVE matching via OSV/GHSA/NVD plus KEV/EPSS plus end-of-life.
- Result rendering with evidence and confidence levels, report export.
- Stored verified domains plus new-CVE alerts via email/Telegram.

Out of the MVP: deep subdomain enumeration, CMSs other than WordPress,
authenticated scans, a public API, teams/multi-user.

## 13. Testing

- Fixture sites with known stacks and versions, including backport and
  CDN-hidden-version cases.
- Anti-false-positive tests: a safe version produces no CVE, a banner
  alone never becomes confirmed, an unused library never becomes danger.
- Anti-SSRF tests: a domain resolving to a private IP, a redirect to an
  internal address, DNS rebinding.
- Queue load and rate-limit tests.
- Every new signature requires a positive and a negative fixture.

## 14. Roadmap

1. **Core engine** — safe asset fetcher, WordPress + JS library + server
   fingerprinting, CVE matching, results page.
2. **Verify + monitor** — domain ownership, stored stacks, new-CVE
   alerts, history.
3. **Broaden coverage** — more frameworks/CMSs, API, team reports.

## 15. Success measures

- A user finds a genuinely vulnerable component on their domain in the
  first scan.
- Confirmed CVEs that turn out to be false positives approach zero;
  every false-positive report becomes a fixture.
- Results are understandable to a non-technical site owner: what is
  vulnerable, what the evidence is, how to fix it.
- A new-CVE alert arrives before the user hears it from the news.

## 16. Open decisions

1. The CELAH domain and trademark.
2. Default interface language: Indonesian or English.
3. The WordPress plugin data source and its license.
4. No-login quick-mode limits (scan count, depth) to prevent abuse.
