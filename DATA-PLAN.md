# Data Plan

## Context provenance
- The original build request for a CELAH prototype.
- Tagline: "Find the CVE cracks in your public domain, evidence
  included." (final tagline from the blueprint, 2026-12-30).
- CELAH blueprint: fingerprint the public stack (server, CMS plus
  plugins/themes, JS libraries, third-party scripts), versions from
  checkable evidence, matching CVEs with Confirmed/Likely/Unverified/Not
  affected confidence labels, a server banner never becoming a confirmed
  CVE (backports), a polite public quick mode with no brute force or
  payloads, mandatory anti-SSRF.
- Prototype specification: real scans at runtime (no sample/mock data),
  Indonesian language at first, one page, a flat hairline-ruled findings
  list rather than stacked cards, per-stage progress, clear errors.

## Tested sources
### OSV.dev API (npm package CVE matching)
**Used by**: the scan action (batch query per versioned JS component:
jquery, react, vue, lodash, bootstrap, @angular/core)
**Test command**: `curl -s -X POST https://api.osv.dev/v1/query -H 'Content-Type: application/json' -d '{"package":{"name":"jquery","ecosystem":"npm"},"version":"1.12.4"}'`
**Sample output**: vulns[] containing GHSA-6c3j-c64m-qhgq, aliases
[CVE-2019-11358, ...], summary, details,
database_specific.severity=MODERATE, references. A WordPress-ecosystem
query for wordpress 6.4.2 returns `{}` — OSV does not cover WordPress,
so WordPress components are shown with version plus evidence and a
"CVE matching not available yet" label, never claimed safe.
**Processing**: CVE ID from aliases (GHSA id as fallback), qualitative
severity plus a CVSS score computed from the severity[] vector, fixed
version from affected[].ranges[].events[].fixed, one impact sentence
from the summary.

### CISA KEV catalog
**Used by**: enriching CVE findings with active-exploitation status
**Test command**: `curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json | head -c 600`
**Sample output**: catalogVersion 2026.12.29, count 1874,
vulnerabilities[].cveID.
**Processing**: the catalog is large; it is cached in the database
(kev_cache table: CVE ID list plus fetch time) and refreshed when older
than 24 hours; a failed fetch means findings render without a KEV label,
never invented.

### FIRST EPSS API
**Used by**: enriching CVE findings with exploitation probability
**Test command**: `curl -s 'https://api.first.org/data/v1/epss?cve=CVE-2020-11022'`
**Sample output**: data[0] epss 0.99215, percentile 0.99937, date
2026-12-29.
**Processing**: one batch query for all CVE IDs in a scan; failure means
rendering without EPSS.

### Public target domain (entered by the user at runtime)
**Used by**: the scan action — fetching the homepage plus headers,
referenced JS/CSS assets (bounded in count and size), and the limited
identity paths /wp-json/ and readme.txt of WordPress plugins already
detected from assets.
**Test command**: `curl -sI -A 'CELAH prototype' https://example.com` →
200, Server: cloudflare. `curl -s https://wordpress.org/ | grep wp-content`
→ gutenberg plugin and wporg-parent-2021 theme assets with ?ver= query
strings detected.
**Processing**: fingerprinting from Server/X-Powered-By headers, the
generator meta, /wp-content/plugins|themes/<slug>/ patterns, JS library
CDN file names, version banners at the top of JS files, third-party
scripts plus the integrity attribute (SRI). Each component stores its
exact evidence plus a strong/medium/unknown version confidence.

### DNS resolution for anti-SSRF (environment probe)
**Test command**: `bun -e lookup(...)` for localhost, wordpress.org, and
a nonexistent domain.
**Sample output**: localhost → ::1, 127.0.0.1 (blockable). Public names →
198.18.138.x (egress-proxy placeholder IPs; even a nonexistent domain
resolves into that range, after which the fetch itself fails).
**Processing**: block the localhost/*.local/*.internal hostnames,
private/loopback/link-local/reserved literal IPs, and resolutions that
are entirely private/loopback/link-local; the 198.18.0.0/15 range is
treated as a proxy placeholder (not a real private target). Every
redirect is re-validated under the same rules, max 5 redirects, short
timeouts, response size limits, an honest 'CELAH prototype' user agent.

## Long-term data behavior
- **Refresh policy**: no scheduled refresh; scans run only when the user
  presses Scan. The KEV catalog is cached for 24 hours.
- **Growth**: each scan stores one history row (target, time, verdict
  summary, result JSON); the history list shows recent scans, which can
  be reopened and deleted.
- **Ordering**: findings sorted by risk (KEV + severity + EPSS), then
  unverified components, then the detected stack.
- **Time semantics**: scan times are instants, displayed in the viewer's
  local time.

## Rejected approaches
- **Tried**: the OSV WordPress ecosystem for WordPress core/plugin CVEs.
  **Why rejected**: a real query returned empty for a version known to
  be vulnerable; claiming "not affected" from that emptiness would be a
  false negative. WordPress components are shown honestly as not yet
  CVE-matched in the prototype.
- **Tried**: sample/demo data so the page looks full.
  **Why rejected**: explicitly forbidden; empty means empty, and an
  unproven version is "Unverified".

## Detail expansion (2026-12-30)
- Report header: page title plus declared favicon, final URL, HTTP
  status, time, duration, raw Server header, referenced-asset count,
  evidence-file count checked, component count — all from the real
  target response.
- CVE findings expanded from the same OSV payload: CVSS vector, affected
  range (introduced/fixed/last_affected events or a versions list),
  advisory references (max 6, deduplicated); EPSS now carries its
  percentile; KEV now stores dateAdded per CVE (kev_cache in object
  format; old array caches upgrade automatically).
- Public surface: security headers (HSTS, CSP, X-Content-Type-Options,
  X-Frame-Options, Referrer-Policy, Permissions-Policy) from the final
  response, the redirect chain per hop, structured third-party scripts
  plus SRI.
- The TLS certificate is fetched for real through a privileged tlsProbe
  (node:tls, port 443, only for public non-IP hostnames that already
  passed the homepage fetch): issuer, subject, validity period, days
  remaining, protocol, chain verification status. Failure renders as
  "could not be fetched", never invented.
- Older reports without the detail fields are normalized with honest
  empty values when opened from history.

## Impact-glass redesign (2026-12-30)
- Shipped references outside the security-SaaS centroid, screenshots
  archived under `.slopbane/refs/`: EarthquakeLiveMap
  https://earthquakelivemap.com/ (observation field plus event numbers),
  Teenage Engineering OP-1 https://teenage.engineering/products/op-1
  (aluminium object plus instrument labels), a Wikimedia cracked-glass
  photo
  https://commons.wikimedia.org/wiki/File:Broken_car_window_truck_2015-09-14b.JPG
  (radial-concentric fracture), and forensic glass physics
  https://www.beyondevidence.in/courses/forensic-physics?module=1
  (radial/concentric crack rules).
- Synthesis in DESIGN.md (rewritten from scratch, tokens exactly from
  theme.css): the target's public surface as an aluminium-framed glass
  field, crack branches from real data (length from CVSS, thickness from
  EPSS, red for KEV), the form in the frame, an incident-archive rail, a
  single-surface evidence ledger. The scan engine and data did not
  change.

## UI softening (2026-12-30)
- Appearance only: the aluminium frame, screws, and sharp edges were
  removed in favor of a rounded frosted liquid-glass field, softly
  glowing organic crack curves, rounded premium controls, and generous
  spacing. Data sources, the scan engine, and report contents stayed
  exactly the same.

## Framework and library detection expansion (2026-12-30)
- A LIB_DEFS catalog of 42 definitions (frameworks: Angular, AngularJS,
  Vue+Router/Vuex/Pinia, React, Svelte, Preact, Lit, Solid, Alpine.js,
  HTMX, Ember, Backbone, Qwik, Remix, Redux; libraries: jQuery UI,
  jQuery, Lodash, Underscore, Moment, Axios, Bootstrap, Popper v1/v2,
  Swiper, GSAP, Three.js, D3, Chart.js, Leaflet, Video.js, CKEditor,
  TinyMCE, DOMPurify, Handlebars, Mustache, Socket.IO, Tailwind CSS,
  Font Awesome). Tokens must be a distinctive segment or file name;
  short tokens (vue, react, d3, three, lit, ember, moment, alpine, redux,
  popper, tailwind, purify) must appear in a file name or a versioned
  token@version / /token/version/ / token-version pattern. Versions come
  from path patterns, ?ver=, or stage-2 file banners (including the
  Three.js REVISION → 0.x.0 mapping and Tailwind/Bootstrap/Font Awesome
  CSS banners from at most 3 compiled CSS files).
- 34 distinctive HTML markers (versioned ng-version as strong evidence,
  _nghost-, data-reactroot, data-v-app, __NUXT__, __NEXT_DATA__,
  data-sveltekit/h, astro-island, ___gatsby, __remixContext, ember-view,
  x-data, hx-*, versioned q:version as strong, _$HY, __REDUX_DEVTOOLS,
  --tw-* variables, fa-solid classes, webpackChunk, parcelRequire,
  /@vite/client, drupalSettings, option=com_*, Mage.Cookies,
  Shopify.theme, csrfmiddlewaretoken, the authenticity_token csrf-param,
  __VIEWSTATE, sf-toolbar, YII_CSRF_TOKEN, __docusaurus), 10 asset-path
  markers (/_next/, /_nuxt/, /_astro/, /_app/immutable/, /page-data/,
  Drupal, Joomla, Magento, Ghost, cdn.shopify.com), production Vite via
  two signals (hashed /assets/ modules plus modulepreload), and the
  Tailwind Play CDN.
- Backend/CMS: 13 known generators (WordPress, Drupal, Joomla, Ghost,
  Magento, Hugo, Jekyll, Astro, Gatsby, Docusaurus, VitePress, Next.js,
  Nuxt), known X-Powered-By values (Express, Next.js, ASP.NET, Nuxt),
  X-AspNet-Version, X-Drupal-Cache, X-Application-Context (Spring),
  Server Werkzeug→Flask, and distinctive cookies (laravel_session,
  ci_session, csrftoken, ASP.NET_SessionId, _shopify_y,
  mage-cache-sessid). Spring only from its distinctive header; a bare
  JSESSIONID is not used (too generic).
- OSV npm verified live for the new packages: moment@2.29.1,
  axios@0.21.0, dompurify@2.3.0, handlebars@4.7.6, underscore@1.12.0,
  @angular/core@16.0.0, next@14.0.0, and svelte@4.0.0 all returned
  vulns. A versioned component with a clear npm package is matched
  against OSV+KEV+EPSS; without a version or mapping it is Unverified,
  with no invented CVEs. CKEditor 5+ is not matched against the
  ckeditor4 package.
- The stack is ordered framework→CMS→plugin/theme→library→build
  tool→runtime→server→script; the meta summary shows framework/library
  counts. A new "build" kind covers Vite/Webpack/Parcel. Stage-2 evidence
  caps raised: max 14 JS banners, max 24 total, priority banner > CSS >
  WordPress.
- Live verification on 2026-12-30: getbootstrap.com/docs/3.4/ stayed at
  Danger with 6 confirmed CVEs and 1 KEV (strong jQuery 1.12.4 +
  Bootstrap 3.4.1 banners); example.com clean with no invented findings;
  react.dev Next.js from the /_next/ path (version not exposed, honestly
  unverified); vuejs.org VitePress v2.0.0-alpha.17 from the generator,
  OSV checked with no findings; angular.dev Angular from _nghost- with
  no exposed version; astro.build Astro v7.5.2 from the generator, OSV
  checked; wordpress.org WordPress 7.3-alpha plus plugins/themes as
  before.

## Phase 1: WordPress/PHP/server CVEs + a deeper polite scan (2026-12-30)
- A new advisory source verified live: the free, keyless public
  WPVulnerability API (https://www.wpvulnerability.net/core/{version}/
  per exact version, /plugin/{slug}/ and /theme/{slug}/ with min/max
  operator ranges, /php/{version}/, /apache/{version}/, and
  /nginx/{version}/ per branch plus date_end EOL; impact.cvss3 when
  present; CVE/Wordfence/Patchstack sources). OSV stays empty for
  WordPress/PHP (a real query returned {}), and NVD CPE was rejected:
  cpeName wordpress 6.8.3 returned 94 results including old CVEs — not
  accurate enough for a verdict.
- WordPress core: version from the generator meta, wp-includes asset
  ver= query strings, the public /readme.html (strong), the RSS /feed/
  generator, and sitemap pages; two different sources agreeing on the
  same version count as strong. Prereleases (alpha/beta/rc) are not
  matched against stable advisories. Official status from
  https://api.wordpress.org/core/stable-check/1.0/
  (latest/outdated/insecure) plus the
  https://endoflife.date/api/wordpress.json cycle for support notes.
  Plugins/themes: slug from the asset path, ?ver= version (medium)
  strengthened by the readme.txt Stable tag / style.css Version
  (strong); a slug absent from the database is unverified, not safe;
  closed plugins/themes are flagged.
- PHP from X-Powered-By and nginx/Apache from the Server banner: always
  Likely at most, never Confirmed (distro backports); an exposed patch
  version is required for range matching. PHP EOL from
  https://endoflife.date/api/php.json; nginx/Apache from the
  WPVulnerability date_end. IIS/LiteSpeed/OpenResty have no advisory
  source yet (the WPVulnerability endpoints returned 404 when tested) and
  are unverified with a stated reason. Cloudflare means a hidden origin,
  unverified. A Safe verdict now requires every core component to have
  been matched successfully.
- Advisory findings without a CVE (Wordfence/Patchstack) render as
  "Advisory (no CVE)" with references; KEV/EPSS apply to CVE IDs only.
  The glass-field crack branches show the top 14 findings by risk; the
  ledger holds all of them.
- A deeper polite stage-2 scan: /.well-known/security.txt then
  /security.txt (Contact/Expires fields validated so an SPA fallback is
  never claimed), /sitemap.xml or the Sitemap: entry from robots.txt, a
  sitemap index with at most 2 same-host children, and at most 4
  spread-out same-host public pages checked for additional fingerprints
  (evidence names the sitemap page). No brute force, enumeration, or
  guessed admin paths; everything goes through the anti-SSRF safeFetch
  with the same size/timeout limits. Security headers gained COOP/COEP;
  a CSP frame-ancestors counts as a substitute for X-Frame-Options.
- Live verification on 2026-12-30: getbootstrap.com/docs/3.4/ stayed at
  Danger with 6 confirmed CVEs and 1 KEV; wordpress.org WordPress
  7.3-alpha prerelease unverified with a stated reason, the Gutenberg
  plugin 24.7.0 checked with no findings, a custom theme slug honestly
  unknown, security.txt present (HackerOne contact), 2 sitemap pages
  checked; techcrunch.com WordPress 7.1.5 checked with no findings plus
  outdated/support-cycle notes, 4 sitemap pages; the nginx.org banner
  nginx/1.31.8 → 17 Likely CVEs (CVSS/EPSS/fixed version), zero
  Confirmed; example.com clean and Unverified, headers 0/8, no
  security.txt or sitemap found.

## Phase 2: shareable reports (2026-12-30)
- Report link tokens: a unique scans.share_token column, 32
  cryptographically random bytes (64 hex) created when a scan starts;
  older reports get a token when opened from history or when their scan
  finishes. The getScanByToken action opens a report only through the
  exact token without a login; a wrong or missing token returns null,
  there is no public report list, and local history is unchanged. The
  client reads the report token from the URL query (or fragment), shows
  the same report, and updates the URL when a report opens so a refresh
  keeps it. Links use the current page address; a permanent public
  address follows in the standalone deploy phase.
- PDF export: window.print does not work inside the host iframe, so the
  PDF is built directly in the browser (client/src/reportExport.ts) as a
  real-text A4 PDF in Helvetica/WinAnsi: verdict, domain, time, scan
  summary, CVE findings (evidence/CVSS/EPSS/KEV/fix/references), stack,
  public surface, security.txt/headers, notes, and a page-numbered
  footer. Verified readable when rendered with pdftoppm.
- Status badge: a static shields-style SVG from real report data (CELAH
  | Danger · n CVE · n KEV / Likely · n CVE / Safe / Unverified, in
  status colors), previewed in the verdict rail, downloadable as
  celah-badge.svg with a copy-ready Markdown snippet linking to the
  report. A dynamic badge endpoint is not available in the hosted
  runtime; the UI says so honestly, and the dynamic version follows in
  the public deploy phase.
- Copy summary and Download JSON kept; copying uses the clipboard with a
  textarea fallback, and the link field can be copied manually.
- Phase-2 security correction (audit): the public history list
  (listScans) and opening reports by sequential ID (getScan) were
  removed; history is now only summaries plus tokens in the owner's
  browser localStorage, and opening/deleting a server report always
  requires the random token (getScanByToken/deleteScan with a token).
  Older server reports without a known token are no longer listed in the
  UI. The safeFetch DNS-rebinding TOCTOU remains a documented limit: the
  runtime resolver returns 198.18.x egress-proxy placeholders, so
  connections cannot be pinned to the real address in this prototype;
  pinning closes in the standalone deploy phase.
- A separate owner token (audit): a random 64-hex scans.owner_token is
  received only by the scanner when the scan finishes and stored in
  local history; deleteScan requires the ownerToken. The share token in
  a link is read-only; a link recipient cannot delete the report.
- Scan sessions locked to the owner token (audit): scanStart returns the
  ownerToken only to the scanner; scanAssets/scanFinish require the
  matching ownerToken, and a sequential scanId alone is not enough.
  getScanByToken does not return the scanId; the share token cannot be
  used to reach scan stages, the owner token, or deletion.

## Phase 3: domain monitoring + new-CVE alerts without a login (2026-12-30)
- A monitor is created from a tokenized scan report (createMonitor loads
  the baseline from the server, not from the client): domain plus the
  versioned stack/components plus finding IDs plus the KEV IDs at that
  time. One secret 64-hex owner token per browser (localStorage, copyable
  for use in another browser) controls its monitor list; without that
  token, listing, changing the webhook, deleting, and checking are all
  rejected. The owner token is separate from report link tokens and
  never enters a webhook payload. Limit: 10 domains per owner token.
- An optional owner webhook alert channel: public HTTPS required, the
  same anti-SSRF validation as scan targets (non-public hosts/private IPs
  rejected, DNS resolution checked before and after sending), redirects
  not followed, 8-second timeout. A compact JSON payload for the new-CVE
  event: domain, check time, the new CVEs (component, version, CVSS,
  EPSS, KEV, confidence, fixed version, new/newly-KEV reason), and the
  read-only alert report's token plus path. A test-webhook button sends a
  test event to the owner's own webhook on an explicit click.
- Daily periodic checks (refreshMonitors, scheduled by the host cron):
  the stored stack is re-matched against OSV/WPVulnerability/KEV/EPSS
  without touching the target at all; monitors checked less than 12
  hours ago are skipped (public-call anti-abuse). A new CVE (or an old
  CVE newly entering KEV) creates a new tokenized alert report, the
  baseline advances (a union; known findings are never removed), and the
  webhook is sent; nothing new means silence, no spam. A failed webhook
  is retried at most 5 times on later checks with the same payload. An
  advisory-source failure does not advance the baseline. Manual
  check-now requires the owner token, with a 15-minute cooldown per
  monitor.
- A Monitoring panel in the right rail: this browser's domains, latest
  verdict, CVE baseline, versioned components, total new CVEs since
  monitoring began, last checked, webhook host (the full URL is never
  shown), latest alert plus opening the alert report, check now, change
  webhook, test webhook, two-step stop monitoring, copy/use owner token.
  An honest empty state.
- Honest limits stated in the UI: monitoring checks for new CVEs against
  the stack detected at scan time; stack changes need a manual rescan;
  alerts are webhook-only, no email/SMS.
