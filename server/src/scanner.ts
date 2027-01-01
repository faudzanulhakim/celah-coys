// CELAH scan engine: fetch a domain's public surface, fingerprint the stack,
// match CVEs. No brute force, no payloads, no directory enumeration.
import {
  EXPOSED_FILE_CHECKS,
  buildPriorityQueue,
  computeDeepCheck,
  ownerChecksAllowed,
  scanSecrets,
  type DeepCheck,
  type HttpRedirectInfo,
  type PageSignals,
  type PostureFinding,
  type SecretHit,
} from "./deepcheck";

export {
  buildPriorityQueue,
  computeDeepCheck,
  computePostureFindings,
  danglingCnameCandidate,
  maskSecret,
  ownerChecksAllowed,
  scanSecrets,
  EXPOSED_FILE_CHECKS,
} from "./deepcheck";
export type {
  DeepCheck,
  HttpRedirectInfo,
  PageSignals,
  PostureFinding,
  PostureSeverity,
  PriorityItem,
  SecretHit,
} from "./deepcheck";


export interface LocalizedText {
  id: string;
  en: string;
}

export function tx(id: string, en: string): LocalizedText {
  return { id, en };
}

export type VersionConfidence = "strong" | "medium" | "unknown";

export interface Component {
  name: string;
  kind: "server" | "runtime" | "cms" | "plugin" | "theme" | "library" | "script" | "framework" | "build";
  version: string | null;
  versionConfidence: VersionConfidence;
  evidence: LocalizedText;
  npmPackage: string | null;
  note: LocalizedText | null;
  checkedCve: boolean;
  // WordPress.org slug for plugins/themes; used for advisory matching.
  slug?: string | null;
  // End-of-life / support status note from the advisory source, when present.
  eol?: LocalizedText | null;
}

export interface Finding {
  id: string;
  component: string;
  version: string;
  cveId: string;
  severityLabel: LocalizedText | null;
  cvss: number | null;
  cvssVector: string | null;
  summary: LocalizedText;
  fixedVersion: string | null;
  affectedRange: LocalizedText | null;
  references: { type: string; url: string }[];
  kev: boolean;
  kevDateAdded: string | null;
  epss: number | null;
  epssPercentile: number | null;
  confidence: "confirmed" | "possible";
  evidence: LocalizedText;
  // Advisory sources naming this finding (OSV, GHSA, WPVulnerability,
  // NVD). The same finding from several sources is merged, with its sources
  // combined, not duplicated.
  sources: string[];
  // Explicit advisory aliases (e.g. GHSA-xxxx from OSV), when present.
  aliases?: string[];
}

export interface SecurityHeader {
  name: string;
  present: boolean;
  value: string | null;
}

export interface TlsInfo {
  issuer: string | null;
  subject: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysLeft: number | null;
  protocol: string | null;
  authorized: boolean;
  san?: string[];
  cipher?: string | null;
}

export interface DnsInfo {
  host: string;
  domain: string;
  a: string[];
  aaaa: string[];
  cname: string[];
  mx: { exchange: string; priority: number }[];
  spf: string | null;
  spfAll: string | null;
  dmarc: string | null;
  dmarcPolicy: string | null;
  dmarcPct: number | null;
  caa: string[];
  txtCount: number;
  dnssec: boolean | null;
  dnssecNote: LocalizedText | null;
}

export interface CookieInfo {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  path: string | null;
  domain: string | null;
}

export interface CorsInfo {
  checked: boolean;
  problem: boolean;
  allowOrigin: string | null;
  allowCredentials: boolean;
  note: LocalizedText;
}

export interface MixedContentInfo {
  count: number;
  examples: string[];
}

export interface CdnWafInfo {
  name: string;
  evidence: LocalizedText;
}

export interface SurfaceScore {
  score: number;
  label: LocalizedText;
  items: {
    key: string;
    label: LocalizedText;
    status: "good" | "attention" | "bad" | "unknown";
    detail: LocalizedText;
  }[];
}

export interface ThirdPartyScript {
  host: string;
  count: number;
  sriCount: number;
  example: string;
}

export interface SecurityTxt {
  present: boolean;
  url: string | null;
  contact: string | null;
  expires: string | null;
}

export interface SitemapInfo {
  present: boolean;
  url: string | null;
  pagesChecked: string[];
}

// Verified-owner mode: the owner proves domain ownership
// (DNS TXT / well-known file / meta tag), then allows a deep scan
// with the same honest user agent. Not a WAF bypass, not impersonation:
// the owner's own WAF allowlists the CELAH UA with the owner's permission.
export interface OwnerVerifiedInfo {
  domain: string;
  method: "dns-txt" | "well-known" | "meta-tag";
  verifiedAt: string;
  expiresAt: string;
}

// JS bundle analysis: CELAH does not run a headless browser,
// so the page is NOT rendered. What it does is read the
// JS bundles the page references (framework banners/characteristic patterns in
// minified code + public source maps when referenced) with the same honest
// user agent. This method is labeled as-is in the report.
export interface BundleAnalysisInfo {
  method: "bundle-analysis";
  bundlesChecked: number;
  inlineChecked: number;
  sourceMapsChecked: number;
}

// Genuine headless rendering (standalone, optional CELAH_RENDER=1):
// system Chromium runs the homepage JavaScript with the same honest
// user agent, every request intercepted and validated
// anti-SSRF. The "headless-render" label only when rendering truly
// happened; failure/timeout falls back to bundle analysis as-is.
export interface RenderProbe {
  finalUrl: string;
  title: string | null;
  ngVersion: string | null;
  reactVersion: string | null;
  reactRoot: boolean;
  vueVersion: string | null;
  vueApp: boolean;
  nextData: boolean;
  nuxtApp: boolean;
  svelteMarkers: boolean;
  alpineVersion: string | null;
  jqueryVersion: string | null;
  angularGlobal: boolean;
  assets: string[];
}
export interface RenderInfo {
  method: "headless-render" | "bundle-analysis";
  rendered: boolean;
  requests: number;
  blockedRequests: number;
  runtimeAssets: number;
  note: LocalizedText | null;
}

// Subdomain surface from the public Certificate Transparency log
// (crt.sh): only names that appeared in issued certificates, with no
// guessing/enumeration. Light checks of at most the top 20; subdomain CVEs
// only from a full scan per subdomain, not claimed here.
export interface SubdomainEntry {
  name: string;
  checked: boolean;
  status: number | null;
  title: string | null;
  server: string | null;
  cdnWaf: string[];
  stack: string[];
  note: LocalizedText | null;
  // Flagged interesting from public facts only: live, versioned stack,
  // or a public admin/login title. Not a vulnerability claim.
  interesting?: boolean;
  interestReasons?: LocalizedText[];
}

// Standard public-file surface + API references the site itself
// references. API references are only recorded for existence/method from
// HTML/bundles; their endpoints are not called, no payloads, no
// GraphQL introspection.
export interface ApiReference {
  kind: "rest" | "graphql" | "websocket";
  method: string | null;
  url: string;
  source: LocalizedText;
}

export interface PublicSurface {
  robots: {
    present: boolean;
    url: string | null;
    sitemaps: string[];
    disallowCount: number;
    allowCount: number;
    crawlDelay: string | null;
  } | null;
  manifest: {
    present: boolean;
    url: string | null;
    name: string | null;
    shortName: string | null;
    display: string | null;
    iconCount: number;
    themeColor: string | null;
  } | null;
  serviceWorker: { present: boolean; url: string | null } | null;
  faviconHash: { algorithm: "sha256"; hash: string; bytes: number; contentType: string } | null;
  sourceMaps: { count: number; examples: string[] };
  apiReferences: ApiReference[];
}

export interface SubdomainSurface {
  domain: string;
  source: "crt.sh";
  fetchedAt: string;
  fromCache: boolean;
  totalFound: number;
  checkedCount: number;
  entries: SubdomainEntry[];
  error: LocalizedText | null;
}

export interface ScanResult {
  target: string;
  ownerVerified: OwnerVerifiedInfo | null;
  deepScan: boolean;
  finalUrl: string;
  httpStatus: number;
  scannedAt: string;
  durationMs: number | null;
  pageTitle: string | null;
  faviconUrl: string | null;
  serverHeader: string | null;
  assetCount: number;
  assetChecksCount: number;
  redirectChain: { url: string; status: number }[];
  securityHeaders: SecurityHeader[];
  tls: TlsInfo | null;
  thirdPartyScripts: ThirdPartyScript[];
  securityTxt: SecurityTxt | null;
  sitemap: SitemapInfo | null;
  partialReport: boolean;
  partialReason: LocalizedText | null;
  dns: DnsInfo | null;
  cookies: CookieInfo[];
  cors: CorsInfo | null;
  mixedContent: MixedContentInfo | null;
  cdnWaf: CdnWafInfo[];
  surfaceScore: SurfaceScore | null;
  bundleAnalysis: BundleAnalysisInfo | null;
  publicSurface: PublicSurface | null;
  render: RenderInfo | null;
  subdomains: SubdomainSurface | null;
  verdict: "danger" | "possible" | "safe" | "unverified";
  // Deep check / pentest starter: posture findings + priority queue.
  // Null only on legacy stored reports from before this layer existed.
  deepCheck: DeepCheck | null;
  findings: Finding[];
  components: Component[];
  notes: LocalizedText[];
  kevChecked: boolean;
  epssChecked: boolean;
}

export interface PartialScan {
  target: string;
  ownerVerified?: OwnerVerifiedInfo | null;
  deepScan?: boolean;
  finalUrl: string;
  httpStatus: number;
  startedAtMs: number;
  elapsedMs: number;
  pageTitle: string | null;
  faviconUrl: string | null;
  faviconData: { base64: string; contentType: string } | null;
  serverHeader: string | null;
  assetCount: number;
  assetChecksCount: number;
  redirectChain: { url: string; status: number }[];
  securityHeaders: SecurityHeader[];
  tls: TlsInfo | null;
  thirdPartyScripts: ThirdPartyScript[];
  securityTxt: SecurityTxt | null;
  sitemap: SitemapInfo | null;
  partialReport: boolean;
  partialReason: LocalizedText | null;
  dns: DnsInfo | null;
  cookies: CookieInfo[];
  cors: CorsInfo | null;
  mixedContent: MixedContentInfo | null;
  cdnWaf: CdnWafInfo[];
  bundleAnalysis: BundleAnalysisInfo | null;
  publicSurface?: PublicSurface | null;
  // Manifest/service-worker URLs referenced by the page (stage-2 internal).
  manifestUrl?: string | null;
  serviceWorkerUrl?: string | null;
  render?: RenderInfo | null;
  // Deep-check evidence collected from already-fetched pages/bundles.
  pageSignals?: PageSignals | null;
  secretHits?: SecretHit[];
  httpRedirect?: HttpRedirectInfo | null;
  ownerFindings?: PostureFinding[];
  xPoweredBy?: string | null;
  components: Component[];
  assetChecks: AssetCheck[];
  wpEvidence: { version: string; source: LocalizedText }[];
  notes: LocalizedText[];
}

export interface AssetCheck {
  type: "js-banner" | "css-banner" | "wp-readme" | "wp-theme-css" | "wp-json" | "wp-core-readme" | "wp-feed" | "js-bundle";
  url: string;
  componentName: string;
}

export class ScanError extends Error {
  readonly localized: LocalizedText;

  constructor(message: LocalizedText | string) {
    super(typeof message === "string" ? message : message.en);
    this.name = "ScanError";
    this.localized = typeof message === "string" ? tx(message, message) : message;
  }
}

const UA = "CELAH/0.1 (+https://github.com/faudzanulhakim/celah-coys)";
// The exact user agent every CELAH fetch sends, shown as-is
// in the owner-mode WAF allowlist guide. Never swapped to
// impersonate a browser, including on verified-owner deep scans.
export const CELAH_USER_AGENT = UA;
const VERSION_RX = /\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?/;

// ---------- Target validation (anti-SSRF) ----------

function ipv4Parts(ip: string): number[] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  return nums.every((n) => Number.isInteger(n) && n >= 0 && n <= 255) ? nums : null;
}

function isPrivateIpv4(ip: string, allowProxyPlaceholder: boolean): boolean {
  const p = ipv4Parts(ip);
  if (!p) return true;
  const [a = 0, b = 0, c = 0] = p;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  // 198.18.0.0/15 is the benchmarking range, not public: rejected.
  // The only exception is when the operator enables
  // CELAH_ALLOW_PROXY_PLACEHOLDER=1 in an environment whose DNS really
  // returns egress-proxy placeholders (not for ordinary public deploys).
  if (a === 198 && (b === 18 || b === 19)) {
    return !(allowProxyPlaceholder && process.env.CELAH_ALLOW_PROXY_PLACEHOLDER === "1");
  }
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  return false;
}

function isPrivateIp(ip: string, allowProxyPlaceholder: boolean): boolean {
  const lower = ip.toLowerCase();
  if (lower.includes(":")) {
    if (lower === "::1" || lower === "::") return true;
    if (lower.startsWith("fe8") || lower.startsWith("fe9") || lower.startsWith("fea") || lower.startsWith("feb")) return true;
    if (lower.startsWith("fc") || lower.startsWith("fd")) return true;
    if (lower.startsWith("ff")) return true;
    if (lower.startsWith("2001:db8")) return true;
    const mapped = lower.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped?.[1]) return isPrivateIpv4(mapped[1], allowProxyPlaceholder);
    return false;
  }
  return isPrivateIpv4(lower, allowProxyPlaceholder);
}

export function parseTarget(input: string): URL {
  const raw = input.trim();
  if (!raw) throw new ScanError(tx("Isi domain atau URL dulu.", "Enter a domain or URL first."));
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    throw new ScanError(tx(`"${raw}" bukan domain atau URL yang valid.`, `"${raw}" is not a valid domain or URL.`));
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ScanError(tx("Hanya http dan https yang bisa di-scan.", "Only http and https can be scanned."));
  }
  if (url.username || url.password) {
    throw new ScanError(tx("URL dengan kredensial tidak diterima.", "URLs with credentials are not accepted."));
  }
  const host = url.hostname.toLowerCase();
  if (!host) throw new ScanError(tx("Domain tidak terbaca dari input itu.", "No domain could be read from that input."));
  const blockedSuffix = [".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".intranet"];
  if (host === "localhost" || blockedSuffix.some((s) => host.endsWith(s))) {
    throw new ScanError(tx(`${host} adalah target non-publik, ditolak. CELAH hanya men-scan domain publik.`, `${host} is a non-public target and was rejected. CELAH only scans public domains.`));
  }
  const isIpLiteral = ipv4Parts(host) !== null || host.includes(":");
  if (isIpLiteral) {
    if (isPrivateIp(host, false)) {
      throw new ScanError(tx(`${host} adalah alamat non-publik, ditolak. CELAH hanya men-scan domain publik.`, `${host} is a non-public address and was rejected. CELAH only scans public domains.`));
    }
  } else if (!host.includes(".")) {
    throw new ScanError(tx(`${host} bukan domain publik (tidak ada titik).`, `${host} is not a public domain (no dot).`));
  }
  url.hash = "";
  return url;
}

export type DnsResolver = (hostname: string) => Promise<string[]>;

// Headless-render request guard: exactly the same validation as
// safeFetch (http/https schemes, non-public hosts rejected, DNS must
// resolve to a public address). Used by the CDP intercept per request.
export async function assertPublicRenderUrl(url: URL, resolve: DnsResolver): Promise<void> {
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ScanError(tx("Skema non-http ditolak.", "Non-http scheme rejected."));
  }
  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal") ||
      host.endsWith(".lan") || host.endsWith(".home") || host.endsWith(".corp") || host.endsWith(".intranet")) {
    throw new ScanError(tx("Target non-publik ditolak.", "Non-public target rejected."));
  }
  if ((ipv4Parts(host) !== null || host.includes(":")) && isPrivateIp(host, false)) {
    throw new ScanError(tx("Alamat non-publik ditolak.", "Non-public address rejected."));
  }
  if (!host.includes(".") && ipv4Parts(host) === null && !host.includes(":")) {
    throw new ScanError(tx("Host bukan domain publik.", "Host is not a public domain."));
  }
  await assertPublicHost(url, resolve);
}

async function assertPublicHost(url: URL, resolve: DnsResolver): Promise<void> {
  const host = url.hostname.toLowerCase();
  if (ipv4Parts(host) !== null || host.includes(":")) return; // already checked by parseTarget / redirect handling
  let addresses: string[];
  try {
    addresses = await resolve(host);
  } catch {
    throw new ScanError(tx(`Domain ${host} tidak bisa di-resolve. Periksa ejaannya.`, `Domain ${host} could not be resolved. Check the spelling.`));
  }
  if (addresses.length === 0) {
    throw new ScanError(tx(`Domain ${host} tidak bisa di-resolve. Periksa ejaannya.`, `Domain ${host} could not be resolved. Check the spelling.`));
  }
  if (addresses.some((a) => isPrivateIp(a, true))) {
    throw new ScanError(tx(`${host} mengarah ke alamat non-publik, ditolak demi keamanan.`, `${host} resolves to a non-public address and was rejected for safety.`));
  }
}

// ---------- Safe fetch ----------

interface FetchResult {
  url: string;
  status: number;
  headers: Headers;
  body: string;
  bytes: Uint8Array;
  truncated: boolean;
  redirectChain: { url: string; status: number }[];
  setCookies: string[];
}

function setCookiesOf(headers: Headers): string[] {
  const getter = (headers as Headers & { getSetCookie?: () => string[] }).getSetCookie;
  if (typeof getter === "function") {
    try {
      return getter.call(headers);
    } catch {
      return [];
    }
  }
  const raw = headers.get("set-cookie");
  return raw ? [raw] : [];
}

async function readCapped(res: Response, maxBytes: number): Promise<{ body: string; bytes: Uint8Array; truncated: boolean }> {
  if (!res.body) {
    const text = await res.text();
    return { body: text, bytes: new TextEncoder().encode(text), truncated: false };
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        truncated = true;
        const keep = value.byteLength - (total - maxBytes);
        if (keep > 0) chunks.push(value.subarray(0, keep));
        await reader.cancel().catch(() => undefined);
        break;
      }
      chunks.push(value);
    }
  }
  const merged = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { body: new TextDecoder("utf-8", { fatal: false }).decode(merged), bytes: merged, truncated };
}

export async function safeFetch(
  startUrl: URL,
  resolve: DnsResolver,
  opts: { maxBytes: number; timeoutMs: number; maxRedirects?: number; headers?: Record<string, string>; method?: string },
): Promise<FetchResult> {
  let url = startUrl;
  const redirectChain: { url: string; status: number }[] = [];
  const setCookies: string[] = [];
  const maxRedirects = opts.maxRedirects ?? 5;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new ScanError(tx("Redirect ke skema non-http ditolak.", "Redirect to a non-http scheme rejected."));
    }
    const host = url.hostname.toLowerCase();
    if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
      throw new ScanError(tx("Redirect ke target non-publik ditolak.", "Redirect to a non-public target rejected."));
    }
    if ((ipv4Parts(host) !== null || host.includes(":")) && isPrivateIp(host, false)) {
      throw new ScanError(tx("Redirect ke alamat non-publik ditolak.", "Redirect to a non-public address rejected."));
    }
    await assertPublicHost(url, resolve);
    let res: Response;
    try {
      res = await fetch(url.toString(), {
        method: opts.method ?? "GET",
        redirect: "manual",
        headers: { "user-agent": UA, accept: "text/html,application/xhtml+xml,text/css,text/javascript,application/json,*/*;q=0.5", ...(opts.headers ?? {}) },
        signal: AbortSignal.timeout(opts.timeoutMs),
      });
    } catch (e) {
      if (e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError")) {
        throw new ScanError(tx(`${url.hostname} tidak merespons dalam ${Math.round(opts.timeoutMs / 1000)} detik (timeout).`, `${url.hostname} did not respond within ${Math.round(opts.timeoutMs / 1000)} seconds (timeout).`));
      }
      throw new ScanError(tx(`${url.hostname} tidak bisa dihubungi. Domain mungkin tidak aktif atau menolak koneksi.`, `${url.hostname} could not be reached. The domain may be inactive or refusing connections.`));
    }
    // Rebinding detection: re-resolve after the fetch; if the address changed
    // to non-public, the response is discarded. Connection pinning is unavailable via
    // this runtime's fetch, so this is detection mitigation, not full prevention.
    await assertPublicHost(url, resolve);
    redirectChain.push({ url: url.toString(), status: res.status });
    setCookies.push(...setCookiesOf(res.headers));
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      if (!location) {
        const { body, bytes, truncated } = await readCapped(res, opts.maxBytes);
        return { url: url.toString(), status: res.status, headers: res.headers, body, bytes, truncated, redirectChain, setCookies };
      }
      if (maxRedirects === 0) {
        // No-follow probe (http->https redirect / owner exposed-file
        // checks): return the redirect response itself as evidence.
        const { body, bytes, truncated } = await readCapped(res, opts.maxBytes);
        return { url: url.toString(), status: res.status, headers: res.headers, body, bytes, truncated, redirectChain, setCookies };
      }
      if (hop === maxRedirects) throw new ScanError(tx("Terlalu banyak redirect dari target.", "Too many redirects from the target."));
      url = new URL(location, url);
      continue;
    }
    const { body, bytes, truncated } = await readCapped(res, opts.maxBytes);
    return { url: url.toString(), status: res.status, headers: res.headers, body, bytes, truncated, redirectChain, setCookies };
  }
  throw new ScanError(tx("Terlalu banyak redirect dari target.", "Too many redirects from the target."));
}

// ---------- Public-file surface + API references ----------
// Pure parsers (no network): robots.txt, manifest, API references
// referenced by the HTML/bundles themselves. API references are only recorded;
// endpoints are not called, no payloads/introspection.

export function parseRobots(body: string, baseUrl: string): NonNullable<PublicSurface["robots"]> {
  const sitemaps: string[] = [];
  let disallowCount = 0;
  let allowCount = 0;
  let crawlDelay: string | null = null;
  for (const line of body.split(/\r?\n/)) {
    const m = line.match(/^\s*(sitemap|disallow|allow|crawl-delay)\s*:\s*(\S.*)?$/i);
    if (!m) continue;
    const key = m[1]!.toLowerCase();
    const value = (m[2] ?? "").trim();
    if (key === "sitemap" && value) {
      try { sitemaps.push(new URL(value, baseUrl).toString()); } catch { /* ignore */ }
    } else if (key === "disallow" && value) disallowCount += 1;
    else if (key === "allow" && value) allowCount += 1;
    else if (key === "crawl-delay" && value) crawlDelay = value.slice(0, 20);
  }
  return {
    present: true,
    url: new URL("/robots.txt", baseUrl).toString(),
    sitemaps: [...new Set(sitemaps)].slice(0, 10),
    disallowCount, allowCount, crawlDelay,
  };
}

export function parseManifest(body: string, url: string): NonNullable<PublicSurface["manifest"]> | null {
  try {
    const data = JSON.parse(body) as Record<string, unknown>;
    if (!data || typeof data !== "object") return null;
    const str = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim().slice(0, 120) : null);
    const icons = Array.isArray(data.icons) ? data.icons.length : 0;
    if (!str(data.name) && !str(data.short_name) && icons === 0) return null;
    return {
      present: true, url,
      name: str(data.name), shortName: str(data.short_name),
      display: str(data.display), iconCount: icons,
      themeColor: str(data.theme_color),
    };
  } catch {
    return null;
  }
}

function cleanApiUrl(raw: string, base: URL): string | null {
  try {
    const u = new URL(raw, base);
    if (u.protocol !== "http:" && u.protocol !== "https:" && u.protocol !== "ws:" && u.protocol !== "wss:") return null;
    // Query dropped: it may contain tokens; only host+path is recorded.
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return null;
  }
}

// API references from text the site itself references (HTML/bundles).
// Methods only from readable call patterns (fetch/axios/XHR);
// the rest null. GraphQL is recorded for existence, not introspected.
export function extractApiReferences(text: string, baseUrl: string, source: LocalizedText): ApiReference[] {
  const base = new URL(baseUrl);
  const out = new Map<string, ApiReference>();
  const add = (kind: ApiReference["kind"], method: string | null, raw: string) => {
    const url = cleanApiUrl(raw, base);
    if (!url) return;
    const key = `${kind}|${method ?? ""}|${url}`;
    if (!out.has(key) && out.size < 30) out.set(key, { kind, method, url, source });
  };
  const classify = (raw: string): ApiReference["kind"] =>
    /^wss?:/i.test(raw) ? "websocket" : /graphql/i.test(raw) ? "graphql" : "rest";
  // fetch("...") / fetch('...', { method: "POST" })
  for (const m of text.matchAll(/\bfetch\(\s*["'`]([^"'`\s]{2,300})["'`]([^)]{0,200})\)/g)) {
    const raw = m[1]!;
    if (!/(wss?:\/\/|graphql|\/api\/|\/rest\/|\/wp-json|^https?:\/\/api\.)/i.test(raw)) continue;
    const method = m[2]?.match(/method\s*:\s*["']([A-Za-z]+)["']/)?.[1]?.toUpperCase() ?? "GET";
    add(classify(raw), method, raw);
  }
  // axios.get/post/...("...") and $.ajax({url:..., type:...})
  for (const m of text.matchAll(/\baxios\.(get|post|put|patch|delete|head|options)\(\s*["'`]([^"'`\s]{2,300})["'`]/gi)) {
    if (!/(graphql|\/api\/|\/rest\/|\/wp-json|^https?:\/\/api\.)/i.test(m[2]!)) continue;
    add(classify(m[2]!), m[1]!.toUpperCase(), m[2]!);
  }
  for (const m of text.matchAll(/\$\.ajax\(\{[^}]{0,300}?url\s*:\s*["'`]([^"'`\s]{2,300})["'`]([^}]{0,200})\}/g)) {
    const method = m[2]?.match(/(?:type|method)\s*:\s*["']([A-Za-z]+)["']/)?.[1]?.toUpperCase() ?? "GET";
    add(classify(m[1]!), method, m[1]!);
  }
  // new WebSocket("wss://...")
  for (const m of text.matchAll(/new\s+WebSocket\(\s*["'`](wss?:\/\/[^"'`\s]{2,300})["'`]/g)) {
    add("websocket", null, m[1]!);
  }
  // Attributes/configuration pointing at the site's own API/GraphQL endpoints.
  for (const m of text.matchAll(/["'`](\/(?:api|rest|graphql|wp-json)(?:\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?)["'`]/g)) {
    add(classify(m[1]!), null, m[1]!);
  }
  for (const m of text.matchAll(/["'`](https?:\/\/[^"'`\s]{2,300}?\/(?:api|rest|graphql)(?:\/[^"'`\s]*)?)["'`]/g)) {
    add(classify(m[1]!), null, m[1]!);
  }
  return [...out.values()];
}

export function mergeApiReferences(partial: PartialScan, refs: ApiReference[]): void {
  partial.publicSurface ??= {
    robots: null, manifest: null, serviceWorker: null,
    faviconHash: null, sourceMaps: { count: 0, examples: [] }, apiReferences: [],
  };
  const seen = new Set(partial.publicSurface.apiReferences.map((r) => `${r.kind}|${r.method ?? ""}|${r.url}`));
  for (const ref of refs) {
    const key = `${ref.kind}|${ref.method ?? ""}|${ref.url}`;
    if (!seen.has(key) && partial.publicSurface.apiReferences.length < 30) {
      partial.publicSurface.apiReferences.push(ref);
      seen.add(key);
    }
  }
}

// Interesting-subdomain ranking from public facts only.
export function rankSubdomainInterest(entry: SubdomainEntry): { interesting: boolean; reasons: LocalizedText[] } {
  const reasons: LocalizedText[] = [];
  if (entry.checked && entry.status !== null && entry.status < 400) reasons.push(tx(`hidup (HTTP ${entry.status})`, `live (HTTP ${entry.status})`));
  if (entry.stack.some((x) => /\d+\.\d+/.test(x))) reasons.push(tx("stack berversi terbaca", "versioned stack readable"));
  if (entry.title && /\b(admin|login|sign in|dashboard|portal|wp-admin)\b/i.test(entry.title)) {
    reasons.push(tx("judul publik admin/login", "public admin/login title"));
  }
  if (/^(admin|login|auth|portal|dashboard|api|dev|staging|test|beta)\./i.test(entry.name)) {
    reasons.push(tx("nama subdomain sensitif tercatat di CT log", "sensitive subdomain name recorded in the CT log"));
  }
  return { interesting: reasons.length > 0, reasons };
}

// ---------- Stage-1 fingerprint: homepage ----------

// Framework/library detection catalog from asset file names & paths.
// Anti-false-positive rule: a token must appear as a path segment or
// characteristic file name (not a free substring); short/generic tokens
// (vue, react, d3, three, ...) must be in the file name or a versioned pattern
// token@version / /token/version/. Versions only from that versioned pattern,
// a ?ver= query, or a file banner (stage 2). Order: specific first
// (jquery-ui before jquery, vue-router before vue, etc.).
interface LibDef {
  name: string;
  npm: string | null;
  kind: "library" | "framework";
  tokens: string[];
  bannerRx?: RegExp;
  strictFile?: boolean; // token must be in the file name / versioned pattern
  cssOk?: boolean; // may match from a CSS <link>
}

const LIB_DEFS: LibDef[] = [
  // Framework frontend
  { name: "Angular", npm: "@angular/core", kind: "framework", tokens: ["@angular/core", "@angular"] },
  { name: "AngularJS", npm: "angular", kind: "framework", tokens: ["angularjs", "angular"], bannerRx: /AngularJS v(\d+\.\d+\.\d+)/, strictFile: true },
  { name: "Vue Router", npm: "vue-router", kind: "library", tokens: ["vue-router"] },
  { name: "Vuex", npm: "vuex", kind: "library", tokens: ["vuex"], bannerRx: /Vuex v(\d+\.\d+\.\d+)/ },
  { name: "Pinia", npm: "pinia", kind: "library", tokens: ["pinia"] },
  { name: "Vue", npm: "vue", kind: "framework", tokens: ["vue"], bannerRx: /Vue\.js v(\d+\.\d+\.\d+)/, strictFile: true },
  { name: "React", npm: "react", kind: "framework", tokens: ["react-dom", "react"], bannerRx: /React v(\d+\.\d+\.\d+)/, strictFile: true },
  { name: "Svelte", npm: "svelte", kind: "framework", tokens: ["svelte"] },
  { name: "Preact", npm: "preact", kind: "framework", tokens: ["preact"] },
  { name: "Lit", npm: "lit", kind: "framework", tokens: ["lit-html", "lit-element", "@lit", "lit"], strictFile: true },
  { name: "Solid", npm: "solid-js", kind: "framework", tokens: ["solid-js"] },
  { name: "Alpine.js", npm: "alpinejs", kind: "framework", tokens: ["alpinejs", "alpine"], strictFile: true },
  { name: "HTMX", npm: "htmx.org", kind: "framework", tokens: ["htmx.org", "htmx"], bannerRx: /version\s*[:=]\s*["'](\d+\.\d+\.\d+)["']/ },
  { name: "Ember", npm: "ember-source", kind: "framework", tokens: ["ember-source", "ember"], bannerRx: /VERSION\s*=\s*['"](\d+\.\d+\.\d+)['"]/, strictFile: true },
  { name: "Backbone", npm: "backbone", kind: "framework", tokens: ["backbone"], bannerRx: /Backbone\.js (\d+\.\d+\.\d+)/ },
  { name: "Qwik", npm: "@builder.io/qwik", kind: "framework", tokens: ["@builder.io/qwik", "qwik"] },
  { name: "Remix", npm: "@remix-run/react", kind: "framework", tokens: ["@remix-run/react", "@remix-run"] },
  { name: "Redux", npm: "redux", kind: "library", tokens: ["redux"], strictFile: true },
  // Popular JS libraries
  { name: "jQuery UI", npm: "jquery-ui", kind: "library", tokens: ["jquery-ui", "jqueryui"], bannerRx: /jQuery UI - v(\d+\.\d+\.\d+)/, cssOk: true },
  { name: "jQuery", npm: "jquery", kind: "library", tokens: ["jquery"], bannerRx: /jQuery v(\d+\.\d+\.\d+)/ },
  { name: "Lodash", npm: "lodash", kind: "library", tokens: ["lodash"], bannerRx: /(?:lodash[^\n]{0,40}?|VERSION\s*=\s*['"])(\d+\.\d+\.\d+)/i },
  { name: "Underscore", npm: "underscore", kind: "library", tokens: ["underscore"], bannerRx: /(?:Underscore\.js |VERSION\s*=\s*['"])(\d+\.\d+\.\d+)/ },
  { name: "Moment", npm: "moment", kind: "library", tokens: ["moment-with-locales", "moment"], bannerRx: /version\s*=\s*['"](\d+\.\d+\.\d+)['"]/, strictFile: true },
  { name: "Axios", npm: "axios", kind: "library", tokens: ["axios"], bannerRx: /VERSION\s*=\s*["'](\d+\.\d+\.\d+)["']/ },
  { name: "Bootstrap", npm: "bootstrap", kind: "library", tokens: ["bootstrap"], bannerRx: /Bootstrap v(\d+\.\d+\.\d+)/, cssOk: true },
  { name: "Popper", npm: "@popperjs/core", kind: "library", tokens: ["@popperjs/core", "popperjs"] },
  { name: "Popper", npm: "popper.js", kind: "library", tokens: ["popper"], strictFile: true },
  { name: "Swiper", npm: "swiper", kind: "library", tokens: ["swiper"], bannerRx: /Swiper (\d+\.\d+\.\d+)/, cssOk: true },
  { name: "GSAP", npm: "gsap", kind: "library", tokens: ["gsap"], bannerRx: /GSAP (\d+\.\d+\.\d+)/ },
  { name: "Three.js", npm: "three", kind: "library", tokens: ["threejs", "three"], bannerRx: /REVISION\s*=\s*['"](\d+)['"]/, strictFile: true },
  { name: "D3", npm: "d3", kind: "library", tokens: ["d3"], bannerRx: /(?:d3js\.org v|d3 v)(\d+\.\d+\.\d+)/, strictFile: true },
  { name: "Chart.js", npm: "chart.js", kind: "library", tokens: ["chart.js", "chartjs"], bannerRx: /Chart\.js v(\d+\.\d+\.\d+)/ },
  { name: "Leaflet", npm: "leaflet", kind: "library", tokens: ["leaflet"], bannerRx: /Leaflet (\d+\.\d+\.\d+)/, cssOk: true },
  { name: "Video.js", npm: "video.js", kind: "library", tokens: ["video.js", "videojs"], bannerRx: /Video\.js (\d+\.\d+\.\d+)/, cssOk: true },
  { name: "CKEditor", npm: "ckeditor4", kind: "library", tokens: ["ckeditor"], bannerRx: /CKEditor (\d+\.\d+\.\d+)/ },
  { name: "TinyMCE", npm: "tinymce", kind: "library", tokens: ["tinymce"], bannerRx: /TinyMCE version (\d+\.\d+\.\d+)/ },
  { name: "DOMPurify", npm: "dompurify", kind: "library", tokens: ["dompurify", "purify"], bannerRx: /DOMPurify (\d+\.\d+\.\d+)/, strictFile: true },
  { name: "Handlebars", npm: "handlebars", kind: "library", tokens: ["handlebars"], bannerRx: /handlebars v(\d+\.\d+\.\d+)/i },
  { name: "Mustache", npm: "mustache", kind: "library", tokens: ["mustache"], bannerRx: /version\s*=\s*["'](\d+\.\d+\.\d+)["']/ },
  { name: "Socket.IO", npm: "socket.io-client", kind: "library", tokens: ["socket.io-client", "socket.io"], bannerRx: /Socket\.IO (\d+\.\d+\.\d+)/ },
  { name: "Tailwind CSS", npm: "tailwindcss", kind: "library", tokens: ["tailwindcss", "tailwind"], bannerRx: /tailwindcss v(\d+\.\d+\.\d+)/, strictFile: true, cssOk: true },
  { name: "Font Awesome", npm: "@fortawesome/fontawesome-free", kind: "library", tokens: ["@fortawesome/fontawesome-free", "fontawesome", "font-awesome"], bannerRx: /Font Awesome Free (\d+\.\d+\.\d+)/, cssOk: true },
  // Modern libraries + UI kits (characteristic tokens, not bare vendor substrings)
  { name: "TanStack Query", npm: "@tanstack/react-query", kind: "library", tokens: ["@tanstack/react-query", "@tanstack/vue-query", "react-query"] },
  { name: "Zustand", npm: "zustand", kind: "library", tokens: ["zustand"], strictFile: true },
  { name: "MobX", npm: "mobx", kind: "library", tokens: ["mobx"], strictFile: true },
  { name: "RxJS", npm: "rxjs", kind: "library", tokens: ["rxjs"], strictFile: true },
  { name: "Day.js", npm: "dayjs", kind: "library", tokens: ["dayjs"], bannerRx: /dayjs v?(\d+\.\d+\.\d+)/i },
  { name: "date-fns", npm: "date-fns", kind: "library", tokens: ["date-fns"] },
  { name: "Zod", npm: "zod", kind: "library", tokens: ["zod"], strictFile: true },
  { name: "Framer Motion", npm: "framer-motion", kind: "library", tokens: ["framer-motion", "motion-dom"] },
  { name: "AOS", npm: "aos", kind: "library", tokens: ["aos"], bannerRx: /AOS (\d+\.\d+\.\d+)/, strictFile: true, cssOk: true },
  { name: "Splide", npm: "@splidejs/splide", kind: "library", tokens: ["@splidejs/splide", "splide"], cssOk: true },
  { name: "Glide.js", npm: "@glidejs/glide", kind: "library", tokens: ["@glidejs/glide", "glide"], strictFile: true, cssOk: true },
  { name: "Tippy.js", npm: "tippy.js", kind: "library", tokens: ["tippy.js", "tippyjs"], cssOk: true },
  { name: "Flatpickr", npm: "flatpickr", kind: "library", tokens: ["flatpickr"], bannerRx: /flatpickr v(\d+\.\d+\.\d+)/i, cssOk: true },
  { name: "Select2", npm: "select2", kind: "library", tokens: ["select2"], bannerRx: /Select2 (\d+\.\d+\.\d+)/, cssOk: true },
  { name: "DataTables", npm: "datatables.net", kind: "library", tokens: ["datatables.net", "jquery.dataTables", "datatables"], cssOk: true },
  { name: "FullCalendar", npm: "@fullcalendar/core", kind: "library", tokens: ["@fullcalendar/core", "fullcalendar"], cssOk: true },
  { name: "ECharts", npm: "echarts", kind: "library", tokens: ["echarts"], bannerRx: /ECharts (\d+\.\d+\.\d+)/ },
  { name: "ApexCharts", npm: "apexcharts", kind: "library", tokens: ["apexcharts"], bannerRx: /ApexCharts v(\d+\.\d+\.\d+)/, cssOk: true },
  { name: "Highcharts", npm: "highcharts", kind: "library", tokens: ["highcharts"], bannerRx: /Highcharts (\d+\.\d+\.\d+)/ },
  { name: "MapLibre GL", npm: "maplibre-gl", kind: "library", tokens: ["maplibre-gl"], cssOk: true },
  { name: "OpenLayers", npm: "ol", kind: "library", tokens: ["openlayers", "ol"], strictFile: true, cssOk: true },
  { name: "Monaco Editor", npm: "monaco-editor", kind: "library", tokens: ["monaco-editor", "vs/editor/editor.main"] },
  { name: "CodeMirror", npm: "codemirror", kind: "library", tokens: ["codemirror"], bannerRx: /CodeMirror (\d+\.\d+\.\d+)/, cssOk: true },
  { name: "Quill", npm: "quill", kind: "library", tokens: ["quill"], bannerRx: /Quill Editor v(\d+\.\d+\.\d+)/, strictFile: true, cssOk: true },
  { name: "Plyr", npm: "plyr", kind: "library", tokens: ["plyr"], bannerRx: /Plyr (\d+\.\d+\.\d+)/, strictFile: true, cssOk: true },
  { name: "Hls.js", npm: "hls.js", kind: "library", tokens: ["hls.js", "hlsjs"] },
  { name: "PDF.js", npm: "pdfjs-dist", kind: "library", tokens: ["pdfjs-dist", "pdf.js", "pdf.worker"], cssOk: true },
  { name: "SweetAlert2", npm: "sweetalert2", kind: "library", tokens: ["sweetalert2", "sweetalert"], cssOk: true },
  { name: "Toastr", npm: "toastr", kind: "library", tokens: ["toastr"], strictFile: true, cssOk: true },
  { name: "Parsley", npm: "parsleyjs", kind: "library", tokens: ["parsleyjs", "parsley"] },
  { name: "Reveal.js", npm: "reveal.js", kind: "library", tokens: ["reveal.js", "revealjs"], cssOk: true },
  { name: "Mermaid", npm: "mermaid", kind: "library", tokens: ["mermaid"], bannerRx: /mermaid (\d+\.\d+\.\d+)/i, strictFile: true },
];

function escapeRx(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Version from versioned path patterns: token@1.2.3, /token/1.2.3/, token-1.2.3.
function versionFromPath(pathLower: string, token: string): string | null {
  const t = escapeRx(token);
  const patterns = [
    new RegExp(`${t}@(\\d+\\.\\d+\\.\\d+(?:[-+][0-9A-Za-z.-]+)?)`),
    new RegExp(`/${t}(?:\\.js)?/(\\d+\\.\\d+(?:\\.\\d+)?)/`),
    new RegExp(`(?:^|[/._-])${t}[-.](\\d+\\.\\d+\\.\\d+)`),
    new RegExp(`${t}[-.](\\d+\\.\\d+)(?=[-./]|$)`),
  ];
  for (const rx of patterns) {
    const m = pathLower.match(rx);
    if (m?.[1]) return m[1];
  }
  return null;
}

function libMatchesPath(def: LibDef, pathLower: string): { token: string; version: string | null } | null {
  const filename = pathLower.split("/").pop() ?? pathLower;
  for (const token of def.tokens) {
    const t = escapeRx(token);
    const version = versionFromPath(pathLower, token);
    if (version) return { token, version };
    const segRx = new RegExp(`(^|[/._@-])${t}([/._@-]|$)`);
    if (def.strictFile) {
      if (segRx.test(filename)) return { token, version: null };
    } else if (segRx.test(pathLower)) {
      return { token, version: null };
    }
  }
  return null;
}

const NO_CVE_NOTE = (name: string): LocalizedText => tx(`Sumber advisory CVE ${name} belum tersedia di CELAH; belum terverifikasi, bukan aman.`, `No ${name} CVE advisory source is available in CELAH yet; unverified, not safe.`);
const NO_VERSION_NOTE = tx("Versi tidak terekspos dari permukaan publik; CVE tidak diklaim.", "Version is not exposed on the public surface; no CVE is claimed.");

function upsertComponent(list: Component[], comp: Component): void {
  const existing = list.find((c) => c.name === comp.name && c.kind === comp.kind);
  if (!existing) {
    list.push(comp);
    return;
  }
  // Strongest evidence wins: version confidence, then whether a version exists.
  const rank = (c: Component) =>
    (c.versionConfidence === "strong" ? 4 : c.versionConfidence === "medium" ? 2 : 0) + (c.version ? 1 : 0);
  if (rank(comp) > rank(existing)) {
    const npmPackage = comp.npmPackage ?? existing.npmPackage;
    const slug = comp.slug ?? existing.slug ?? null;
    const eol = comp.eol ?? existing.eol ?? null;
    Object.assign(existing, comp, { npmPackage, slug, eol });
  } else {
    if (!existing.npmPackage && comp.npmPackage) existing.npmPackage = comp.npmPackage;
    if (!existing.slug && comp.slug) existing.slug = comp.slug;
    if (!existing.eol && comp.eol) existing.eol = comp.eol;
  }
}

function prettySlug(slug: string): string {
  return slug
    .split("-")
    .map((w) => (w ? w[0]!.toUpperCase() + w.slice(1) : w))
    .join(" ");
}

const SECURITY_HEADERS = [
  "strict-transport-security",
  "content-security-policy",
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "permissions-policy",
  "cross-origin-opener-policy",
  "cross-origin-embedder-policy",
] as const;

// Characteristic HTML markers: attributes/globals only that framework writes.
// Short substrings/bare vendor names are not used; every pattern below
// is a long characteristic string.
const HTML_MARKERS: {
  rx: RegExp; name: string; kind: Component["kind"]; npm: string | null;
  evidence: LocalizedText; versionGroup?: boolean;
}[] = [
  { rx: /ng-version=["'](\d+\.\d+\.\d+)["']/, name: "Angular", kind: "framework", npm: "@angular/core", evidence: tx("Atribut ng-version pada elemen root Angular", "ng-version attribute on the Angular root element"), versionGroup: true },
  { rx: /_nghost-[a-z0-9-]+/, name: "Angular", kind: "framework", npm: "@angular/core", evidence: tx("Atribut _nghost- khas Angular di DOM", "_nghost- attribute characteristic of Angular in the DOM") },
  { rx: /\bng-app=/, name: "AngularJS", kind: "framework", npm: "angular", evidence: tx("Atribut ng-app khas AngularJS", "ng-app attribute characteristic of AngularJS") },
  { rx: /data-reactroot|data-reactid=/, name: "React", kind: "framework", npm: "react", evidence: tx("Atribut data-reactroot/data-reactid khas React", "data-reactroot/data-reactid attribute characteristic of React") },
  { rx: /data-v-app/, name: "Vue", kind: "framework", npm: "vue", evidence: tx("Atribut data-v-app khas mount Vue 3", "data-v-app attribute characteristic of a Vue 3 mount") },
  { rx: /window\.__NUXT__|__NUXT__\s*=|data-n-head/, name: "Nuxt", kind: "framework", npm: "nuxt", evidence: tx("Global __NUXT__/data-n-head khas Nuxt", "Global __NUXT__/data-n-head characteristic of Nuxt") },
  { rx: /__NEXT_DATA__|self\.__next_f/, name: "Next.js", kind: "framework", npm: "next", evidence: tx("Global __NEXT_DATA__/__next_f khas Next.js", "Global __NEXT_DATA__/__next_f characteristic of Next.js") },
  { rx: /data-sveltekit/, name: "SvelteKit", kind: "framework", npm: "@sveltejs/kit", evidence: tx("Atribut data-sveltekit khas SvelteKit", "data-sveltekit attribute characteristic of SvelteKit") },
  { rx: /data-svelte-h/, name: "Svelte", kind: "framework", npm: "svelte", evidence: tx("Atribut data-svelte-h khas Svelte", "data-svelte-h attribute characteristic of Svelte") },
  { rx: /<astro-island|data-astro-cid/, name: "Astro", kind: "framework", npm: "astro", evidence: tx("Elemen <astro-island>/data-astro-cid khas Astro", "<astro-island>/data-astro-cid element characteristic of Astro") },
  { rx: /id=["']___gatsby["']/, name: "Gatsby", kind: "framework", npm: "gatsby", evidence: tx("Elemen #___gatsby khas Gatsby", "#___gatsby element characteristic of Gatsby") },
  { rx: /__remixContext|__remixManifest/, name: "Remix", kind: "framework", npm: "@remix-run/react", evidence: tx("Global __remixContext khas Remix", "Global __remixContext characteristic of Remix") },
  { rx: /class=["'][^"']*\bember-(view|application)\b/, name: "Ember", kind: "framework", npm: "ember-source", evidence: tx("Class ember-view/ember-application khas Ember", "Class ember-view/ember-application characteristic of Ember") },
  { rx: /\bx-data=/, name: "Alpine.js", kind: "framework", npm: "alpinejs", evidence: tx("Atribut x-data khas Alpine.js", "x-data attribute characteristic of Alpine.js") },
  { rx: /\bhx-(get|post|put|patch|delete|trigger)=/, name: "HTMX", kind: "framework", npm: "htmx.org", evidence: tx("Atribut hx-* khas HTMX", "hx-* attribute characteristic of HTMX") },
  { rx: /q:version=["'](\d+\.\d+\.\d+)["']/, name: "Qwik", kind: "framework", npm: "@builder.io/qwik", evidence: tx("Atribut q:version pada container Qwik", "q:version attribute on the Qwik container"), versionGroup: true },
  { rx: /q:container/, name: "Qwik", kind: "framework", npm: "@builder.io/qwik", evidence: tx("Atribut q:container khas Qwik", "q:container attribute characteristic of Qwik") },
  { rx: /_\$HY\s*=/, name: "Solid", kind: "framework", npm: "solid-js", evidence: tx("Global _$HY khas hidrasi Solid", "Global _$HY characteristic of Solid hydration") },
  { rx: /__REDUX_DEVTOOLS/, name: "Redux", kind: "library", npm: "redux", evidence: tx("Global __REDUX_DEVTOOLS khas Redux", "Global __REDUX_DEVTOOLS characteristic of Redux") },
  { rx: /--tw-(translate|rotate|scale|shadow|ring|backdrop)-/, name: "Tailwind CSS", kind: "library", npm: "tailwindcss", evidence: tx("Variabel CSS --tw-* khas output Tailwind CSS", "CSS variables --tw-* characteristic of Tailwind CSS output") },
  { rx: /class=["'][^"']*\bfa-(solid|regular|brands)\s+fa-/, name: "Font Awesome", kind: "library", npm: "@fortawesome/fontawesome-free", evidence: tx("Class ikon fa-solid/fa-brands khas Font Awesome", "fa-solid/fa-brands icon classes characteristic of Font Awesome") },
  { rx: /webpackChunk|__webpack_require__|webpackJsonp/, name: "Webpack", kind: "build", npm: null, evidence: tx("Global webpackChunk/__webpack_require__ khas bundle Webpack", "Global webpackChunk/__webpack_require__ characteristic of a Webpack bundle") },
  { rx: /parcelRequire/, name: "Parcel", kind: "build", npm: null, evidence: tx("Global parcelRequire khas bundle Parcel", "Global parcelRequire characteristic of a Parcel bundle") },
  { rx: /\/@vite\/client/, name: "Vite", kind: "build", npm: null, evidence: tx("Client HMR /@vite/client khas Vite", "Client HMR /@vite/client characteristic of Vite") },
  { rx: /drupalSettings|data-drupal-selector/, name: "Drupal", kind: "cms", npm: null, evidence: tx("drupalSettings/data-drupal-selector khas Drupal", "drupalSettings/data-drupal-selector characteristic of Drupal") },
  { rx: /[?&]option=com_[a-z]+/, name: "Joomla", kind: "cms", npm: null, evidence: tx("Parameter option=com_* khas Joomla", "option=com_* parameter characteristic of Joomla") },
  { rx: /Mage\.Cookies|Magento_[A-Za-z]+/, name: "Magento", kind: "cms", npm: null, evidence: tx("Global Mage.Cookies/modul Magento_* khas Magento", "Mage.Cookies global / Magento_* modulees characteristic of Magento") },
  { rx: /Shopify\.theme|myshopify\.com/, name: "Shopify", kind: "cms", npm: null, evidence: tx("Global Shopify.theme/domain myshopify.com khas Shopify", "Shopify.theme global / myshopify.com domain characteristic of Shopify") },
  { rx: /name=["']csrfmiddlewaretoken["']/, name: "Django", kind: "framework", npm: null, evidence: tx("Field csrfmiddlewaretoken khas Django", "Field csrfmiddlewaretoken characteristic of Django") },
  { rx: /name=["']csrf-param["']\s+content=["']authenticity_token["']/, name: "Ruby on Rails", kind: "framework", npm: null, evidence: tx("Meta csrf-param authenticity_token khas Ruby on Rails", "Meta csrf-param authenticity_token characteristic of Ruby on Rails") },
  { rx: /name=["']__VIEWSTATE["']/, name: "ASP.NET", kind: "framework", npm: null, evidence: tx("Field __VIEWSTATE khas ASP.NET Web Forms", "Field __VIEWSTATE characteristic of ASP.NET Web Forms") },
  { rx: /class=["'][^"']*\bsf-toolbar\b|\/_wdt\//, name: "Symfony", kind: "framework", npm: null, evidence: tx("Toolbar profiler sf-toolbar/_wdt khas Symfony", "Toolbar profiler sf-toolbar/_wdt characteristic of Symfony") },
  { rx: /YII_CSRF_TOKEN|\/yii\.js(\?|["'])/, name: "Yii", kind: "framework", npm: null, evidence: tx("Token YII_CSRF_TOKEN/aset yii.js khas Yii", "YII_CSRF_TOKEN token / yii.js asset characteristic of Yii") },
  { rx: /id=["']__docusaurus["']/, name: "Docusaurus", kind: "framework", npm: "@docusaurus/core", evidence: tx("Elemen #__docusaurus khas Docusaurus", "#__docusaurus element characteristic of Docusaurus") },
  { rx: /data-wf-page=|data-wf-site=/, name: "Webflow", kind: "cms", npm: null, evidence: tx("Atribut data-wf-page/data-wf-site khas Webflow", "data-wf-page/data-wf-site attribute characteristic of Webflow") },
  { rx: /static\.parastorage\.com|_wixCssStates|wix-warmup-data/, name: "Wix", kind: "cms", npm: null, evidence: tx("Aset static.parastorage.com/global Wix khas Wix", "static.parastorage.com assets / Wix globals characteristic of Wix") },
  { rx: /static1\.squarespace\.com|Static\.SQUARESPACE_CONTEXT/, name: "Squarespace", kind: "cms", npm: null, evidence: tx("Aset static1.squarespace.com/SQUARESPACE_CONTEXT khas Squarespace", "static1.squarespace.com/SQUARESPACE_CONTEXT asset characteristic of Squarespace") },
  { rx: /framerusercontent\.com|data-framer-name=/, name: "Framer", kind: "cms", npm: null, evidence: tx("Aset framerusercontent.com/data-framer-name khas Framer", "framerusercontent.com/data-framer-name asset characteristic of Framer") },
  { rx: /wire:id=|livewire\.js|wire:snapshot/, name: "Laravel Livewire", kind: "framework", npm: null, evidence: tx("Atribut wire:id/wire:snapshot khas Laravel Livewire", "wire:id/wire:snapshot attribute characteristic of Laravel Livewire") },
  { rx: /data-page=["']\{&quot;component&quot;/, name: "Inertia.js", kind: "framework", npm: "@inertiajs/core", evidence: tx("Atribut data-page JSON component khas Inertia.js", "data-page JSON component attribute characteristic of Inertia.js") },
  { rx: /data-phx-main|phx-click=/, name: "Phoenix LiveView", kind: "framework", npm: null, evidence: tx("Atribut data-phx-main/phx-click khas Phoenix LiveView", "data-phx-main/phx-click attribute characteristic of Phoenix LiveView") },
  { rx: /_blazor\/|blazor\.webassembly\.js|blazor\.server\.js/, name: "Blazor", kind: "framework", npm: null, evidence: tx("Aset _blazor/blazor.*.js khas Blazor", "_blazor/blazor.*.js asset characteristic of Blazor") },
  { rx: /VAADIN\/|vaadin-[a-z-]+/, name: "Vaadin", kind: "framework", npm: null, evidence: tx("Aset VAADIN/komponen vaadin-* khas Vaadin", "VAADIN/components vaadin-* asset characteristic of Vaadin") },
  { rx: /\/typo3conf\/|typo3temp\//, name: "TYPO3", kind: "cms", npm: null, evidence: tx("Path typo3conf/typo3temp khas TYPO3", "Path typo3conf/typo3temp characteristic of TYPO3") },
  { rx: /\/umbraco\/|umbraco\.cms/i, name: "Umbraco", kind: "cms", npm: null, evidence: tx("Path /umbraco/ khas Umbraco", "Path /umbraco/ characteristic of Umbraco") },
  { rx: /\/etc\.clientlibs\/|cq\.designer/i, name: "Adobe Experience Manager", kind: "cms", npm: null, evidence: tx("Path /etc.clientlibs/ khas Adobe Experience Manager", "Path /etc.clientlibs/ characteristic of Adobe Experience Manager") },
  { rx: /__NEXT_DATA__[^<]*"preview":true|contentful\.com\/spaces\//, name: "Contentful", kind: "cms", npm: null, evidence: tx("Referensi Contentful spaces API khas Contentful", "Contentful spaces API reference characteristic of Contentful") },
  { rx: /cdn\.sanity\.io\/(images|files)\//, name: "Sanity", kind: "cms", npm: null, evidence: tx("Aset cdn.sanity.io khas Sanity", "cdn.sanity.io asset characteristic of Sanity") },
  { rx: /id=["']app["'][^>]*data-server-rendered|__INITIAL_STATE__/, name: "Vue SSR", kind: "framework", npm: "vue", evidence: tx("data-server-rendered/__INITIAL_STATE__ khas Vue SSR", "data-server-rendered/__INITIAL_STATE__ characteristic of Vue SSR") },
  { rx: /data-turbo-track|Turbo\.session/, name: "Hotwire Turbo", kind: "framework", npm: "@hotwired/turbo", evidence: tx("Atribut data-turbo-track khas Hotwire Turbo", "data-turbo-track attribute characteristic of Hotwire Turbo") },
  { rx: /data-controller=["'][a-z-]+["'][^>]*data-action=/, name: "Stimulus", kind: "framework", npm: "@hotwired/stimulus", evidence: tx("Pasangan data-controller+data-action khas Stimulus", "data-controller+data-action pair characteristic of Stimulus") },
];


// Exposed third-party services: analytics, payment, chat, fonts,
// captcha, maps, video, search, auth, realtime. Patterns must be characteristic
// (loader host+path or a unique global), not bare vendor names.
// No version is claimed for services; their status is unverified.
export interface ServiceDef { name: string; category: string; rx: RegExp; evidence: LocalizedText }
export const SERVICE_DEFS: ServiceDef[] = [
  { name: "Google Tag Manager", category: "analytics", rx: /googletagmanager\.com\/gtm\.js\?id=GTM-/i, evidence: tx("Loader googletagmanager.com/gtm.js?id=GTM-*", "Loader googletagmanager.com/gtm.js?id=GTM-*") },
  { name: "Google Analytics", category: "analytics", rx: /googletagmanager\.com\/gtag\/js\?id=G-|google-analytics\.com\/(analytics|ga)\.js/i, evidence: tx("Loader gtag/js?id=G-* atau google-analytics.com/analytics.js", "Loader gtag/js?id=G-* or google-analytics.com/analytics.js") },
  { name: "Meta Pixel", category: "analytics", rx: /connect\.facebook\.net\/[a-z_]+\/fbevents\.js|fbq\(\s*['"]init['"]/i, evidence: tx("Loader connect.facebook.net/fbevents.js / fbq('init')", "Loader connect.facebook.net/fbevents.js / fbq('init')") },
  { name: "TikTok Pixel", category: "analytics", rx: /analytics\.tiktok\.com\/i18n\/pixel|ttq\.load\(/i, evidence: tx("Loader analytics.tiktok.com/i18n/pixel", "Loader analytics.tiktok.com/i18n/pixel") },
  { name: "Hotjar", category: "analytics", rx: /static\.hotjar\.com\/c\/hotjar-|hjBootstrap/i, evidence: tx("Loader static.hotjar.com/c/hotjar-*", "Loader static.hotjar.com/c/hotjar-*") },
  { name: "Microsoft Clarity", category: "analytics", rx: /clarity\.ms\/tag\//i, evidence: tx("Loader clarity.ms/tag/*", "Loader clarity.ms/tag/*") },
  { name: "Mixpanel", category: "analytics", rx: /cdn\.mxpnl\.com\/libs\/mixpanel|mixpanel\.init\(/i, evidence: tx("Loader cdn.mxpnl.com/libs/mixpanel", "Loader cdn.mxpnl.com/libs/mixpanel") },
  { name: "Segment", category: "analytics", rx: /cdn\.segment\.com\/analytics\.js|analytics\.load\(["'][A-Za-z0-9]{10,}["']\)/i, evidence: tx("Loader cdn.segment.com/analytics.js", "Loader cdn.segment.com/analytics.js") },
  { name: "Amplitude", category: "analytics", rx: /cdn\.amplitude\.com\/(libs|script)\/|amplitude\.getInstance\(/i, evidence: tx("Loader cdn.amplitude.com", "Loader cdn.amplitude.com") },
  { name: "Plausible Analytics", category: "analytics", rx: /plausible\.io\/js\/(script|plausible)/i, evidence: tx("Loader plausible.io/js/script", "Loader plausible.io/js/script") },
  { name: "Matomo", category: "analytics", rx: /matomo\.js|_paq\.push\(\[["']trackPageView/i, evidence: tx("Loader matomo.js/_paq trackPageView", "Loader matomo.js/_paq trackPageView") },
  { name: "Sentry", category: "monitoring", rx: /browser\.sentry-cdn\.com\/|Sentry\.init\(\{[^}]*dsn/i, evidence: tx("Loader browser.sentry-cdn.com / Sentry.init dsn", "Loader browser.sentry-cdn.com / Sentry.init dsn") },
  { name: "Bugsnag", category: "monitoring", rx: /d2wy8f7a9ursnm\.cloudfront\.net\/|Bugsnag\.start\(/i, evidence: tx("Loader Bugsnag cloudfront / Bugsnag.start", "Loader Bugsnag cloudfront / Bugsnag.start") },
  { name: "LogRocket", category: "monitoring", rx: /cdn\.logrocket\.io\/LogRocket|LogRocket\.init\(/i, evidence: tx("Loader cdn.logrocket.io/LogRocket", "Loader cdn.logrocket.io/LogRocket") },
  { name: "FullStory", category: "analytics", rx: /edge\.fullstory\.com\/s\/fs\.js|_fs_host/i, evidence: tx("Loader edge.fullstory.com/s/fs.js", "Loader edge.fullstory.com/s/fs.js") },
  { name: "Intercom", category: "chat", rx: /widget\.intercom\.io\/widget\/|Intercom\(\s*['"]boot['"]/i, evidence: tx("Loader widget.intercom.io/widget/*", "Loader widget.intercom.io/widget/*") },
  { name: "Crisp", category: "chat", rx: /client\.crisp\.chat\/l\.js|\$crisp\.push/i, evidence: tx("Loader client.crisp.chat/l.js", "Loader client.crisp.chat/l.js") },
  { name: "Drift", category: "chat", rx: /js\.driftt\.com\/include\//i, evidence: tx("Loader js.driftt.com/include/*", "Loader js.driftt.com/include/*") },
  { name: "Zendesk Chat", category: "chat", rx: /static\.zdassets\.com\/ekr\/snippet|zE\(\s*['"]webWidget['"]/i, evidence: tx("Loader static.zdassets.com/ekr/snippet", "Loader static.zdassets.com/ekr/snippet") },
  { name: "Tawk.to", category: "chat", rx: /embed\.tawk\.to\//i, evidence: tx("Loader embed.tawk.to/*", "Loader embed.tawk.to/*") },
  { name: "HubSpot", category: "marketing", rx: /js\.hs-scripts\.com\/|js\.hsforms\.net\//i, evidence: tx("Loader js.hs-scripts.com/js.hsforms.net", "Loader js.hs-scripts.com/js.hsforms.net") },
  { name: "Stripe", category: "payment", rx: /js\.stripe\.com\/v3|Stripe\(\s*['"]pk_(live|test)_/i, evidence: tx("Loader js.stripe.com/v3", "Loader js.stripe.com/v3") },
  { name: "PayPal Checkout", category: "payment", rx: /paypal\.com\/sdk\/js\?client-id=/i, evidence: tx("Loader paypal.com/sdk/js?client-id=*", "Loader paypal.com/sdk/js?client-id=*") },
  { name: "Midtrans Snap", category: "payment", rx: /app\.(sandbox\.)?midtrans\.com\/snap\/snap\.js|snap\.pay\(/i, evidence: tx("Loader app.midtrans.com/snap/snap.js", "Loader app.midtrans.com/snap/snap.js") },
  { name: "Xendit", category: "payment", rx: /js\.xendit\.co\/|checkout\.xendit\.co\//i, evidence: tx("Loader js.xendit.co/checkout.xendit.co", "Loader js.xendit.co/checkout.xendit.co") },
  { name: "DOKU Checkout", category: "payment", rx: /jokul\.doku\.com\/jokul-checkout-js|checkout\.doku\.com\//i, evidence: tx("Loader jokul.doku.com/checkout.doku.com", "Loader jokul.doku.com/checkout.doku.com") },
  { name: "reCAPTCHA", category: "captcha", rx: /google\.com\/recaptcha\/api\.js|grecaptcha\.render\(/i, evidence: tx("Loader google.com/recaptcha/api.js", "Loader google.com/recaptcha/api.js") },
  { name: "hCaptcha", category: "captcha", rx: /js\.hcaptcha\.com\/1\/api\.js|hcaptcha\.render\(/i, evidence: tx("Loader js.hcaptcha.com/1/api.js", "Loader js.hcaptcha.com/1/api.js") },
  { name: "Cloudflare Turnstile", category: "captcha", rx: /challenges\.cloudflare\.com\/turnstile\/v0\/api\.js|cf-turnstile/i, evidence: tx("Loader challenges.cloudflare.com/turnstile", "Loader challenges.cloudflare.com/turnstile") },
  { name: "Google Fonts", category: "font", rx: /fonts\.googleapis\.com\/css2?\?family=/i, evidence: tx("Stylesheet fonts.googleapis.com/css?family=*", "Stylesheet fonts.googleapis.com/css?family=*") },
  { name: "Adobe Fonts", category: "font", rx: /use\.typekit\.net\/[a-z0-9]+\.css/i, evidence: tx("Stylesheet use.typekit.net/*.css", "Stylesheet use.typekit.net/*.css") },
  { name: "Fontshare", category: "font", rx: /api\.fontshare\.com\/v2\/css\?f=/i, evidence: tx("Stylesheet api.fontshare.com/v2/css", "Stylesheet api.fontshare.com/v2/css") },
  { name: "jsDelivr CDN", category: "cdn-asset", rx: /cdn\.jsdelivr\.net\/(npm|gh)\//i, evidence: tx("Aset dari cdn.jsdelivr.net/npm|gh", "Asset from cdn.jsdelivr.net/npm|gh") },
  { name: "unpkg CDN", category: "cdn-asset", rx: /unpkg\.com\/[a-z@][^\s"']*@\d/i, evidence: tx("Aset berversi dari unpkg.com", "asset versioned from unpkg.com") },
  { name: "cdnjs", category: "cdn-asset", rx: /cdnjs\.cloudflare\.com\/ajax\/libs\//i, evidence: tx("Aset dari cdnjs.cloudflare.com/ajax/libs", "Asset from cdnjs.cloudflare.com/ajax/libs") },
  { name: "Google Maps", category: "map", rx: /maps\.googleapis\.com\/maps\/api\/js|maps\.google\.com\/maps\?/i, evidence: tx("Loader maps.googleapis.com/maps/api/js", "Loader maps.googleapis.com/maps/api/js") },
  { name: "Mapbox", category: "map", rx: /api\.mapbox\.com\/mapbox-gl-js\/|mapboxgl\.accessToken/i, evidence: tx("Loader api.mapbox.com/mapbox-gl-js", "Loader api.mapbox.com/mapbox-gl-js") },
  { name: "YouTube Embed", category: "video", rx: /youtube(-nocookie)?\.com\/embed\//i, evidence: tx("Iframe youtube.com/embed/*", "Iframe youtube.com/embed/*") },
  { name: "Vimeo Embed", category: "video", rx: /player\.vimeo\.com\/video\//i, evidence: tx("Iframe player.vimeo.com/video/*", "Iframe player.vimeo.com/video/*") },
  { name: "Disqus", category: "comments", rx: /[a-z0-9-]+\.disqus\.com\/embed\.js|disqus_config/i, evidence: tx("Loader *.disqus.com/embed.js", "Loader *.disqus.com/embed.js") },
  { name: "Algolia", category: "search", rx: /algolianet\.com|algoliasearch\(/i, evidence: tx("Endpoint algolianet.com/algoliasearch()", "Endpoint algolianet.com/algoliasearch()") },
  { name: "Firebase", category: "backend", rx: /firebasejs\/|firebaseapp\.com|initializeApp\(\{[^}]*apiKey/i, evidence: tx("SDK firebasejs/firebaseapp.com", "SDK firebasejs/firebaseapp.com") },
  { name: "Supabase", category: "backend", rx: /[a-z0-9]+\.supabase\.co\/(rest|auth|storage)\/v1\//i, evidence: tx("Endpoint *.supabase.co/rest|auth|storage/v1", "Endpoint *.supabase.co/rest|auth|storage/v1") },
  { name: "Auth0", category: "auth", rx: /cdn\.auth0\.com\/js\/auth0|auth0\.WebAuth\(/i, evidence: tx("Loader cdn.auth0.com/js/auth0", "Loader cdn.auth0.com/js/auth0") },
  { name: "Clerk", category: "auth", rx: /clerk\.[a-z0-9.-]+\/npm\/@clerk|data-clerk-/i, evidence: tx("Loader Clerk/data-clerk-*", "Loader Clerk/data-clerk-*") },
  { name: "OneSignal", category: "push", rx: /cdn\.onesignal\.com\/sdks\/|OneSignal\.init\(/i, evidence: tx("Loader cdn.onesignal.com/sdks", "Loader cdn.onesignal.com/sdks") },
  { name: "Pusher", category: "realtime", rx: /js\.pusher\.com\/\d+\.\d+\/pusher|new Pusher\(/i, evidence: tx("Loader js.pusher.com/*/pusher", "Loader js.pusher.com/*/pusher") },
  { name: "Ably", category: "realtime", rx: /cdn\.ably\.com\/lib\/ably|new Ably\.Realtime\(/i, evidence: tx("Loader cdn.ably.com/lib/ably", "Loader cdn.ably.com/lib/ably") },
  { name: "Cloudinary", category: "media", rx: /res\.cloudinary\.com\/[a-z0-9_-]+\/(image|video)\/upload\//i, evidence: tx("Aset res.cloudinary.com/*/image/upload", "Asset res.cloudinary.com/*/image/upload") },
  { name: "imgix", category: "media", rx: /[a-z0-9-]+\.imgix\.net\/[^\s"']+\?[^\s"']*(auto=|w=|fit=)/i, evidence: tx("Aset *.imgix.net dengan parameter transformasi", "asset *.imgix.net with transformation parameters") },
];

// Pure third-party service detection from HTML + asset URLs (no network).
export function detectServices(html: string, assetUrls: string[] = []): Component[] {
  const haystack = `${html}\n${assetUrls.join("\n")}`;
  const out: Component[] = [];
  for (const def of SERVICE_DEFS) {
    if (!def.rx.test(haystack)) continue;
    out.push({
      name: def.name,
      kind: "script",
      version: null,
      versionConfidence: "unknown",
      evidence: tx(`${def.evidence.id} (kategori ${def.category})`, `${def.evidence.en} (category ${def.category})`),
      npmPackage: null,
      note: tx("Layanan pihak ketiga terekspos; versi layanan tidak diumumkan, CVE tidak diklaim.", "Exposed third-party service; the service version is not published, so no CVE is claimed."),
      checkedCve: false,
    });
  }
  return out;
}

// Version from an asset query string: ?ver= / ?version= in x.y(.z(.w)) form and
// ?v= only as full x.y.z (short v is too often an ordinary cache-buster).
// Only used when the asset token is characteristic (plugin/theme/library detected);
// confidence stays medium until corroborated by a banner/readme.
export function versionFromQuery(url: URL): string | null {
  for (const key of ["ver", "version"]) {
    const v = url.searchParams.get(key);
    if (v && /^\d+\.\d+(\.\d+){0,2}$/.test(v)) return v;
  }
  const v = url.searchParams.get("v");
  if (v && /^\d+\.\d+\.\d+$/.test(v)) return v;
  return null;
}

// Heuristic registrable domain (second label go/co/ac/or/sch/mil/net/
// com/org/gov/edu + 2-letter ccTLD = 3 labels). Used by the DNS/email
// surface and subdomain CT-log queries.
export function registrableDomain(hostname: string): string {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const labels = host.split(".");
  const secondLevel = new Set(["go", "co", "ac", "or", "sch", "mil", "net", "com", "org", "gov", "edu"]);
  return labels.length >= 3 &&
    secondLevel.has(labels[labels.length - 2] ?? "") &&
    (labels[labels.length - 1] ?? "").length === 2
    ? labels.slice(-3).join(".")
    : labels.slice(-2).join(".");
}

// ---------- JS bundle analysis (honest SPA-render substitute) ----------
// CELAH has no headless browser in this path: the page is not
// rendered and CELAH does not claim rendering. JS bundles referenced by
// the page are read as-is (honest user agent, anti-SSRF safeFetch,
// count/size limits) and searched for characteristic framework/library patterns
// only that code itself writes: license banners, React's
// rendererPackageName+version pair, Angular's ng-version pair,
// the __VUE__ global, characteristic error strings, etc. Bare vendor-name
// substrings are not used. Versions only from patterns binding the version to
// its library; a library detected without a version = unverified.
// Public source maps referenced by a bundle are read for their
// node_modules package list: that proves a library is in the bundle, not
// its version, so the label stays unverified.
interface BundleRule {
  name: string;
  kind: Component["kind"];
  npm: string | null;
  marker: RegExp;
  version?: RegExp;
  // Look for a generic version in a character window after the marker.
  versionNear?: number;
  versionConfidence?: VersionConfidence;
  transform?: (v: string) => string;
  evidence: LocalizedText;
}

const BUNDLE_RULES: BundleRule[] = [
  {
    name: "React", kind: "framework", npm: "react",
    marker: /rendererPackageName\s*:\s*["']react-dom["']|react(?:-dom)?\.production(?:\.min)?\.js|Symbol\.for\(["']react\.(?:transitional\.)?element["']\)/,
    version: /version\s*:\s*["'](\d+\.\d+\.\d+)["']\s*,\s*rendererPackageName\s*:\s*["']react-dom["']|rendererPackageName\s*:\s*["']react-dom["'][^}]{0,120}?reconcilerVersion\s*:\s*["'](\d+\.\d+\.\d+)["']/,
    evidence: tx("pola rendererPackageName \"react-dom\" khas ReactDOM di bundle", "rendererPackageName pattern \"react-dom\" characteristic of ReactDOM in the bundle"),
  },
  {
    name: "Angular", kind: "framework", npm: "@angular/core",
    marker: /ɵɵdefineComponent|ɵɵdefineInjectable|ɵɵdefineDirective/,
    version: /ng-version[`"']\s*,\s*[`"'](\d+\.\d+\.\d+)(?:\+[^`"']*)?[`"']/,
    evidence: tx("instruksi Ivy ɵɵdefineComponent khas Angular di bundle", "Ivy instructions ɵɵdefineComponent characteristic of Angular in the bundle"),
  },
  {
    name: "Vue", kind: "framework", npm: "vue",
    marker: /__VUE__\s*=\s*(?:!0|true)|createSSRApp/,
    version: /\bvue v(\d+\.\d+\.\d+)\b/,
    evidence: tx("global __VUE__/createSSRApp khas runtime Vue di bundle", "global __VUE__/createSSRApp characteristic of the Vue runtime in the bundle"),
  },
  {
    name: "Nuxt", kind: "framework", npm: "nuxt",
    marker: /__nuxt_app_ctx__|__NUXT__\s*=/,
    evidence: tx("global __nuxt_app_ctx__ khas Nuxt di bundle", "global __nuxt_app_ctx__ characteristic of Nuxt in the bundle"),
  },
  {
    name: "Next.js", kind: "framework", npm: "next",
    marker: /__NEXT_DATA__|self\.__next_f/,
    evidence: tx("global __NEXT_DATA__/__next_f khas Next.js di bundle", "global __NEXT_DATA__/__next_f characteristic of Next.js in the bundle"),
  },
  {
    name: "SvelteKit", kind: "framework", npm: "@sveltejs/kit",
    marker: /__sveltekit/,
    evidence: tx("global __sveltekit khas SvelteKit di bundle", "global __sveltekit characteristic of SvelteKit in the bundle"),
  },
  {
    name: "Svelte", kind: "framework", npm: "svelte",
    marker: /svelte\.dev\/e\/|data-svelte-h/,
    evidence: tx("URL error svelte.dev/e/ khas runtime Svelte di bundle", "error URL svelte.dev/e/ characteristic of the Svelte runtime in the bundle"),
  },
  {
    name: "Alpine.js", kind: "framework", npm: "alpinejs",
    marker: /Alpine Expression Error/,
    version: /version\s*:\s*["'](\d+\.\d+\.\d+)["']\s*,\s*flushAndStopDeferringMutations/,
    evidence: tx("string \"Alpine Expression Error\" khas Alpine.js di bundle", "string \"Alpine Expression Error\" characteristic of Alpine.js in the bundle"),
  },
  {
    name: "HTMX", kind: "framework", npm: "htmx.org",
    marker: /allowNestedOobSwaps/,
    versionNear: 240,
    evidence: tx("konfigurasi allowNestedOobSwaps khas HTMX di bundle", "allowNestedOobSwaps configuration characteristic of HTMX in the bundle"),
  },
  {
    name: "Solid", kind: "framework", npm: "solid-js",
    marker: /_\$HY\s*=/,
    evidence: tx("global _$HY khas hidrasi Solid di bundle", "global _$HY characteristic of hydration Solid in the bundle"),
  },
  {
    name: "Lit", kind: "framework", npm: "lit",
    marker: /_\$litType\$|lit-html/,
    evidence: tx("penanda _$litType$/lit-html khas Lit di bundle", "marker _$litType$/lit-html characteristic of Lit in the bundle"),
  },
  {
    name: "jQuery", kind: "library", npm: "jquery",
    marker: /jQuery (?:JavaScript Library )?v\d+\.\d+\.\d+/,
    version: /jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/,
    evidence: tx("banner lisensi jQuery di bundle", "license banner jQuery in the bundle"),
  },
  {
    name: "Lodash", kind: "library", npm: "lodash",
    marker: /Unsupported core-js use\. Try https:\/\/npms\.io|Lodash <https:\/\/lodash\.com\/>/,
    evidence: tx("string internal khas Lodash di bundle", "internal string characteristic of Lodash in the bundle"),
  },
  {
    name: "Axios", kind: "library", npm: "axios",
    marker: /isAxiosError|ERR_BAD_REQUEST/,
    evidence: tx("penanda isAxiosError/ERR_BAD_REQUEST khas Axios di bundle", "marker isAxiosError/ERR_BAD_REQUEST characteristic of Axios in the bundle"),
  },
  {
    name: "Moment", kind: "library", npm: "moment",
    marker: /_isAMomentObject|isMoment/,
    evidence: tx("penanda _isAMomentObject khas Moment di bundle", "marker _isAMomentObject characteristic of Moment in the bundle"),
  },
  {
    name: "Three.js", kind: "library", npm: "three",
    marker: /WebGLRenderer/,
    version: /REVISION\s*[:=]\s*["'](\d+(?:\.\d+\.\d+)?)["']/,
    transform: (v) => (/^\d+$/.test(v) ? `0.${v}.0` : v),
    evidence: tx("WebGLRenderer + REVISION khas Three.js di bundle", "WebGLRenderer + REVISION characteristic of Three.js in the bundle"),
  },
  {
    name: "Bootstrap", kind: "library", npm: "bootstrap",
    marker: /Bootstrap v\d+\.\d+\.\d+|data-bs-toggle/,
    version: /Bootstrap v(\d+\.\d+\.\d+)/,
    evidence: tx("banner/atribut data-bs-* khas Bootstrap di bundle", "banner/atribut data-bs-* characteristic of Bootstrap in the bundle"),
  },
  {
    name: "DOMPurify", kind: "library", npm: "dompurify",
    marker: /DOMPurify/,
    version: /DOMPurify (\d+\.\d+\.\d+)/,
    evidence: tx("banner DOMPurify di bundle", "banner DOMPurify in the bundle"),
  },
  {
    name: "Handlebars", kind: "library", npm: "handlebars",
    marker: /Handlebars\.template|handlebars v\d/i,
    version: /handlebars v(\d+\.\d+\.\d+)/i,
    evidence: tx("Handlebars.template/banner khas Handlebars di bundle", "Handlebars.template/banner characteristic of Handlebars in the bundle"),
  },
  {
    name: "Socket.IO", kind: "library", npm: "socket.io-client",
    marker: /socket\.io-client|Socket\.IO \d/,
    version: /Socket\.IO (\d+\.\d+\.\d+)/,
    evidence: tx("banner Socket.IO di bundle", "banner Socket.IO in the bundle"),
  },
  {
    name: "GSAP", kind: "library", npm: "gsap",
    marker: /GSAP \d|gsap\.ticker/,
    version: /GSAP (\d+\.\d+\.\d+)/,
    evidence: tx("banner/gsap.ticker khas GSAP di bundle", "banner/gsap.ticker characteristic of GSAP in the bundle"),
  },
  {
    name: "Swiper", kind: "library", npm: "swiper",
    marker: /swiper-slide|Swiper \d/,
    version: /Swiper (\d+\.\d+\.\d+)/,
    evidence: tx("class swiper-slide/banner khas Swiper di bundle", "class swiper-slide/banner characteristic of Swiper in the bundle"),
  },
  {
    name: "Chart.js", kind: "library", npm: "chart.js",
    marker: /Chart\.js v\d|chartjs/,
    version: /Chart\.js v(\d+\.\d+\.\d+)/,
    evidence: tx("banner Chart.js di bundle", "banner Chart.js in the bundle"),
  },
  {
    name: "Leaflet", kind: "library", npm: "leaflet",
    marker: /Leaflet \d|leaflet-pane/,
    version: /Leaflet (\d+\.\d+\.\d+)/,
    evidence: tx("banner/class leaflet-pane khas Leaflet di bundle", "banner/class leaflet-pane characteristic of Leaflet in the bundle"),
  },
  {
    name: "core-js", kind: "library", npm: "core-js",
    marker: /__core-js_shared__/,
    version: /push\(\{version\s*:\s*["'](\d+\.\d+\.\d+)["']\s*,\s*mode\s*:\s*["']global["']/,
    evidence: tx("registri __core-js_shared__ khas core-js di bundle", "registry __core-js_shared__ characteristic of core-js in the bundle"),
  },
  {
    name: "Redux", kind: "library", npm: "redux",
    marker: /@@redux\//,
    evidence: tx("action type @@redux/ khas Redux di bundle", "action type @@redux/ characteristic of Redux in the bundle"),
  },
  {
    name: "Zone.js", kind: "library", npm: "zone.js",
    marker: /__zone_symbol__/,
    evidence: tx("penanda __zone_symbol__ khas Zone.js di bundle", "marker __zone_symbol__ characteristic of Zone.js in the bundle"),
  },
  {
    name: "Webpack", kind: "build", npm: null,
    marker: /webpackChunk|__webpack_require__|webpackJsonp/,
    evidence: tx("global webpackChunk/__webpack_require__ khas bundle Webpack", "global webpackChunk/__webpack_require__ characteristic of a Webpack bundle"),
  },
  {
    name: "Parcel", kind: "build", npm: null,
    marker: /parcelRequire/,
    evidence: tx("global parcelRequire khas bundle Parcel", "global parcelRequire characteristic of a Parcel bundle"),
  },
  {
    name: "Vite", kind: "build", npm: null,
    marker: /__vite__mapDeps|__vite__preload/,
    evidence: tx("penanda __vite__mapDeps/__vite__preload khas bundle Vite", "marker __vite__mapDeps/__vite__preload characteristic of a Vite bundle"),
  },
];

const NO_BUNDLE_VERSION_NOTE = tx(
  "Terdeteksi dari analisis bundle JS; versi tidak terbaca dari bundle, CVE tidak diklaim.",
  "Detected from JS bundle analysis; the version is not readable from the bundle, so no CVE is claimed.",
);

// Analyze one bundle/inline-script body. Components merge through
// the same upsert; evidence names its source exactly.
function analyzeBundleBody(partial: { components: Component[] }, body: string, sourceLabel: LocalizedText): void {
  for (const rule of BUNDLE_RULES) {
    const markerMatch = body.match(rule.marker);
    if (!markerMatch) continue;
    let version: string | null = null;
    if (rule.version) {
      const vm = body.match(rule.version);
      const raw = vm?.[1] ?? vm?.[2] ?? null;
      if (raw) version = rule.transform ? rule.transform(raw) : raw;
    } else if (rule.versionNear && markerMatch.index !== undefined) {
      const window = body.slice(markerMatch.index, markerMatch.index + rule.versionNear);
      version = window.match(/version\s*[:=]\s*["'](\d+\.\d+\.\d+)["']/)?.[1] ?? null;
    }
    if (!version && rule.name === "Moment") {
      // Moment writes f.version="x.y.z"; only claimed when the bundle
      // has exactly one distinct .version= value, so it cannot be
      // confused with another library in the same bundle.
      const values = new Set(
        [...body.matchAll(/\.version\s*=\s*["'](\d+\.\d+\.\d+)["']/g)].map((m) => m[1]!),
      );
      if (values.size === 1) version = [...values][0] ?? null;
    }
    upsertComponent(partial.components, {
      name: rule.name,
      kind: rule.kind,
      version,
      versionConfidence: version ? (rule.versionConfidence ?? (rule.name === "Moment" ? "medium" : "strong")) : "unknown",
      evidence: version
        ? tx(`Analisis bundle ${sourceLabel.id}: ${rule.evidence.id}, versi ${version} terbaca di bundle`, `Bundle analysis ${sourceLabel.en}: ${rule.evidence.en}, version ${version} readable in the bundle`)
        : tx(`Analisis bundle ${sourceLabel.id}: ${rule.evidence.id}`, `Bundle analysis ${sourceLabel.en}: ${rule.evidence.en}`),
      npmPackage: rule.npm,
      note: version ? null : NO_BUNDLE_VERSION_NOTE,
      checkedCve: false,
    });
  }
}

// Pure test helper: components from one bundle body.
export function detectBundleComponents(body: string, sourceLabel: LocalizedText = tx("bundle", "bundle")): Component[] {
  const partial: { components: Component[] } = { components: [] };
  analyzeBundleBody(partial, body, sourceLabel);
  return partial.components;
}

// Merge headless-render DOM probe results into components. Versions only
// from what is readable in the rendered DOM/globals; markers without a version
// stay unverified. Runtime assets actually loaded by the
// browser are read by path pattern like ordinary asset fingerprints.
export function applyRenderProbe(partial: PartialScan, probe: RenderProbe): void {
  const add = (
    name: string, kind: Component["kind"], npm: string | null,
    version: string | null, evidence: LocalizedText,
  ) => {
    upsertComponent(partial.components, {
      name, kind, version,
      versionConfidence: version ? "strong" : "unknown",
      evidence: tx(`Render headless: ${evidence.id}`, `Headless render: ${evidence.en}`),
      npmPackage: npm,
      note: version ? null : tx("Terdeteksi dari DOM hasil render; versi tidak terbaca, CVE tidak diklaim.", "Detected from the rendered DOM; the version is not readable, so no CVE is claimed."),
      checkedCve: false,
    });
  };
  if (probe.ngVersion) add("Angular", "framework", "@angular/core", probe.ngVersion, tx(`atribut ng-version="${probe.ngVersion}" di DOM hasil render`, `ng-version="${probe.ngVersion}" attribute in the rendered DOM`));
  else if (probe.angularGlobal) add("Angular", "framework", "@angular/core", null, tx("global Angular terbaca di halaman hasil render", "Angular global readable on the rendered page"));
  if (probe.reactVersion || probe.reactRoot) {
    add("React", "framework", "react", probe.reactVersion,
      probe.reactVersion ? tx(`global React versi ${probe.reactVersion} terbaca sesudah render`, `React global version ${probe.reactVersion} readable after rendering`) : tx("root React (data-reactroot/__reactContainer) di DOM hasil render", "React root (data-reactroot/__reactContainer) in the rendered DOM"));
  }
  if (probe.vueVersion || probe.vueApp) {
    add("Vue", "framework", "vue", probe.vueVersion,
      probe.vueVersion ? tx(`global Vue versi ${probe.vueVersion} terbaca sesudah render`, `Vue global version ${probe.vueVersion} readable after rendering`) : tx("aplikasi Vue (data-v-app/__vue_app__) di DOM hasil render", "Vue app (data-v-app/__vue_app__) in the rendered DOM"));
  }
  if (probe.nextData) add("Next.js", "framework", "next", null, tx("__NEXT_DATA__/__next_f hadir sesudah render", "__NEXT_DATA__/__next_f present after rendering"));
  if (probe.nuxtApp) add("Nuxt", "framework", "nuxt", null, tx("__NUXT__/__nuxt_app_ctx__ hadir sesudah render", "__NUXT__/__nuxt_app_ctx__ present after rendering"));
  if (probe.svelteMarkers) add("Svelte", "framework", "svelte", null, tx("marker Svelte (data-svelte-h/__sveltekit) di DOM hasil render", "Svelte markers (data-svelte-h/__sveltekit) in the rendered DOM"));
  if (probe.alpineVersion) add("Alpine.js", "framework", "alpinejs", probe.alpineVersion, tx(`global Alpine versi ${probe.alpineVersion} terbaca sesudah render`, `Alpine global version ${probe.alpineVersion} readable after rendering`));
  if (probe.jqueryVersion) add("jQuery", "library", "jquery", probe.jqueryVersion, tx(`global jQuery versi ${probe.jqueryVersion} terbaca sesudah render`, `jQuery global version ${probe.jqueryVersion} readable after rendering`));
  let runtimeAssets = 0;
  for (const raw of probe.assets.slice(0, 200)) {
    let url: URL;
    try { url = new URL(raw); } catch { continue; }
    if (url.protocol !== "http:" && url.protocol !== "https:") continue;
    runtimeAssets++;
    const pathLower = url.pathname.toLowerCase();
    for (const def of LIB_DEFS) {
      const hit = libMatchesPath(def, pathLower);
      if (!hit) continue;
      const version = hit.version ?? versionFromQuery(url);
      upsertComponent(partial.components, {
        name: def.name, kind: def.kind, version,
        versionConfidence: version ? "strong" : "unknown",
        evidence: tx(`Render headless: aset runtime ${url.pathname} benar-benar dimuat browser${version ? `, versi ${version} dari path/query aset` : ""}`, `Headless render: runtime asset ${url.pathname} actually loaded by the browser${version ? `, version ${version} from the asset path/query` : ""}`),
        npmPackage: def.npm,
        note: version ? null : NO_VERSION_NOTE,
        checkedCve: false,
      });
      break;
    }
  }
  if (partial.render) partial.render.runtimeAssets = runtimeAssets;
}

// node_modules packages from a public source map -> components. Only packages
// with a clear mapping; the rest are ignored, not guessed.
const SOURCE_MAP_PACKAGES: { test: (pkg: string) => boolean; name: string; kind: Component["kind"]; npm: string }[] = [
  { test: (p) => p === "react" || p === "react-dom", name: "React", kind: "framework", npm: "react" },
  { test: (p) => p.startsWith("@angular/"), name: "Angular", kind: "framework", npm: "@angular/core" },
  { test: (p) => p === "vue" || p.startsWith("@vue/"), name: "Vue", kind: "framework", npm: "vue" },
  { test: (p) => p === "vue-router", name: "Vue Router", kind: "library", npm: "vue-router" },
  { test: (p) => p === "vuex", name: "Vuex", kind: "library", npm: "vuex" },
  { test: (p) => p === "pinia", name: "Pinia", kind: "library", npm: "pinia" },
  { test: (p) => p === "nuxt", name: "Nuxt", kind: "framework", npm: "nuxt" },
  { test: (p) => p === "next", name: "Next.js", kind: "framework", npm: "next" },
  { test: (p) => p === "@sveltejs/kit", name: "SvelteKit", kind: "framework", npm: "@sveltejs/kit" },
  { test: (p) => p === "svelte", name: "Svelte", kind: "framework", npm: "svelte" },
  { test: (p) => p === "preact", name: "Preact", kind: "framework", npm: "preact" },
  { test: (p) => p === "lit" || p === "lit-html" || p.startsWith("@lit/"), name: "Lit", kind: "framework", npm: "lit" },
  { test: (p) => p === "solid-js", name: "Solid", kind: "framework", npm: "solid-js" },
  { test: (p) => p === "alpinejs", name: "Alpine.js", kind: "framework", npm: "alpinejs" },
  { test: (p) => p === "htmx.org", name: "HTMX", kind: "framework", npm: "htmx.org" },
  { test: (p) => p === "ember-source", name: "Ember", kind: "framework", npm: "ember-source" },
  { test: (p) => p.startsWith("@remix-run/"), name: "Remix", kind: "framework", npm: "@remix-run/react" },
  { test: (p) => p === "@builder.io/qwik", name: "Qwik", kind: "framework", npm: "@builder.io/qwik" },
  { test: (p) => p === "jquery", name: "jQuery", kind: "library", npm: "jquery" },
  { test: (p) => p === "lodash", name: "Lodash", kind: "library", npm: "lodash" },
  { test: (p) => p === "axios", name: "Axios", kind: "library", npm: "axios" },
  { test: (p) => p === "moment", name: "Moment", kind: "library", npm: "moment" },
  { test: (p) => p === "three", name: "Three.js", kind: "library", npm: "three" },
  { test: (p) => p === "bootstrap", name: "Bootstrap", kind: "library", npm: "bootstrap" },
  { test: (p) => p === "dompurify", name: "DOMPurify", kind: "library", npm: "dompurify" },
  { test: (p) => p === "handlebars", name: "Handlebars", kind: "library", npm: "handlebars" },
  { test: (p) => p === "socket.io-client", name: "Socket.IO", kind: "library", npm: "socket.io-client" },
  { test: (p) => p === "gsap", name: "GSAP", kind: "library", npm: "gsap" },
  { test: (p) => p === "swiper", name: "Swiper", kind: "library", npm: "swiper" },
  { test: (p) => p === "chart.js", name: "Chart.js", kind: "library", npm: "chart.js" },
  { test: (p) => p === "leaflet", name: "Leaflet", kind: "library", npm: "leaflet" },
  { test: (p) => p === "core-js", name: "core-js", kind: "library", npm: "core-js" },
  { test: (p) => p === "redux", name: "Redux", kind: "library", npm: "redux" },
  { test: (p) => p === "zone.js", name: "Zone.js", kind: "library", npm: "zone.js" },
  { test: (p) => p === "tailwindcss", name: "Tailwind CSS", kind: "library", npm: "tailwindcss" },
];

function analyzeSourceMapBody(partial: { components: Component[] }, body: string, mapLabel: string): void {
  const packages = new Set<string>();
  for (const m of body.matchAll(/node_modules\/((?:@[a-z0-9][a-z0-9-]*\/)?[a-z0-9][a-z0-9-._]*)\//g)) {
    if (m[1]) packages.add(m[1]);
    if (packages.size >= 400) break;
  }
  for (const pkg of packages) {
    const mapped = SOURCE_MAP_PACKAGES.find((s) => s.test(pkg));
    if (!mapped) continue;
    upsertComponent(partial.components, {
      name: mapped.name,
      kind: mapped.kind,
      version: null,
      versionConfidence: "unknown",
      evidence: tx(`Source map publik ${mapLabel} menyebut paket ${pkg} di node_modules (ada di bundle; versi tidak terbaca dari source map)`, `Public source map ${mapLabel} names package ${pkg} in node_modules (present in the bundle; version not readable from the source map)`),
      npmPackage: mapped.npm,
      note: tx("Ada di bundle menurut source map publik; versi tidak terbaca, CVE tidak diklaim.", "Present in the bundle according to the public source map; version not readable, so no CVE is claimed."),
      checkedCve: false,
    });
  }
}

// ---------- Header surface: CDN/WAF, cookies, header fingerprint ----------
// Used by normal and partial reports (target refuses the homepage):
// only response headers the target actually sent are read.

export function parseCookies(setCookies: string[]): CookieInfo[] {
  const out: CookieInfo[] = [];
  const seen = new Set<string>();
  for (const raw of setCookies) {
    // One string can hold several cookies if the runtime merged them;
    // split only on the ", name=" pattern so comma-bearing Expires does not break.
    for (const part of raw.split(/,\s*(?=[A-Za-z0-9!#$%&'*+\-.^_`|~]+=)/)) {
      const semi = part.indexOf(";");
      const pair = (semi === -1 ? part : part.slice(0, semi)).trim();
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      if (!name || seen.has(name.toLowerCase())) continue;
      seen.add(name.toLowerCase());
      const attrs = semi === -1 ? "" : part.slice(semi + 1);
      out.push({
        name: name.slice(0, 80),
        secure: /(?:^|;)\s*secure(?:\s*;|\s*$)/i.test(attrs),
        httpOnly: /(?:^|;)\s*httponly(?:\s*;|\s*$)/i.test(attrs),
        sameSite: attrs.match(/(?:^|;)\s*samesite\s*=\s*([A-Za-z]+)/i)?.[1] ?? null,
        path: attrs.match(/(?:^|;)\s*path\s*=\s*([^;]+)/i)?.[1]?.trim() ?? null,
        domain: attrs.match(/(?:^|;)\s*domain\s*=\s*([^;]+)/i)?.[1]?.trim() ?? null,
      });
      if (out.length >= 20) return out;
    }
  }
  return out;
}

const CDN_WAF_SIGNALS: { name: string; test: (h: Headers, server: string) => LocalizedText | null }[] = [
  {
    name: "Cloudflare",
    test: (h, server) =>
      h.get("cf-ray") ? tx("Header CF-Ray hadir", "Header CF-Ray present") : /^cloudflare$/i.test(server.trim()) ? tx("Header Server: cloudflare", "Header Server: cloudflare") : null,
  },
  {
    name: "Akamai",
    test: (h, server) =>
      h.get("akamai-grn") || h.get("akamai-request-bc")
        ? tx("Header Akamai-GRN/Akamai-Request-BC hadir", "Header Akamai-GRN/Akamai-Request-BC present")
        : /akamaighost/i.test(server)
          ? tx(`Header Server: ${server}`, `Server header: ${server}`)
          : null,
  },
  {
    name: "Fastly",
    test: (h) =>
      h.get("x-fastly-request-id") || h.get("fastly-stats")
        ? tx("Header khas Fastly hadir", "Header characteristic of Fastly present")
        : /^cache-[a-z0-9-]+/i.test(h.get("x-served-by") ?? "") && /varnish/i.test(h.get("via") ?? "")
          ? tx("Header X-Served-By cache-* + Via Varnish khas Fastly", "Header X-Served-By cache-* + Via Varnish characteristic of Fastly")
          : null,
  },
  {
    name: "Imperva",
    test: (h) => (h.get("x-iinfo") ? tx("Header X-Iinfo khas Imperva hadir", "X-Iinfo header characteristic of Imperva present") : null),
  },
  {
    name: "Sucuri",
    test: (h, server) =>
      h.get("x-sucuri-id") || h.get("x-sucuri-cache")
        ? tx("Header X-Sucuri-* hadir", "Header X-Sucuri-* present")
        : /sucuri/i.test(server)
          ? tx(`Header Server: ${server}`, `Server header: ${server}`)
          : null,
  },
  {
    name: "AWS CloudFront",
    test: (h, server) =>
      h.get("x-amz-cf-id") || h.get("x-amz-cf-pop")
        ? tx("Header X-Amz-Cf-* khas CloudFront hadir", "X-Amz-Cf-* header characteristic of CloudFront present")
        : /cloudfront/i.test(server) || /cloudfront\.net/i.test(h.get("via") ?? "")
          ? tx("Banner/Via CloudFront terdeteksi", "Banner/Via CloudFront detected")
          : null,
  },
  { name: "Vercel", test: (h) => (h.get("x-vercel-id") || h.get("x-vercel-cache") ? tx("Header X-Vercel-* khas Vercel hadir", "X-Vercel-* header characteristic of Vercel present") : null) },
  { name: "Netlify", test: (h) => (h.get("x-nf-request-id") ? tx("Header X-Nf-Request-Id khas Netlify hadir", "X-Nf-Request-Id header characteristic of Netlify present") : null) },
  { name: "GitHub Pages", test: (h, server) => (h.get("x-github-request-id") && /github\.com/i.test(server) ? tx("Header X-GitHub-Request-Id + Server: GitHub.com", "Header X-GitHub-Request-Id + Server: GitHub.com") : null) },
  { name: "Firebase Hosting", test: (h) => (h.get("x-firebase-appcheck") || /firebase/i.test(h.get("x-served-by") ?? "") ? tx("Header khas Firebase Hosting hadir", "Header characteristic of Firebase Hosting present") : null) },
  { name: "Azure CDN", test: (h) => (h.get("x-azure-ref") || h.get("x-azure-requestchain") ? tx("Header X-Azure-* khas Azure CDN hadir", "X-Azure-* header characteristic of Azure CDN present") : null) },
  { name: "Google Cloud CDN", test: (h) => (/google/i.test(h.get("via") ?? "") && h.get("x-goog-generation") ? tx("Via Google + X-Goog-Generation khas Google Cloud CDN", "Via Google + X-Goog-Generation characteristic of Google Cloud CDN") : null) },
  { name: "BunnyCDN", test: (h, server) => (h.get("cdn-pullzone") || /bunnycdn/i.test(server) ? tx("Header CDN-Pullzone/Server BunnyCDN hadir", "Header CDN-Pullzone/Server BunnyCDN present") : null) },
  { name: "KeyCDN", test: (h, server) => (h.get("x-edge-location") && /keycdn/i.test(server) ? tx("Header X-Edge-Location + Server KeyCDN", "Header X-Edge-Location + Server KeyCDN") : null) },
  { name: "StackPath", test: (h) => (h.get("x-sp-url") || h.get("x-sp-waf") ? tx("Header X-SP-* khas StackPath hadir", "X-SP-* header characteristic of StackPath present") : null) },
  { name: "Edgio", test: (h) => (h.get("x-edgio-cache") || h.get("x-ec-debug") ? tx("Header X-Edgio-*/X-EC-Debug khas Edgio hadir", "X-Edgio-*/X-EC-Debug header characteristic of Edgio present") : null) },
  { name: "Gcore CDN", test: (h, server) => (h.get("x-gcore-cache") || /gcore/i.test(server) ? tx("Header X-Gcore-Cache/Server Gcore hadir", "Header X-Gcore-Cache/Server Gcore present") : null) },
  { name: "CDN77", test: (h, server) => (h.get("x-cdn77-cache") || /cdn77/i.test(server) ? tx("Header X-CDN77-Cache khas CDN77 hadir", "X-CDN77-Cache header characteristic of CDN77 present") : null) },
  { name: "Alibaba Cloud CDN", test: (h) => (h.get("x-swift-cachetime") || h.get("ali-swift-global-savetime") ? tx("Header X-Swift-*/Ali-Swift-* khas Alibaba Cloud CDN hadir", "X-Swift-*/Ali-Swift-* header characteristic of Alibaba Cloud CDN present") : null) },
  { name: "Tencent Cloud CDN", test: (h) => (h.get("x-nws-log-uuid") || h.get("x-cache-lookup") && h.get("x-cdn-forward") ? tx("Header X-NWS-Log-UUID khas Tencent Cloud CDN hadir", "X-NWS-Log-UUID header characteristic of Tencent Cloud CDN present") : null) },
];

const CDN_CNAME_PATTERNS: { name: string; rx: RegExp }[] = [
  { name: "AWS CloudFront", rx: /\.cloudfront\.net\.?$/i },
  { name: "Akamai", rx: /\.(akamaized\.net|akamaiedge\.net|edgesuite\.net|akamai\.net)\.?$/i },
  { name: "Fastly", rx: /\.fastly\.net\.?$/i },
  { name: "Imperva", rx: /\.incapdns\.net\.?$/i },
  { name: "Sucuri", rx: /\.sucuri\.net\.?$/i },
  { name: "Cloudflare", rx: /\.cloudflare\.net\.?$/i },
  { name: "Vercel", rx: /\.(vercel-dns\.com|vercel\.app)\.?$/i },
  { name: "Netlify", rx: /\.netlify\.(app|global)\.?$/i },
  { name: "GitHub Pages", rx: /\.github\.io\.?$/i },
  { name: "Firebase Hosting", rx: /\.(firebaseapp\.com|web\.app)\.?$/i },
  { name: "Azure CDN", rx: /\.(azureedge\.net|azurefd\.net)\.?$/i },
  { name: "BunnyCDN", rx: /\.b-cdn\.net\.?$/i },
  { name: "KeyCDN", rx: /\.kxcdn\.com\.?$/i },
  { name: "StackPath", rx: /\.stackpathdns\.com\.?$/i },
  { name: "Edgio", rx: /\.(edgecastcdn\.net|edgio\.net)\.?$/i },
  { name: "Gcore CDN", rx: /\.gcdn\.co\.?$/i },
  { name: "CDN77", rx: /\.cdn77\.org\.?$/i },
  { name: "Alibaba Cloud CDN", rx: /\.(cdngslb\.com|kunlunaq\.com)\.?$/i },
  { name: "Tencent Cloud CDN", rx: /\.(cdn\.dnsv1\.com|tencent-cloud\.net)\.?$/i },
];

function upsertCdnWaf(partial: PartialScan, name: string, evidence: LocalizedText): void {
  if (!partial.cdnWaf.some((c) => c.name === name)) partial.cdnWaf.push({ name, evidence });
  upsertComponent(partial.components, {
    name,
    kind: "server",
    version: null,
    versionConfidence: "unknown",
    evidence,
    npmPackage: null,
    note: tx("Lapisan CDN/WAF terdeteksi; server origin di belakangnya tersembunyi, jadi lapisannya belum terverifikasi — bukan aman.", "CDN/WAF layer detected; the origin server behind it is hidden, so that layer is unverified — not safe."),
    checkedCve: false,
  });
}

// Characteristic CDN CNAMEs from DNS complement header detection (called after
// DNS records are read in the scanStart action).
export function mergeCdnWafFromDns(partial: PartialScan): void {
  for (const cname of partial.dns?.cname ?? []) {
    const hit = CDN_CNAME_PATTERNS.find((p) => p.rx.test(cname));
    if (hit) upsertCdnWaf(partial, hit.name, tx(`CNAME DNS mengarah ke ${cname}`, `DNS CNAME points to ${cname}`));
  }
}

function headerFingerprint(page: FetchResult): {
  components: Component[];
  cdnWaf: CdnWafInfo[];
  cookies: CookieInfo[];
  wordpressSeen: boolean;
} {
  const components: Component[] = [];
  const server = page.headers.get("server") ?? "";
  const cdnWaf: CdnWafInfo[] = [];
  for (const sig of CDN_WAF_SIGNALS) {
    const evidence = sig.test(page.headers, server);
    if (evidence) {
      cdnWaf.push({ name: sig.name, evidence });
      upsertComponent(components, {
        name: sig.name,
        kind: "server",
        version: null,
        versionConfidence: "unknown",
        evidence,
        npmPackage: null,
        note: tx("Lapisan CDN/WAF terdeteksi; server origin di belakangnya tersembunyi, jadi lapisannya belum terverifikasi — bukan aman.", "CDN/WAF layer detected; the origin server behind it is hidden, so that layer is unverified — not safe."),
        checkedCve: false,
      });
    }
  }
  // Characteristic Imperva cookies are readable from the cookie name alone.
  const cookieNames = page.setCookies.join("; ");
  if (/visid_incap_|incap_ses_/i.test(cookieNames) && !cdnWaf.some((c) => c.name === "Imperva")) {
    cdnWaf.push({ name: "Imperva", evidence: tx("Cookie visid_incap/incap_ses khas Imperva", "visid_incap/incap_ses cookies characteristic of Imperva") });
    upsertComponent(components, {
      name: "Imperva",
      kind: "server",
      version: null,
      versionConfidence: "unknown",
      evidence: tx("Cookie visid_incap/incap_ses khas Imperva", "visid_incap/incap_ses cookies characteristic of Imperva"),
      npmPackage: null,
      note: tx("Lapisan CDN/WAF terdeteksi; server origin di belakangnya tersembunyi, jadi lapisannya belum terverifikasi — bukan aman.", "CDN/WAF layer detected; the origin server behind it is hidden, so that layer is unverified — not safe."),
      checkedCve: false,
    });
  }
// Server / runtime headers
if (server && !/^cloudflare$/i.test(server.trim())) {
  const m = server.match(/^([A-Za-z][\w.-]*?)(?:\/(\d+\.\d+(?:\.\d+)?))?(?:\s|$)/);
  const rawName = (m?.[1] ?? server).toLowerCase();
  const version = m?.[2] ?? null;
  // Canonical names for known servers; nginx/Apache get advisory matching
  // (WPVulnerability); IIS/LiteSpeed/OpenResty have no source yet.
  const canonical: Record<string, string> = {
    nginx: "Nginx", apache: "Apache", "microsoft-iis": "Microsoft IIS",
    litespeed: "LiteSpeed", openresty: "OpenResty", tomcat: "Apache Tomcat",
    "apache-coyote": "Apache Tomcat", coyote: "Apache Tomcat",
    akamaighost: "Akamai", cloudfront: "AWS CloudFront", sucuri: "Sucuri",
  };
  const name = canonical[rawName] ?? prettySlug(rawName);
  const matchable = rawName === "nginx" || rawName === "apache";
  // CDN/WAF banners already became components from characteristic-header detection above.
  if (!cdnWaf.some((c) => c.name === name)) upsertComponent(components, {
    name,
    kind: "server",
    version,
    versionConfidence: version ? "medium" : "unknown",
    evidence: tx(`Header Server: ${server}`, `Server header: ${server}`),
    npmPackage: null,
    note: !version
      ? tx("Banner tidak menyebut versi.", "The banner does not state a version.")
      : matchable
        ? tx("Versi dari banner server saja; patch backport distro bisa membuat CVE tidak berlaku, jadi maksimal Kemungkinan, tidak pernah Terkonfirmasi.", "Version from the server banner only; distro backport patches can make a CVE inapplicable, so at most Possible, never Confirmed.")
        : tx(`Sumber advisory CVE ${name} belum tersedia di CELAH; banner saja tidak cukup untuk vonis, belum terverifikasi.`, `No ${name} CVE advisory source is available in CELAH yet; a banner alone is not enough for a verdict, so this is unverified.`),
    checkedCve: false,
  });
}
// OpenSSL/Node.js tokens in the banner (e.g. Apache/2.4.57 (Unix)
// OpenSSL/1.1.1t): banner version only, at most Possible, matched
// against NVD via the curated CPE map.
const opensslToken = `${server} ${page.headers.get("x-powered-by") ?? ""}`.match(/OpenSSL\/(\d+\.\d+\.\d+[a-z]?)/i);
if (opensslToken?.[1]) {
  upsertComponent(components, {
    name: "OpenSSL", kind: "runtime", version: opensslToken[1],
    versionConfidence: "medium",
    evidence: tx(`Token OpenSSL/${opensslToken[1]} di header Server/X-Powered-By`, `OpenSSL/${opensslToken[1]} token in the Server/X-Powered-By header`),
    npmPackage: null,
    note: tx("Versi dari banner saja; patch backport distro bisa membuat CVE tidak berlaku, jadi maksimal Kemungkinan, tidak pernah Terkonfirmasi.", "Version from the banner only; distro backport patches can make a CVE inapplicable, so at most Possible, never Confirmed."),
    checkedCve: false,
  });
}
const nodeToken = `${server} ${page.headers.get("x-powered-by") ?? ""}`.match(/\bNode(?:\.js)?\/(\d+\.\d+\.\d+)/i);
if (nodeToken?.[1]) {
  upsertComponent(components, {
    name: "Node.js", kind: "runtime", version: nodeToken[1],
    versionConfidence: "medium",
    evidence: tx(`Token Node/${nodeToken[1]} di header Server/X-Powered-By`, `Node/${nodeToken[1]} token in the Server/X-Powered-By header`),
    npmPackage: null,
    note: tx("Versi dari banner saja; maksimal Kemungkinan, tidak pernah Terkonfirmasi dari banner.", "Version from the banner only; at most Possible, never Confirmed from a banner."),
    checkedCve: false,
  });
}
const poweredBy = page.headers.get("x-powered-by");
if (poweredBy) {
  const php = poweredBy.match(/PHP\/(\d+\.\d+(?:\.\d+)?)/i);
  // Frameworks that announce themselves exactly in X-Powered-By.
  const knownPowered: { rx: RegExp; name: string; npm: string | null }[] = [
    { rx: /^Express\b/i, name: "Express", npm: "express" },
    { rx: /^Next\.js\b/i, name: "Next.js", npm: "next" },
    { rx: /^ASP\.NET\b/i, name: "ASP.NET", npm: null },
    { rx: /^Nuxt\b/i, name: "Nuxt", npm: "nuxt" },
  ];
  const known = knownPowered.find((k) => k.rx.test(poweredBy.trim()));
  if (php?.[1]) {
    upsertComponent(components, {
      name: "PHP",
      kind: "runtime",
      version: php[1],
      versionConfidence: "medium",
      evidence: tx(`Header X-Powered-By: ${poweredBy}`, `X-Powered-By header: ${poweredBy}`),
      npmPackage: null,
      note: tx("Versi dari header saja; patch backport distro bisa membuat CVE tidak berlaku, jadi maksimal Kemungkinan, tidak pernah Terkonfirmasi.", "Version from the header only; distro backport patches can make a CVE inapplicable, so at most Possible, never Confirmed."),
      checkedCve: false,
    });
  } else if (known) {
    const version = poweredBy.match(VERSION_RX)?.[0] ?? null;
    upsertComponent(components, {
      name: known.name,
      kind: "framework",
      version,
      versionConfidence: version ? "medium" : "unknown",
      evidence: tx(`Header X-Powered-By: ${poweredBy}`, `X-Powered-By header: ${poweredBy}`),
      npmPackage: known.npm,
      note: version && !known.npm ? NO_CVE_NOTE(known.name) : version ? null : NO_VERSION_NOTE,
      checkedCve: false,
    });
  } else {
    upsertComponent(components, {
      name: poweredBy.split(/[<(/]/)[0]?.trim() || poweredBy,
      kind: "runtime",
      version: poweredBy.match(VERSION_RX)?.[0] ?? null,
      versionConfidence: "medium",
      evidence: tx(`Header X-Powered-By: ${poweredBy}`, `X-Powered-By header: ${poweredBy}`),
      npmPackage: null,
      note: null,
      checkedCve: false,
    });
  }
}
const aspNetVersion = page.headers.get("x-aspnet-version");
if (aspNetVersion) {
  const version = aspNetVersion.match(/\d+\.\d+(?:\.\d+)?/)?.[0] ?? null;
  upsertComponent(components, {
    name: "ASP.NET",
    kind: "framework",
    version,
    versionConfidence: version ? "medium" : "unknown",
    evidence: tx(`Header X-AspNet-Version: ${aspNetVersion}`, `X-AspNet-Version header: ${aspNetVersion}`),
    npmPackage: null,
    note: NO_CVE_NOTE("ASP.NET"),
    checkedCve: false,
  });
}
if (page.headers.get("x-drupal-cache") || page.headers.get("x-drupal-dynamic-cache")) {
  upsertComponent(components, {
    name: "Drupal",
    kind: "cms",
    version: null,
    versionConfidence: "unknown",
    evidence: tx("Header X-Drupal-Cache hadir", "X-Drupal-Cache header present"),
    npmPackage: null,
    note: NO_CVE_NOTE("Drupal"),
    checkedCve: false,
  });
}
if (page.headers.get("x-application-context")) {
  upsertComponent(components, {
    name: "Spring",
    kind: "framework",
    version: null,
    versionConfidence: "unknown",
    evidence: tx(`Header X-Application-Context: ${page.headers.get("x-application-context")}`, `X-Application-Context header: ${page.headers.get("x-application-context")}`),
    npmPackage: null,
    note: NO_VERSION_NOTE,
    checkedCve: false,
  });
}
if (server && /^Werkzeug\//i.test(server.trim())) {
  upsertComponent(components, {
    name: "Flask",
    kind: "framework",
    version: null,
    versionConfidence: "unknown",
    evidence: tx(`Header Server: ${server} (Werkzeug adalah server pengembangan Flask)`, `Server header: ${server} (Werkzeug is the Flask development server)`),
    npmPackage: null,
    note: tx("Versi pada banner adalah versi Werkzeug, bukan Flask; CVE tidak diklaim.", "The version in the banner is the Werkzeug version, not Flask; no CVE is claimed."),
    checkedCve: false,
  });
}
const setCookie = [...page.setCookies, page.headers.get("set-cookie") ?? ""].join(", ");
const cookieSignals: { rx: RegExp; name: string; kind: Component["kind"]; evidence: LocalizedText }[] = [
  { rx: /laravel_session/i, name: "Laravel", kind: "framework", evidence: tx("Cookie laravel_session", "Cookie laravel_session") },
  { rx: /(?:^|[,;]\s*)ci_session=/i, name: "CodeIgniter", kind: "framework", evidence: tx("Cookie ci_session", "Cookie ci_session") },
  { rx: /(?:^|[,;]\s*)csrftoken=/i, name: "Django", kind: "framework", evidence: tx("Cookie csrftoken", "Cookie csrftoken") },
  { rx: /ASP\.NET_SessionId/i, name: "ASP.NET", kind: "framework", evidence: tx("Cookie ASP.NET_SessionId", "Cookie ASP.NET_SessionId") },
  { rx: /(?:^|[,;]\s*)_shopify_[ys]=/i, name: "Shopify", kind: "cms", evidence: tx("Cookie _shopify_y/_shopify_s", "Cookie _shopify_y/_shopify_s") },
  { rx: /mage-cache-sessid/i, name: "Magento", kind: "cms", evidence: tx("Cookie mage-cache-sessid", "Cookie mage-cache-sessid") },
  { rx: /(?:^|[,;]\s*)PHPSESSID=/i, name: "PHP", kind: "runtime", evidence: tx("Cookie PHPSESSID khas sesi PHP", "PHPSESSID cookie characteristic of a PHP session") },
  { rx: /(?:^|[,;]\s*)JSESSIONID=/i, name: "Java Servlet", kind: "runtime", evidence: tx("Cookie JSESSIONID khas Java Servlet", "Cookie JSESSIONID characteristic of Java Servlet") },
  { rx: /(?:^|[,;]\s*)connect\.sid=/i, name: "Express", kind: "framework", evidence: tx("Cookie connect.sid khas Express/Node.js", "Cookie connect.sid characteristic of Express/Node.js") },
  { rx: /(?:^|[,;]\s*)_rails_session=/i, name: "Ruby on Rails", kind: "framework", evidence: tx("Cookie _rails_session", "Cookie _rails_session") },
  { rx: /(?:^|[,;]\s*)sessionid=/i, name: "Django", kind: "framework", evidence: tx("Cookie sessionid khas Django", "Cookie sessionid characteristic of Django") },
  { rx: /wordpress_logged_in_/i, name: "WordPress", kind: "cms", evidence: tx("Cookie wordpress_logged_in_*", "Cookie wordpress_logged_in_*") },
  { rx: /(?:^|[,;]\s*)PrestaShop-/i, name: "PrestaShop", kind: "cms", evidence: tx("Cookie PrestaShop-*", "Cookie PrestaShop-*") },
  { rx: /(?:^|[,;]\s*)OCSESSID=/i, name: "OpenCart", kind: "cms", evidence: tx("Cookie OCSESSID khas OpenCart", "Cookie OCSESSID characteristic of OpenCart") },
  { rx: /(?:^|[,;]\s*)MoodleSession=/i, name: "Moodle", kind: "cms", evidence: tx("Cookie MoodleSession", "Cookie MoodleSession") },
  { rx: /(?:^|[,;]\s*)DokuWiki=/i, name: "DokuWiki", kind: "cms", evidence: tx("Cookie DokuWiki", "Cookie DokuWiki") },
];
for (const sig of cookieSignals) {
  if (sig.rx.test(setCookie)) {
    upsertComponent(components, {
      name: sig.name,
      kind: sig.kind,
      version: null,
      versionConfidence: "unknown",
      evidence: sig.evidence,
      npmPackage: null,
      note: NO_VERSION_NOTE,
      checkedCve: false,
    });
  }
}

  // The characteristic WordPress REST API Link header announces the CMS without opening the page.
  const linkHeader = page.headers.get("link") ?? "";
  let wordpressSeen = false;
  if (/wp-json|api\.w\.org/i.test(linkHeader)) {
    wordpressSeen = true;
    upsertComponent(components, {
      name: "WordPress",
      kind: "cms",
      version: null,
      versionConfidence: "unknown",
      evidence: tx("Header Link mengumumkan endpoint /wp-json/ (api.w.org)", "Link header announcing the /wp-json/ endpoint (api.w.org)"),
      npmPackage: null,
      note: tx("Versi core tidak terekspos dari header; CVE tidak diklaim.", "The core version is not exposed by the header; no CVE is claimed."),
      checkedCve: false,
    });
  }
  return { components, cdnWaf, cookies: parseCookies(page.setCookies), wordpressSeen };
}

// Deep-check page signals from HTML the scan already fetched: forms,
// target=_blank links, third-party stylesheets, and characteristic
// directory-listing / debug-error markers. No new requests, no guessed
// paths; markers only ever describe pages already in hand.
export function collectPageSignals(html: string, pageUrl: URL): PageSignals {
  const forms: PageSignals["forms"] = [];
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    if (forms.length >= 20) break;
    const attrs = m[1] ?? "";
    const action = attrs.match(/\baction=["']([^"']*)["']/i)?.[1] ?? pageUrl.toString();
    const method = (attrs.match(/\bmethod=["']([^"']*)["']/i)?.[1] ?? "get").toLowerCase();
    forms.push({
      action: action.slice(0, 300),
      method,
      hasPassword: /<input\b[^>]*\btype=["']password["']/i.test(m[2] ?? ""),
    });
  }
  let blankLinksTotal = 0;
  let blankLinksUnsafe = 0;
  for (const m of html.matchAll(/<a\b[^>]*\btarget=["']_blank["'][^>]*>/gi)) {
    blankLinksTotal += 1;
    if (!/\brel=["'][^"']*\bnoopener\b/i.test(m[0])) blankLinksUnsafe += 1;
  }
  const styleHosts = new Set<string>();
  let styleCount = 0;
  let styleSri = 0;
  for (const m of html.matchAll(/<link\b[^>]*>/gi)) {
    const tag = m[0];
    const rel = (tag.match(/\brel=["']([^"']+)["']/i)?.[1] ?? "").toLowerCase();
    const href = tag.match(/\bhref=["']([^"']+)["']/i)?.[1];
    if (!href || (!rel.includes("stylesheet") && !/\.css($|\?)/i.test(href))) continue;
    let u: URL;
    try { u = new URL(href, pageUrl); } catch { continue; }
    if (u.hostname === pageUrl.hostname) continue;
    styleCount += 1;
    styleHosts.add(u.hostname);
    if (/\bintegrity=/i.test(tag)) styleSri += 1;
  }
  const disclosureMarkers: string[] = [];
  if (/<title>Index of \//i.test(html) || /<h1>Index of \//i.test(html) || /Directory listing for \//i.test(html)) {
    disclosureMarkers.push("directory-listing");
  }
  if (
    /Whoops, looks like something went wrong/i.test(html) ||
    /Ignition/i.test(html) && /laravel/i.test(html) ||
    /<title>.*(?:Django|Werkzeug) (?:Debug|Debugger)/i.test(html) ||
    /Server Error in '\/' Application/i.test(html) ||
    /Fatal error:.*on line \d+/i.test(html) ||
    /Stack trace:#[0-9]/i.test(html)
  ) {
    disclosureMarkers.push("debug-error");
  }
  return {
    forms,
    blankLinksTotal,
    blankLinksUnsafe,
    thirdPartyStyles: { count: styleCount, sriCount: styleSri, hosts: [...styleHosts].slice(0, 10) },
    disclosureMarkers,
  };
}

export async function stageFetchHomepage(
  targetInput: string,
  resolve: DnsResolver,
  opts?: { deep?: boolean; ownerVerified?: OwnerVerifiedInfo | null },
): Promise<PartialScan> {
  const deep = Boolean(opts?.deep && opts?.ownerVerified);
  const startedAtMs = Date.now();
  const target = parseTarget(targetInput);
  const page = await safeFetch(target, resolve, { maxBytes: 1_500_000, timeoutMs: 12_000 });
  const finalUrl = new URL(page.url);
  const securityHeaders: SecurityHeader[] = SECURITY_HEADERS.map((name) => {
    const value = page.headers.get(name);
    if (name === "x-frame-options" && !value) {
      // frame-ancestors in CSP is the modern X-Frame-Options replacement.
      const fa = page.headers.get("content-security-policy")?.match(/frame-ancestors[^;]*/i)?.[0];
      if (fa) return { name, present: true, value: `${fa.trim()} (from CSP)`.slice(0, 220) };
    }
    // CSP values are kept longer: the deep check parses directives.
    return { name, present: value !== null, value: value ? value.slice(0, name === "content-security-policy" ? 1600 : 220) : null };
  });
  const headerFp = headerFingerprint(page);
  if (page.status >= 400) {
    // Partial report: the target refused the homepage (WAF/bot protection,
    // auth, rate limit, or server error). CELAH does not impersonate a
    // browser or bypass protection; only what can be read politely from
    // the refusal response itself is reported, plus
    // TLS/DNS/security.txt in later stages. The verdict is forced to
    // Unverified at the matching stage.
    const retryAfter = page.headers.get("retry-after");
    const reason =
      page.status === 401
        ? tx("meminta autentikasi (HTTP 401)", "requires authentication (HTTP 401)")
        : page.status === 403
          ? tx("menolak diambil (HTTP 403) — kemungkinan WAF/proteksi bot atau izin akses", "refused to be fetched (HTTP 403) — likely a WAF/bot protection or access permission")
          : page.status === 404
            ? tx("membalas HTTP 404 untuk halaman utama", "returned HTTP 404 for the homepage")
            : page.status === 429
              ? tx(`membatasi laju permintaan (HTTP 429)${retryAfter ? `, Retry-After: ${retryAfter}` : ""}`, `is rate limiting requests (HTTP 429)${retryAfter ? `, Retry-After: ${retryAfter}` : ""}`)
              : page.status >= 500
                ? tx(`membalas error server (HTTP ${page.status})`, `returned a server error (HTTP ${page.status})`)
                : tx(`membalas HTTP ${page.status}`, `returned HTTP ${page.status}`);
    const partialReason = tx(
      `${target.hostname} ${reason.id}. Halaman utama tidak terbaca, jadi stack dan CVE-nya belum terverifikasi — bukan aman. Laporan parsial ini hanya dari header respons, TLS, DNS, dan security.txt yang bisa dibaca sopan.`,
      `${target.hostname} ${reason.en}. The homepage could not be read, so its stack and CVEs are unverified — not safe. This partial report only uses response headers, TLS, DNS, and security.txt that can be read politely.`,
    );
    return {
      target: target.hostname,
      ownerVerified: opts?.ownerVerified ?? null,
      deepScan: deep,
      finalUrl: page.url,
      httpStatus: page.status,
      startedAtMs,
      elapsedMs: Date.now() - startedAtMs,
      pageTitle: null,
      faviconUrl: null,
      faviconData: null,
      serverHeader: page.headers.get("server"),
      assetCount: 0,
      assetChecksCount: 0,
      redirectChain: page.redirectChain,
      securityHeaders,
      tls: null,
      thirdPartyScripts: [],
      securityTxt: null,
      sitemap: null,
      partialReport: true,
      partialReason,
      dns: null,
      cookies: headerFp.cookies,
      cors: null,
      mixedContent: null,
      cdnWaf: headerFp.cdnWaf,
      bundleAnalysis: null,
      pageSignals: null,
      secretHits: [],
      httpRedirect: null,
      ownerFindings: [],
      xPoweredBy: page.headers.get("x-powered-by"),
      publicSurface: {
        robots: null, manifest: null, serviceWorker: null,
        faviconHash: null, sourceMaps: { count: 0, examples: [] }, apiReferences: [],
      },
      components: headerFp.components,
      assetChecks: [],
      wpEvidence: [],
      notes: deep
        ? [
            partialReason,
            tx(`Domain ini terverifikasi milikmu, tetapi WAF/proteksi di depannya masih menolak user agent jujur "${UA}". Putihkan user agent itu di WAF milikmu sendiri (panduan di Panel Mode pemilik), lalu scan dalam lagi — CELAH tidak menyamar dan tidak menembus proteksi.`, `This domain is verified as yours, but the WAF/protection in front of it still rejects the honest user agent "${UA}". Allowlist that user agent in your own WAF (see the guide in the Owner mode panel), then run the deep scan again — CELAH does not impersonate a browser or bypass protection.`),
          ]
        : [partialReason],
    };
  }
  const html = page.body;
  const pageTitle =
    html
      .match(/<title[^>]*>([^<]{1,300})<\/title>/i)?.[1]
      ?.replace(/&#(\d+);/g, (_, n: string) => String.fromCodePoint(Number(n)))
      .replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'")
      .replace(/\s+/g, " ").trim() || null;
  // The favicon is fetched server-side via the validated fetch path and served from
  // our own blob; the viewing browser never contacts the target host.
  let faviconData: PartialScan["faviconData"] = null;
  let faviconHash: PublicSurface["faviconHash"] = null;
  const iconTag = html.match(/<link\b[^>]*\brel=["'][^"']*icon[^"']*["'][^>]*>/i)?.[0];
  const iconHref = iconTag?.match(/\bhref=["']([^"']+)["']/i)?.[1];
  if (iconHref) {
    try {
      const u = new URL(iconHref, finalUrl);
      if (u.protocol === "http:" || u.protocol === "https:") {
        const icon = await safeFetch(u, resolve, { maxBytes: 262_144, timeoutMs: 8_000, maxRedirects: 3 });
        const contentType = (icon.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
        if (icon.status < 400 && /^image\/(png|jpeg|gif|webp|x-icon|vnd\.microsoft\.icon)$/.test(contentType) && icon.bytes.byteLength > 0) {
          let binary = "";
          for (let i = 0; i < icon.bytes.byteLength; i += 8192) {
            binary += String.fromCharCode(...icon.bytes.subarray(i, i + 8192));
          }
          faviconData = { base64: btoa(binary), contentType };
          const digest = await crypto.subtle.digest("SHA-256", new Uint8Array(icon.bytes));
          faviconHash = {
            algorithm: "sha256",
            hash: Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join(""),
            bytes: icon.bytes.byteLength,
            contentType,
          };
        }
      }
    } catch { faviconData = null; }
  }
  const components: Component[] = headerFp.components;
  const assetChecks: AssetCheck[] = [];
  const notes: LocalizedText[] = [];
  const wpEvidence: PartialScan["wpEvidence"] = [];

  // Generator meta
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1]
    ?? html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i)?.[1];
  let wordpressSeen = headerFp.wordpressSeen;
  if (generator) {
    // Known generators: exact name + version from the generator string.
    // Those with a clear npm package (Astro, Gatsby, Docusaurus, VitePress)
    // get CVE matching; the rest honestly stay unverified.
    const knownGen: { rx: RegExp; name: string; kind: Component["kind"]; npm: string | null }[] = [
      { rx: /^WordPress\b/i, name: "WordPress", kind: "cms", npm: null },
      { rx: /^Drupal\b/i, name: "Drupal", kind: "cms", npm: null },
      { rx: /^Joomla!/i, name: "Joomla", kind: "cms", npm: null },
      { rx: /^Ghost\b/i, name: "Ghost", kind: "cms", npm: null },
      { rx: /^Magento\b/i, name: "Magento", kind: "cms", npm: null },
      { rx: /^Hugo\b/i, name: "Hugo", kind: "framework", npm: null },
      { rx: /^Jekyll\b/i, name: "Jekyll", kind: "framework", npm: null },
      { rx: /^Astro\b/i, name: "Astro", kind: "framework", npm: "astro" },
      { rx: /^Gatsby\b/i, name: "Gatsby", kind: "framework", npm: "gatsby" },
      { rx: /^Docusaurus\b/i, name: "Docusaurus", kind: "framework", npm: "@docusaurus/core" },
      { rx: /^VitePress\b/i, name: "VitePress", kind: "framework", npm: "vitepress" },
      { rx: /^Next\.js\b/i, name: "Next.js", kind: "framework", npm: "next" },
      { rx: /^Nuxt\b/i, name: "Nuxt", kind: "framework", npm: "nuxt" },
      { rx: /^Webflow\b/i, name: "Webflow", kind: "cms", npm: null },
      { rx: /^Eleventy\b/i, name: "Eleventy", kind: "framework", npm: "@11ty/eleventy" },
      { rx: /^Hexo\b/i, name: "Hexo", kind: "framework", npm: "hexo" },
      { rx: /^Pelican\b/i, name: "Pelican", kind: "framework", npm: null },
      { rx: /^MkDocs\b/i, name: "MkDocs", kind: "framework", npm: null },
      { rx: /^Sphinx\b/i, name: "Sphinx", kind: "framework", npm: null },
      { rx: /^TYPO3\b/i, name: "TYPO3", kind: "cms", npm: null },
      { rx: /^Craft CMS\b/i, name: "Craft CMS", kind: "cms", npm: null },
      { rx: /^Statamic\b/i, name: "Statamic", kind: "cms", npm: null },
      { rx: /^Grav\b/i, name: "Grav", kind: "cms", npm: null },
      { rx: /^October CMS\b/i, name: "October CMS", kind: "cms", npm: null },
      { rx: /^Concrete CMS\b/i, name: "Concrete CMS", kind: "cms", npm: null },
      { rx: /^MediaWiki\b/i, name: "MediaWiki", kind: "cms", npm: null },
      { rx: /^Moodle\b/i, name: "Moodle", kind: "cms", npm: null },
    ];
    const known = knownGen.find((k) => k.rx.test(generator.trim()));
    const genVersion = generator.match(/\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?/)?.[0] ?? null;
    if (known) {
      if (known.name === "WordPress") {
        wordpressSeen = true;
        if (genVersion) wpEvidence.push({ version: genVersion, source: tx("meta generator", "meta generator") });
      }
      upsertComponent(components, {
        name: known.name,
        kind: known.kind,
        version: genVersion,
        versionConfidence: genVersion ? "medium" : "unknown",
        evidence: tx(`Meta generator: ${generator}`, `Generator meta: ${generator}`),
        npmPackage: known.npm,
        note: genVersion && !known.npm && known.name !== "WordPress" ? NO_CVE_NOTE(known.name) : genVersion ? null : NO_VERSION_NOTE,
        checkedCve: false,
      });
    } else {
      const name = generator.replace(/\s*v?\d+\.\d+.*$/, "").trim() || generator;
      upsertComponent(components, {
        name,
        kind: "cms",
        version: genVersion,
        versionConfidence: genVersion ? "medium" : "unknown",
        evidence: tx(`Meta generator: ${generator}`, `Generator meta: ${generator}`),
        npmPackage: null,
        note: genVersion ? NO_CVE_NOTE(name) : NO_VERSION_NOTE,
        checkedCve: false,
      });
    }
  }

  // Assets referenced by the page
  const assetUrls: { url: URL; tag: string; integrity: boolean; rel: string; module: boolean }[] = [];
  const tagRx = /<(script|link)\b[^>]*>/gi;
  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = tagRx.exec(html)) !== null && assetUrls.length < (deep ? 1200 : 500)) {
    const tag = tagMatch[0];
    const ref = tag.match(/\b(?:src|href)=["']([^"']+)["']/i)?.[1];
    if (!ref || ref.startsWith("data:") || ref.startsWith("blob:")) continue;
    try {
      assetUrls.push({
        url: new URL(ref, finalUrl),
        tag: tagMatch[1]!.toLowerCase(),
        integrity: /\bintegrity=/i.test(tag),
        rel: (tag.match(/\brel=["']([^"']+)["']/i)?.[1] ?? "").toLowerCase(),
        module: /\btype=["']module["']/i.test(tag),
      });
    } catch {
      // ignore malformed asset URLs
    }
  }

  const thirdParty = new Map<string, { count: number; sri: number; example: string }>();
  const wpPlugins = new Map<string, string | null>();
  const wpThemes = new Map<string, string | null>();
  const cssCandidates: string[] = [];

  for (const asset of assetUrls) {
    const path = asset.url.pathname;
    const verClean = versionFromQuery(asset.url);

    const plugin = path.match(/\/wp-content\/plugins\/([a-z0-9][a-z0-9-_]*)\//i);
    if (plugin?.[1]) {
      wordpressSeen = true;
      const slug = plugin[1].toLowerCase();
      if (!wpPlugins.has(slug) || (verClean && !wpPlugins.get(slug))) wpPlugins.set(slug, verClean);
      continue;
    }
    const theme = path.match(/\/wp-content\/themes\/([a-z0-9][a-z0-9-_]*)\//i);
    if (theme?.[1]) {
      wordpressSeen = true;
      const slug = theme[1].toLowerCase();
      if (!wpThemes.has(slug) || (verClean && !wpThemes.get(slug))) wpThemes.set(slug, verClean);
      continue;
    }
    if (path.includes("/wp-includes/") || path.includes("/wp-content/")) {
      wordpressSeen = true;
      if (verClean && path.includes("/wp-includes/")) {
        if (!wpEvidence.some((e) => e.source.en === "core asset version query")) {
          wpEvidence.push({ version: verClean, source: tx("query versi aset inti", "core asset version query") });
        }
        upsertComponent(components, {
          name: "WordPress",
          kind: "cms",
          version: verClean,
          versionConfidence: "medium",
          evidence: tx(`Query versi aset inti: ${path} (versi ${verClean})`, `Core asset version query: ${path} (version ${verClean})`),
          npmPackage: null,
          note: null,
          checkedCve: false,
        });
      }
      continue;
    }
    // Characteristic framework/CMS asset paths: distinctive enough to stand alone.
    const pathMarkers: { test: boolean; name: string; kind: Component["kind"]; npm: string | null; evidence: LocalizedText }[] = [
      { test: path.includes("/_next/static/"), name: "Next.js", kind: "framework", npm: "next", evidence: tx(`Aset khas Next.js: ${path}`, `Characteristic Next.js asset: ${path}`) },
      { test: path.includes("/_nuxt/"), name: "Nuxt", kind: "framework", npm: "nuxt", evidence: tx(`Aset khas Nuxt: ${path}`, `Characteristic Nuxt asset: ${path}`) },
      { test: path.includes("/_astro/"), name: "Astro", kind: "framework", npm: "astro", evidence: tx(`Aset khas Astro: ${path}`, `Characteristic Astro asset: ${path}`) },
      { test: path.includes("/_app/immutable/"), name: "SvelteKit", kind: "framework", npm: "@sveltejs/kit", evidence: tx(`Aset khas SvelteKit: ${path}`, `Characteristic SvelteKit asset: ${path}`) },
      { test: path.includes("/page-data/"), name: "Gatsby", kind: "framework", npm: "gatsby", evidence: tx(`Aset khas Gatsby: ${path}`, `Characteristic Gatsby asset: ${path}`) },
      { test: path.includes("/sites/default/files/") || path.includes("/core/misc/drupal"), name: "Drupal", kind: "cms", npm: null, evidence: tx(`Aset khas Drupal: ${path}`, `Characteristic Drupal asset: ${path}`) },
      { test: path.includes("/media/jui/") || path.includes("/media/system/js/"), name: "Joomla", kind: "cms", npm: null, evidence: tx(`Aset khas Joomla: ${path}`, `Characteristic Joomla asset: ${path}`) },
      { test: /\/static\/version\d+\//.test(path), name: "Magento", kind: "cms", npm: null, evidence: tx(`Aset khas Magento: ${path}`, `Characteristic Magento asset: ${path}`) },
      { test: path.includes("/content/themes/"), name: "Ghost", kind: "cms", npm: null, evidence: tx(`Aset theme Ghost: ${path}`, `Ghost theme asset: ${path}`) },
      { test: asset.url.hostname === "cdn.shopify.com", name: "Shopify", kind: "cms", npm: null, evidence: tx(`Aset dari cdn.shopify.com: ${path}`, `Asset from cdn.shopify.com: ${path}`) },
      { test: path.includes("/typo3conf/") || path.includes("/typo3temp/"), name: "TYPO3", kind: "cms", npm: null, evidence: tx(`Aset khas TYPO3: ${path}`, `Characteristic TYPO3 asset: ${path}`) },
      { test: path.includes("/etc.clientlibs/"), name: "Adobe Experience Manager", kind: "cms", npm: null, evidence: tx(`Aset khas Adobe Experience Manager: ${path}`, `Characteristic Adobe Experience Manager asset: ${path}`) },
      { test: path.includes("/_framer/") || asset.url.hostname === "framerusercontent.com", name: "Framer", kind: "cms", npm: null, evidence: tx(`Aset khas Framer: ${path}`, `Characteristic Framer asset: ${path}`) },
      { test: asset.url.hostname === "static.parastorage.com", name: "Wix", kind: "cms", npm: null, evidence: tx(`Aset dari static.parastorage.com: ${path}`, `Asset from static.parastorage.com: ${path}`) },
      { test: asset.url.hostname === "static1.squarespace.com", name: "Squarespace", kind: "cms", npm: null, evidence: tx(`Aset dari static1.squarespace.com: ${path}`, `Asset from static1.squarespace.com: ${path}`) },
      { test: path.includes("/livewire/") || path.includes("/vendor/livewire/"), name: "Laravel Livewire", kind: "framework", npm: null, evidence: tx(`Aset khas Laravel Livewire: ${path}`, `Characteristic Laravel Livewire asset: ${path}`) },
      { test: path.includes("/_blazor/"), name: "Blazor", kind: "framework", npm: null, evidence: tx(`Aset khas Blazor: ${path}`, `Characteristic Blazor asset: ${path}`) },
      { test: path.includes("/VAADIN/"), name: "Vaadin", kind: "framework", npm: null, evidence: tx(`Aset khas Vaadin: ${path}`, `Characteristic Vaadin asset: ${path}`) },
    ];
    const marker = pathMarkers.find((m) => m.test);
    if (marker) {
      upsertComponent(components, {
        name: marker.name,
        kind: marker.kind,
        version: null,
        versionConfidence: "unknown",
        evidence: marker.evidence,
        npmPackage: marker.npm,
        note: NO_VERSION_NOTE,
        checkedCve: false,
      });
      continue;
    }
    if (asset.url.hostname === "cdn.tailwindcss.com") {
      const version = path.match(/\/(\d+\.\d+\.\d+)/)?.[1] ?? null;
      upsertComponent(components, {
        name: "Tailwind CSS",
        kind: "library",
        version,
        versionConfidence: version ? "medium" : "unknown",
        evidence: tx(`Script Play CDN Tailwind: ${asset.url.toString()}`, `Tailwind Play CDN script: ${asset.url.toString()}`),
        npmPackage: "tailwindcss",
        note: version ? null : NO_VERSION_NOTE,
        checkedCve: false,
      });
      continue;
    }

    const isCss = asset.tag === "link" && (asset.rel.includes("stylesheet") || /\.css($|\?)/i.test(path));
    if (isCss && cssCandidates.length < (deep ? 20 : 10) && !cssCandidates.includes(asset.url.toString())) {
      cssCandidates.push(asset.url.toString());
    }

    if (asset.tag === "script" || isCss) {
      const filename = path.split("/").pop() ?? path;
      const pathLower = path.toLowerCase();
      let matchedLib = false;
      for (const lib of LIB_DEFS) {
        if (isCss && !lib.cssOk) continue;
        const m = libMatchesPath(lib, pathLower);
        if (!m) continue;
        matchedLib = true;
        const version = m.version ?? verClean;
        upsertComponent(components, {
          name: lib.name,
          kind: lib.kind,
          version,
          versionConfidence: version ? "medium" : "unknown",
          evidence: tx(`${isCss ? "Stylesheet" : "Script"} dimuat: ${asset.url.toString()}`, `${isCss ? "Stylesheet" : "Script"} loaded: ${asset.url.toString()}`),
          npmPackage: lib.npm,
          note: version
            ? tx("Versi dari nama/path file; dikuatkan dari banner file bila terbaca.", "Version from the file name/path; corroborated by the file banner when readable.")
            : NO_VERSION_NOTE,
          checkedCve: false,
        });
        // A file banner corroborates the version (and can supply a missing one).
        const queued = assetChecks.some((a) => a.type === "js-banner" && a.componentName === lib.name);
        if (!queued && lib.bannerRx && assetChecks.filter((a) => a.type === "js-banner").length < (deep ? 48 : 24)) {
          assetChecks.push({ type: "js-banner", url: asset.url.toString(), componentName: lib.name });
        }
        break;
      }
      if (!matchedLib && asset.tag === "script" && asset.url.hostname !== finalUrl.hostname) {
        const host = asset.url.hostname;
        const entry = thirdParty.get(host) ?? { count: 0, sri: 0, example: filename };
        entry.count += 1;
        if (asset.integrity) entry.sri += 1;
        thirdParty.set(host, entry);
      }
    }
  }

  for (const marker of HTML_MARKERS) {
    const m = html.match(marker.rx);
    if (!m) continue;
    const version = marker.versionGroup ? (m[1] ?? null) : null;
    upsertComponent(components, {
      name: marker.name,
      kind: marker.kind,
      version,
      versionConfidence: version ? "strong" : "unknown",
      evidence: version ? tx(`${marker.evidence.id}: ${m[0]}`, `${marker.evidence.en}: ${m[0]}`) : marker.evidence,
      npmPackage: marker.npm,
      note: version ? null : NO_VERSION_NOTE,
      checkedCve: false,
    });
  }
  // Production Vite: two signals at once (hashed module script in /assets/
  // + modulepreload) — one signal alone is not enough.
  if (
    /<script[^>]+type=["']module["'][^>]+src=["'][^"']*\/assets\/[^"']*-[A-Za-z0-9_-]{8,}\.js["']/.test(html) &&
    /rel=["']modulepreload["']/.test(html)
  ) {
    upsertComponent(components, {
      name: "Vite",
      kind: "build",
      version: null,
      versionConfidence: "unknown",
      evidence: tx("Pola aset khas Vite: module script ber-hash di /assets/ + modulepreload", "Characteristic Vite asset pattern: hashed module script in /assets/ + modulepreload"),
      npmPackage: null,
      note: NO_VERSION_NOTE,
      checkedCve: false,
    });
  }
  // Banners in compiled CSS (Tailwind/Bootstrap/Font Awesome) are checked in
  // stage 2; at most the first referenced CSS files.
  for (const url of cssCandidates.slice(0, deep ? 12 : 6)) {
    assetChecks.push({ type: "css-banner", url, componentName: "" });
  }

  // JS bundle analysis (not rendering): same-host bundles referenced by
  // the page (script + modulepreload) are queued for stage 2, prioritizing
  // module scripts and characteristic SPA bundle names. Limits: 10 public / 16 owner.
  const bundleCandidates = new Map<string, number>();
  for (const asset of assetUrls) {
    const isScript = asset.tag === "script" || asset.rel.includes("modulepreload");
    if (!isScript) continue;
    if (asset.url.hostname !== finalUrl.hostname) continue;
    if (!/\.(?:js|mjs)$/i.test(asset.url.pathname)) continue;
    const filename = (asset.url.pathname.split("/").pop() ?? "").toLowerCase();
    let score = 0;
    if (asset.module || asset.rel.includes("modulepreload")) score += 3;
    if (/(^|[-_.])(main|app|index|framework|vendor|chunk|runtime|bundle|entry|client)([-_.]|$)/.test(filename)) score += 2;
    if (/\/(assets|_next|_nuxt|_app)\//.test(asset.url.pathname)) score += 1;
    if (assetChecks.some((a) => a.type === "js-banner" && a.url === asset.url.toString())) score -= 1;
    const key = asset.url.toString();
    bundleCandidates.set(key, Math.max(bundleCandidates.get(key) ?? -1, score));
  }
  for (const [url] of [...bundleCandidates.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, deep ? 16 : 10)) {
    assetChecks.push({ type: "js-bundle", url, componentName: "" });
  }

  // Large inline scripts in the same HTML are analyzed directly from
  // the already-fetched page (no extra requests).
  const bundleAnalysis: BundleAnalysisInfo = {
    method: "bundle-analysis",
    bundlesChecked: 0,
    inlineChecked: 0,
    sourceMapsChecked: 0,
  };
  const inlineScripts = [...html.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)]
    .map((m) => m[1] ?? "")
    .filter((body) => body.length > 2000)
    .sort((a, b) => b.length - a.length)
    .slice(0, 5);
  const secretHits: SecretHit[] = [];
  for (const body of inlineScripts) {
    analyzeBundleBody({ components }, body.slice(0, 524_288), tx("script inline halaman utama", "homepage inline script"));
    // Secret-pattern scan of the already-fetched inline script; hits are
    // masked, full values are never stored.
    secretHits.push(...scanSecrets(body.slice(0, 524_288), tx("script inline halaman utama", "homepage inline script")));
    bundleAnalysis.inlineChecked += 1;
  }

  if (wordpressSeen && !components.some((c) => c.name === "WordPress")) {
    upsertComponent(components, {
      name: "WordPress",
      kind: "cms",
      version: null,
      versionConfidence: "unknown",
      evidence: tx("Path /wp-content/ pada aset halaman", "/wp-content/ path in page assets"),
      npmPackage: null,
      note: tx("Versi core tidak terekspos; CVE tidak diklaim.", "The core version is not exposed; no CVE is claimed."),
      checkedCve: false,
    });
  }
  if (wordpressSeen) {
    // Public readme.html corroborates the core version; RSS generator and /wp-json/
    // only when no version is readable at all.
    assetChecks.push({ type: "wp-core-readme", url: new URL("/readme.html", finalUrl).toString(), componentName: "WordPress" });
    const wpComp = components.find((c) => c.name === "WordPress");
    if (!wpComp?.version) {
      assetChecks.push({ type: "wp-feed", url: new URL("/feed/", finalUrl).toString(), componentName: "WordPress" });
      assetChecks.push({ type: "wp-json", url: new URL("/wp-json/", finalUrl).toString(), componentName: "WordPress" });
    }
  }

  for (const [slug, ver] of [...wpPlugins.entries()].slice(0, deep ? 40 : 20)) {
    upsertComponent(components, {
      name: `Plugin ${prettySlug(slug)}`,
      kind: "plugin",
      version: ver,
      versionConfidence: ver ? "medium" : "unknown",
      evidence: ver
        ? tx(`Aset /wp-content/plugins/${slug}/ dengan query versi ${ver}`, `/wp-content/plugins/${slug}/ asset with version query ${ver}`)
        : tx(`Aset /wp-content/plugins/${slug}/ tanpa versi terbaca`, `/wp-content/plugins/${slug}/ asset with no readable version`),
      npmPackage: null,
      note: ver ? null : tx("Versi plugin tidak terbaca; CVE tidak diklaim.", "The plugin version is not readable; no CVE is claimed."),
      checkedCve: false,
      slug,
    });
    assetChecks.push({
      type: "wp-readme",
      url: new URL(`/wp-content/plugins/${slug}/readme.txt`, finalUrl).toString(),
      componentName: `Plugin ${prettySlug(slug)}`,
    });
  }
  for (const [slug, ver] of [...wpThemes.entries()].slice(0, deep ? 12 : 8)) {
    upsertComponent(components, {
      name: `Theme ${prettySlug(slug)}`,
      kind: "theme",
      version: ver,
      versionConfidence: ver ? "medium" : "unknown",
      evidence: ver
        ? tx(`Aset /wp-content/themes/${slug}/ dengan query versi ${ver}`, `/wp-content/themes/${slug}/ asset with version query ${ver}`)
        : tx(`Aset /wp-content/themes/${slug}/ tanpa versi terbaca`, `/wp-content/themes/${slug}/ asset with no readable version`),
      npmPackage: null,
      note: ver ? null : tx("Versi theme tidak terbaca; CVE tidak diklaim.", "The theme version is not readable; no CVE is claimed."),
      checkedCve: false,
      slug,
    });
    assetChecks.push({
      type: "wp-theme-css",
      url: new URL(`/wp-content/themes/${slug}/style.css`, finalUrl).toString(),
      componentName: `Theme ${prettySlug(slug)}`,
    });
  }

  for (const [host, info] of [...thirdParty.entries()].slice(0, deep ? 40 : 20)) {
    upsertComponent(components, {
      name: host,
      kind: "script",
      version: null,
      versionConfidence: "unknown",
      evidence: tx(`${info.count} script pihak ketiga dari ${host} (mis. ${info.example}), SRI pada ${info.sri} dari ${info.count}`, `${info.count} third-party scripts from ${host} (e.g. ${info.example}), SRI on ${info.sri} of ${info.count}`),
      npmPackage: null,
      note: info.sri < info.count ? tx("Sebagian script tanpa Subresource Integrity (SRI).", "Some scripts lack Subresource Integrity (SRI).") : tx("Semua script memakai SRI.", "All scripts use SRI."),
      checkedCve: false,
    });
  }

  if (page.truncated) notes.push(tx("Halaman utama sangat besar; hanya bagian awal yang diperiksa.", "The homepage is very large; only the beginning was inspected."));
  if (components.length === 0) {
    notes.push(tx("Tidak ada teknologi yang bisa diidentifikasi dari permukaan publik halaman ini.", "No technology could be identified from this page's public surface."));
  }

  // Stage-2 evidence priority: JS/CSS banners (they decide CVEs) first, then
  // WordPress readme/headers; the total is capped so scans stay fast.
  const checkRank = (a: AssetCheck) =>
    a.type === "js-banner" ? 0 : a.type === "js-bundle" ? 1 : a.type === "css-banner" ? 2 : a.type === "wp-json" || a.type === "wp-feed" ? 4 : 3;
  const trimmedChecks = [...assetChecks].sort((a, b) => checkRank(a) - checkRank(b)).slice(0, deep ? 110 : 48);
  // Mixed content: http:// subresources on an https page (script, style,
  // images, iframes, media). <a> links are not mixed content and are not counted.
  let mixedContent: MixedContentInfo | null = null;
  if (finalUrl.protocol === "https:") {
    const mixed = new Set<string>();
    const subRx = /<(script|link|img|iframe|source|video|audio|embed|object)\b[^>]*>/gi;
    let mm: RegExpExecArray | null;
    while ((mm = subRx.exec(html)) !== null && mixed.size < 50) {
      const tag = mm[0];
      // <link> is only a subresource when its rel is stylesheet/icon/preload;
      // alternate/feed/canonical links are not loaded by browsers as assets.
      if (mm[1]!.toLowerCase() === "link") {
        const rel = (tag.match(/\brel=["']([^"']+)["']/i)?.[1] ?? "").toLowerCase();
        if (!/(stylesheet|icon|preload|modulepreload)/.test(rel)) continue;
      }
      const ref = tag.match(/\b(?:src|href|data)=["'](http:\/\/[^"']+)["']/i)?.[1];
      if (ref) mixed.add(ref.slice(0, 220));
    }
    mixedContent = { count: mixed.size, examples: [...mixed].slice(0, 5) };
  }
  // Third-party services + API references from the HTML/assets the site
  // itself references. Manifest/service worker only as referenced by the page.
  for (const svc of detectServices(html, assetUrls.map((a) => a.url.toString()))) {
    upsertComponent(components, svc);
  }
  const manifestTag = html.match(/<link\b[^>]*\brel=["']manifest["'][^>]*>/i)?.[0];
  const manifestHref = manifestTag?.match(/\bhref=["']([^"']+)["']/i)?.[1] ?? null;
  let manifestUrl: string | null = null;
  if (manifestHref) {
    try {
      const u = new URL(manifestHref, finalUrl);
      if (u.protocol === "http:" || u.protocol === "https:") manifestUrl = u.toString();
    } catch { manifestUrl = null; }
  }
  const swRef = html.match(/navigator\.serviceWorker\.register\(\s*["'`]([^"'`]+)["'`]/)?.[1] ?? null;
  let serviceWorkerUrl: string | null = null;
  if (swRef) {
    try {
      const u = new URL(swRef, finalUrl);
      if (u.protocol === "http:" || u.protocol === "https:") serviceWorkerUrl = u.toString();
    } catch { serviceWorkerUrl = null; }
  }
  const publicSurface: PublicSurface = {
    robots: null,
    manifest: null,
    serviceWorker: serviceWorkerUrl ? { present: false, url: serviceWorkerUrl } : null,
    faviconHash,
    sourceMaps: { count: 0, examples: [] },
    apiReferences: extractApiReferences(html, page.url, tx("halaman utama", "homepage")),
  };
  return {
    target: target.hostname,
    ownerVerified: opts?.ownerVerified ?? null,
    deepScan: deep,
    finalUrl: page.url,
    httpStatus: page.status,
    startedAtMs,
    elapsedMs: Date.now() - startedAtMs,
    pageTitle,
    faviconUrl: null,
    faviconData,
    serverHeader: page.headers.get("server"),
    assetCount: assetUrls.length,
    assetChecksCount: trimmedChecks.length,
    redirectChain: page.redirectChain,
    securityHeaders,
    tls: null,
    thirdPartyScripts: [...thirdParty.entries()].map(([host, info]) => ({
      host, count: info.count, sriCount: info.sri, example: info.example,
    })),
    securityTxt: null,
    sitemap: null,
    partialReport: false,
    partialReason: null,
    dns: null,
    cookies: headerFp.cookies,
    cors: null,
    mixedContent,
    cdnWaf: headerFp.cdnWaf,
    bundleAnalysis,
    pageSignals: collectPageSignals(html, finalUrl),
    secretHits,
    httpRedirect: null,
    ownerFindings: [],
    xPoweredBy: page.headers.get("x-powered-by"),
    publicSurface,
    manifestUrl,
    serviceWorkerUrl,
    components,
    assetChecks: trimmedChecks,
    wpEvidence,
    notes,
  };
}

// ---------- Stage-2 fingerprint: version evidence from assets + deeper scan ----------

async function runAssetChecks(partial: PartialScan, checks: AssetCheck[], resolve: DnsResolver): Promise<void> {
  await Promise.all(
    checks.map(async (check) => {
      const comp = partial.components.find((c) => c.name === check.componentName);
      if (!comp && check.type !== "css-banner" && check.type !== "js-bundle") return;
      try {
        const url = new URL(check.url);
        const res = await safeFetch(url, resolve, {
          maxBytes: check.type === "js-bundle" ? 1_600_000 : 262_144,
          timeoutMs: check.type === "js-bundle" ? 10_000 : 8_000,
          maxRedirects: 3,
        });
        if (res.status >= 400) return;
        if (check.type === "js-bundle") {
          // Bundle analysis, not rendering: characteristic framework/library patterns
          // in the bundle body, then the public source map it references
          // (same host as the bundle, capped per scan).
          partial.bundleAnalysis ??= { method: "bundle-analysis", bundlesChecked: 0, inlineChecked: 0, sourceMapsChecked: 0 };
          partial.bundleAnalysis.bundlesChecked += 1;
          analyzeBundleBody(partial, res.body, tx(url.pathname, url.pathname));
          partial.secretHits = [...(partial.secretHits ?? []), ...scanSecrets(res.body, tx(`bundle ${url.pathname}`, `bundle ${url.pathname}`))].slice(0, 20);
          mergeApiReferences(partial, extractApiReferences(res.body, url.toString(), tx(`bundle ${url.pathname}`, `bundle ${url.pathname}`)));
          for (const svc of detectServices(res.body.slice(0, 262_144))) {
            upsertComponent(partial.components, svc);
          }
          const mapRef = [...res.body.matchAll(/sourceMappingURL=([^\s"']+)/g)].pop()?.[1];
          if (mapRef && !mapRef.startsWith("data:") && partial.bundleAnalysis.sourceMapsChecked < 6) {
            try {
              const mapUrl = new URL(mapRef, url);
              if (mapUrl.hostname === url.hostname && (mapUrl.protocol === "http:" || mapUrl.protocol === "https:")) {
                partial.bundleAnalysis.sourceMapsChecked += 1;
                const mapRes = await safeFetch(mapUrl, resolve, { maxBytes: 1_600_000, timeoutMs: 10_000, maxRedirects: 3 });
                if (mapRes.status < 400) {
                  analyzeSourceMapBody(partial, mapRes.body, mapUrl.pathname);
                  partial.secretHits = [...(partial.secretHits ?? []), ...scanSecrets(mapRes.body, tx(`source map ${mapUrl.pathname}`, `source map ${mapUrl.pathname}`))].slice(0, 20);
                  mergeApiReferences(partial, []);
                  if (partial.publicSurface) {
                    partial.publicSurface.sourceMaps.count += 1;
                    if (partial.publicSurface.sourceMaps.examples.length < 6) {
                      partial.publicSurface.sourceMaps.examples.push(mapUrl.pathname);
                    }
                  }
                }
              }
            } catch { /* source map fetch failed: bundle results still used */ }
          }
        } else
        if (check.type === "js-banner" && comp) {
          const lib = LIB_DEFS.find((l) => l.name === check.componentName && l.bannerRx);
          const m = lib?.bannerRx ? res.body.slice(0, 131_072).match(lib.bannerRx) : null;
          if (m?.[1]) {
            // Three.js announces REVISION (e.g. 160) = npm version 0.160.0.
            comp.version = comp.name === "Three.js" && /^\d+$/.test(m[1]) ? `0.${m[1]}.0` : m[1];
            comp.versionConfidence = "strong";
            comp.evidence = tx(`Banner versi di file ${url.pathname}: "${m[0]}"`, `Version banner in file ${url.pathname}: "${m[0]}"`);
            comp.note = null;
          }
        } else if (check.type === "css-banner") {
          // Compiled CSS often carries a version banner in its opening comment.
          const cssBanners: { rx: RegExp; name: string; npm: string }[] = [
            { rx: /tailwindcss v(\d+\.\d+\.\d+)/, name: "Tailwind CSS", npm: "tailwindcss" },
            { rx: /Bootstrap v(\d+\.\d+\.\d+)/, name: "Bootstrap", npm: "bootstrap" },
            { rx: /Font Awesome Free (\d+\.\d+\.\d+)/, name: "Font Awesome", npm: "@fortawesome/fontawesome-free" },
          ];
          for (const b of cssBanners) {
            const m = res.body.slice(0, 131_072).match(b.rx);
            if (m?.[1]) {
              upsertComponent(partial.components, {
                name: b.name,
                kind: "library",
                version: m[1],
                versionConfidence: "strong",
                evidence: tx(`Banner versi di CSS ${url.pathname}: "${m[0]}"`, `Version banner in CSS ${url.pathname}: "${m[0]}"`),
                npmPackage: b.npm,
                note: null,
                checkedCve: false,
              });
            }
          }
        } else if (check.type === "wp-readme" && comp) {
          const m = res.body.match(/Stable tag:\s*(\d+\.\d+(?:\.\d+)?)/i);
          if (m?.[1]) {
            comp.version = m[1];
            comp.versionConfidence = "strong";
            comp.evidence = tx(`${url.pathname} → Stable tag: ${m[1]}`, `${url.pathname} → Stable tag: ${m[1]}`);
            comp.note = null;
          }
        } else if (check.type === "wp-theme-css" && comp) {
          const m = res.body.slice(0, 8192).match(/^\s*Version:\s*(\d+\.\d+(?:\.\d+)?)/im);
          if (m?.[1]) {
            comp.version = m[1];
            comp.versionConfidence = "strong";
            comp.evidence = tx(`Header ${url.pathname} → Version: ${m[1]}`, `Header ${url.pathname} → Version: ${m[1]}`);
            comp.note = null;
          }
        } else if (check.type === "wp-core-readme" && comp) {
          // WordPress's bundled readme.html announces the exact core version.
          const m = res.body.slice(0, 65_536).match(/Version\s+(\d+\.\d+(?:\.\d+)?)/);
          if (m?.[1] && /wordpress/i.test(res.body.slice(0, 65_536))) {
            partial.wpEvidence.push({ version: m[1], source: tx("readme.html", "readme.html") });
            if (!comp.version) {
              comp.version = m[1];
              comp.versionConfidence = "strong";
              comp.evidence = tx(`/readme.html publik → Version ${m[1]}`, `Public /readme.html → Version ${m[1]}`);
              comp.note = null;
            } else if (comp.version === m[1]) {
              comp.versionConfidence = "strong";
              comp.evidence = tx(`${comp.evidence.id}; dikuatkan /readme.html → Version ${m[1]}`, `${comp.evidence.en}; corroborated by /readme.html → Version ${m[1]}`);
            } else {
              comp.note = tx(`readme.html menyebut versi ${m[1]}, berbeda dari bukti lain (${comp.version}); versi belum dikuatkan.`, `readme.html states version ${m[1]}, which differs from other evidence (${comp.version}); the version is not yet corroborated.`);
            }
          }
        } else if (check.type === "wp-feed" && comp) {
          const m = res.body.slice(0, 131_072).match(/<generator>[^<]*[?&]v=(\d+\.\d+(?:\.\d+)?)/i);
          if (m?.[1]) {
            partial.wpEvidence.push({ version: m[1], source: tx("RSS generator", "RSS generator") });
            if (!comp.version) {
              comp.version = m[1];
              comp.versionConfidence = "medium";
              comp.evidence = tx(`RSS /feed/ generator → WordPress ${m[1]}`, `RSS /feed/ generator → WordPress ${m[1]}`);
              comp.note = null;
            }
          }
        } else if (check.type === "wp-json" && comp) {
          if (res.body.includes('"namespaces"') && !comp.version) {
            comp.evidence = tx("Endpoint publik /wp-json/ merespons; versi core tidak diumumkan di sana", "Public /wp-json/ endpoint responds; the core version is not published there");
          }
        }
      } catch {
        // Asset fetch failed: stage-1 evidence is kept as-is.
      }
    }),
  );
}

// Additional fingerprinting from another public page (from the sitemap).
// Only new components/versions merge; evidence names the page.
function fingerprintExtraPage(
  partial: PartialScan,
  html: string,
  pageUrl: URL,
): AssetCheck[] {
  const deep = Boolean(partial.deepScan && partial.ownerVerified);
  const prefix = tx(`Halaman sitemap ${pageUrl.pathname} · `, `Sitemap page ${pageUrl.pathname} · `);
  if (partial.pageSignals) {
    for (const marker of collectPageSignals(html, pageUrl).disclosureMarkers) {
      if (!partial.pageSignals.disclosureMarkers.includes(marker)) {
        partial.pageSignals.disclosureMarkers.push(marker);
      }
    }
  }
  const checks: AssetCheck[] = [];
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1]
    ?? html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i)?.[1];
  if (generator && /^WordPress\b/i.test(generator.trim())) {
    const v = generator.match(/\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?/)?.[0];
    if (v) partial.wpEvidence.push({ version: v, source: tx("meta generator halaman sitemap", "sitemap page meta generator") });
  }
  const wpPlugins = new Map<string, string | null>();
  const wpThemes = new Map<string, string | null>();
  const tagRx = /<(script|link)\b[^>]*>/gi;
  let tagMatch: RegExpExecArray | null;
  let seen = 0;
  while ((tagMatch = tagRx.exec(html)) !== null && seen < (deep ? 1200 : 500)) {
    const tag = tagMatch[0];
    const ref = tag.match(/\b(?:src|href)=["']([^"']+)["']/i)?.[1];
    if (!ref || ref.startsWith("data:") || ref.startsWith("blob:")) continue;
    let asset: URL;
    try { asset = new URL(ref, pageUrl); } catch { continue; }
    seen += 1;
    const path = asset.pathname;
    const verClean = versionFromQuery(asset);
    const plugin = path.match(/\/wp-content\/plugins\/([a-z0-9][a-z0-9-_]*)\//i);
    if (plugin?.[1]) {
      const slug = plugin[1].toLowerCase();
      if (!wpPlugins.has(slug) || (verClean && !wpPlugins.get(slug))) wpPlugins.set(slug, verClean);
      continue;
    }
    const theme = path.match(/\/wp-content\/themes\/([a-z0-9][a-z0-9-_]*)\//i);
    if (theme?.[1]) {
      const slug = theme[1].toLowerCase();
      if (!wpThemes.has(slug) || (verClean && !wpThemes.get(slug))) wpThemes.set(slug, verClean);
      continue;
    }
    if (path.includes("/wp-includes/") && verClean) {
      if (!partial.wpEvidence.some((e) => e.source.en === "sitemap page core asset version query")) {
        partial.wpEvidence.push({ version: verClean, source: tx("query versi aset inti halaman sitemap", "sitemap page core asset version query") });
      }
      upsertComponent(partial.components, {
        name: "WordPress", kind: "cms", version: verClean, versionConfidence: "medium",
        evidence: tx(`${prefix.id}query versi aset inti: ${path} (versi ${verClean})`, `${prefix.en}core asset version query: ${path} (version ${verClean})`),
        npmPackage: null, note: null, checkedCve: false,
      });
      continue;
    }
    const isCss = tagMatch[1]!.toLowerCase() === "link" && /\.css($|\?)/i.test(path);
    if (tagMatch[1]!.toLowerCase() !== "script" && !isCss) continue;
    const pathLower = path.toLowerCase();
    for (const lib of LIB_DEFS) {
      if (isCss && !lib.cssOk) continue;
      const m = libMatchesPath(lib, pathLower);
      if (!m) continue;
      const version = m.version ?? verClean;
      upsertComponent(partial.components, {
        name: lib.name, kind: lib.kind, version,
        versionConfidence: version ? "medium" : "unknown",
        evidence: tx(`${prefix.id}${isCss ? "stylesheet" : "script"} dimuat: ${asset.toString()}`, `${prefix.en}${isCss ? "stylesheet" : "script"} loaded: ${asset.toString()}`),
        npmPackage: lib.npm,
        note: version ? tx("Versi dari nama/path file; dikuatkan dari banner file bila terbaca.", "Version from the file name/path; corroborated by the file banner when readable.") : NO_VERSION_NOTE,
        checkedCve: false,
      });
      const queued = checks.some((a) => a.type === "js-banner" && a.componentName === lib.name);
      if (!queued && lib.bannerRx && checks.filter((a) => a.type === "js-banner").length < (deep ? 24 : 12)) {
        checks.push({ type: "js-banner", url: asset.toString(), componentName: lib.name });
      }
      break;
    }
  }
  for (const marker of HTML_MARKERS) {
    const m = html.match(marker.rx);
    if (!m) continue;
    const version = marker.versionGroup ? (m[1] ?? null) : null;
    upsertComponent(partial.components, {
      name: marker.name, kind: marker.kind, version,
      versionConfidence: version ? "strong" : "unknown",
      evidence: version ? tx(`${prefix.id}${marker.evidence.id}: ${m[0]}`, `${prefix.en}${marker.evidence.en}: ${m[0]}`) : tx(`${prefix.id}${marker.evidence.id}`, `${prefix.en}${marker.evidence.en}`),
      npmPackage: marker.npm,
      note: version ? null : NO_VERSION_NOTE,
      checkedCve: false,
    });
  }
  for (const [slug, ver] of [...wpPlugins.entries()].slice(0, deep ? 24 : 12)) {
    const name = `Plugin ${prettySlug(slug)}`;
    const isNew = !partial.components.some((c) => c.name === name && c.kind === "plugin");
    upsertComponent(partial.components, {
      name, kind: "plugin", version: ver,
      versionConfidence: ver ? "medium" : "unknown",
      evidence: ver ? tx(`${prefix.id}aset /wp-content/plugins/${slug}/ dengan query versi ${ver}`, `${prefix.en}/wp-content/plugins/${slug}/ asset with version query ${ver}`) : tx(`${prefix.id}aset /wp-content/plugins/${slug}/ tanpa versi terbaca`, `${prefix.en}/wp-content/plugins/${slug}/ asset with no readable version`),
      npmPackage: null,
      note: ver ? null : tx("Versi plugin tidak terbaca; CVE tidak diklaim.", "The plugin version is not readable; no CVE is claimed."),
      checkedCve: false, slug,
    });
    if (isNew) {
      checks.push({ type: "wp-readme", url: new URL(`/wp-content/plugins/${slug}/readme.txt`, pageUrl).toString(), componentName: name });
    }
  }
  for (const [slug, ver] of [...wpThemes.entries()].slice(0, deep ? 8 : 6)) {
    const name = `Theme ${prettySlug(slug)}`;
    const isNew = !partial.components.some((c) => c.name === name && c.kind === "theme");
    upsertComponent(partial.components, {
      name, kind: "theme", version: ver,
      versionConfidence: ver ? "medium" : "unknown",
      evidence: ver ? tx(`${prefix.id}aset /wp-content/themes/${slug}/ dengan query versi ${ver}`, `${prefix.en}/wp-content/themes/${slug}/ asset with version query ${ver}`) : tx(`${prefix.id}aset /wp-content/themes/${slug}/ tanpa versi terbaca`, `${prefix.en}/wp-content/themes/${slug}/ asset with no readable version`),
      npmPackage: null,
      note: ver ? null : tx("Versi theme tidak terbaca; CVE tidak diklaim.", "The theme version is not readable; no CVE is claimed."),
      checkedCve: false, slug,
    });
    if (isNew) {
      checks.push({ type: "wp-theme-css", url: new URL(`/wp-content/themes/${slug}/style.css`, pageUrl).toString(), componentName: name });
    }
  }
  return checks;
}

// Deeper but polite scan: security.txt + several pages from the
// public sitemap. No brute force, no directory enumeration, no
// guessing admin paths. Everything via the same anti-SSRF safeFetch.
async function stageDeeper(partial: PartialScan, resolve: DnsResolver): Promise<void> {
  const deep = Boolean(partial.deepScan && partial.ownerVerified);
  const finalUrl = new URL(partial.finalUrl);
  let extraFetches = 0;

  // security.txt and sitemap run in parallel; both only read the
  // public surface and merge components through the same upsert.
  const securityTask = (async () => {
  if (partial.httpStatus === 429) {
    // Target is rate limiting: respect it, add no requests at all.
    partial.securityTxt = null;
    partial.notes.push(tx("security.txt tidak diperiksa karena target membatasi laju (HTTP 429).", "security.txt was not checked because the target is rate limiting (HTTP 429)."));
    return;
  }
  // security.txt: the standard RFC 9116 location, then the legacy location.
  partial.securityTxt = { present: false, url: null, contact: null, expires: null };
  for (const path of ["/.well-known/security.txt", "/security.txt"]) {
    try {
      extraFetches += 1;
      const res = await safeFetch(new URL(path, finalUrl), resolve, { maxBytes: 65_536, timeoutMs: 8_000, maxRedirects: 3 });
      if (res.status >= 400) continue;
      // An SPA fallback can return HTML 200; a real security.txt contains fields.
      const contact = res.body.match(/^Contact:\s*(.+)$/im)?.[1]?.trim().slice(0, 200) ?? null;
      const expires = res.body.match(/^Expires:\s*(.+)$/im)?.[1]?.trim().slice(0, 60) ?? null;
      if (!contact && !expires) continue;
      partial.securityTxt = { present: true, url: res.url, contact, expires };
      break;
    } catch { /* try the next location */ }
  }

  })();
  const sitemapTask = (async () => {
  if (partial.partialReport && !deep) {
    // A public partial report does not follow the sitemap: the homepage alone
    // was refused, and CELAH does not look for another way in. security.txt is still
    // read because it is published for the public. A verified-owner deep scan
    // is different: the owner themselves authorized it, so
    // their public sitemap is still read with the same honest UA.
    partial.sitemap = null;
    return;
  }
  // Sitemap: /sitemap.xml, or what robots.txt announces.
  partial.sitemap = { present: false, url: null, pagesChecked: [] };
  const locsOf = (xml: string) =>
    [...xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]!.replace(/&amp;/g, "&"));
  let sitemapUrl: URL | null = new URL("/sitemap.xml", finalUrl);
  let pageLocs: string[] = [];
  try {
    extraFetches += 1;
    const res = await safeFetch(sitemapUrl, resolve, { maxBytes: 524_288, timeoutMs: 8_000, maxRedirects: 3 });
    if (res.status < 400 && /<(urlset|sitemapindex)[\s>]/i.test(res.body)) {
      pageLocs = locsOf(res.body);
      if (/<sitemapindex[\s>]/i.test(res.body)) {
        // Sitemap index: follow same-host child sitemaps (4 public, 10 owner).
        const children = pageLocs
          .map((u) => { try { return new URL(u); } catch { return null; } })
          .filter((u): u is URL => u !== null && u.hostname === finalUrl.hostname)
          .slice(0, deep ? 10 : 4);
        pageLocs = [];
        extraFetches += children.length;
        await Promise.all(children.map(async (child) => {
          try {
            const cres = await safeFetch(child, resolve, { maxBytes: 524_288, timeoutMs: 8_000, maxRedirects: 3 });
            if (cres.status < 400) pageLocs.push(...locsOf(cres.body));
          } catch { /* child sitemap failed: continue with what we have */ }
        }));
      }
    } else {
      sitemapUrl = null;
    }
  } catch {
    sitemapUrl = null;
  }
  if (!sitemapUrl) {
    // robots.txt may announce a sitemap location; that is a public invitation.
    try {
      extraFetches += 1;
      const robots = await safeFetch(new URL("/robots.txt", finalUrl), resolve, { maxBytes: 131_072, timeoutMs: 8_000, maxRedirects: 3 });
      const announced = robots.body.match(/^Sitemap:\s*(\S+)$/im)?.[1];
      if (robots.status < 400 && announced) {
        const u = new URL(announced, finalUrl);
        if (u.hostname === finalUrl.hostname) {
          extraFetches += 1;
          const res = await safeFetch(u, resolve, { maxBytes: 524_288, timeoutMs: 8_000, maxRedirects: 3 });
          if (res.status < 400 && /<urlset[\s>]/i.test(res.body)) {
            sitemapUrl = u;
            pageLocs = locsOf(res.body);
          }
        }
      }
    } catch { /* no sitemap is not an error */ }
  }
  if (sitemapUrl) {
    partial.sitemap = { present: true, url: sitemapUrl.toString(), pagesChecked: [] };
    const home = finalUrl.toString().replace(/\/$/, "");
    const candidates: URL[] = [];
    const seenPaths = new Set<string>();
    for (const loc of pageLocs) {
      let u: URL;
      try { u = new URL(loc); } catch { continue; }
      if (u.hostname !== finalUrl.hostname) continue;
      if (u.toString().replace(/\/$/, "") === home) continue;
      if (/\.(xml|jpg|jpeg|png|gif|webp|svg|pdf|css|js|json|txt|zip|mp4)$/i.test(u.pathname)) continue;
      if (seenPaths.has(u.pathname)) continue;
      seenPaths.add(u.pathname);
      candidates.push(u);
    }
    // At most 8 public pages (30 owner deep scan), spread across
    // the list so it is not just one section.
    const maxPages = deep ? 30 : 8;
    const picks: URL[] = [];
    if (candidates.length > 0) {
      const step = Math.max(1, Math.floor(candidates.length / maxPages));
      for (let i = 0; i < candidates.length && picks.length < maxPages; i += step) picks.push(candidates[i]!);
    }
    extraFetches += picks.length;
    // Batched so a 30-page deep scan stays polite to the owner's server.
    for (let start = 0; start < picks.length; start += 5) {
      await Promise.all(picks.slice(start, start + 5).map(async (page) => {
      try {
        const res = await safeFetch(page, resolve, { maxBytes: 786_432, timeoutMs: 8_000, maxRedirects: 3 });
        if (res.status >= 400) return;
        const contentType = res.headers.get("content-type") ?? "";
        if (contentType && !/text\/html|application\/xhtml/i.test(contentType)) return;
        partial.sitemap!.pagesChecked.push(new URL(res.url).pathname);
        const checks = fingerprintExtraPage(partial, res.body, new URL(res.url));
        if (checks.length > 0) {
          extraFetches += checks.length;
          await runAssetChecks(partial, checks.slice(0, deep ? 32 : 16), resolve);
        }
      } catch { /* sitemap page failed: skip */ }
      }));
    }
  }
  })();
  const publicFilesTask = (async () => {
    if (partial.httpStatus === 429) return;
    partial.publicSurface ??= {
      robots: null, manifest: null, serviceWorker: null,
      faviconHash: null, sourceMaps: { count: 0, examples: [] }, apiReferences: [],
    };
    const surface = partial.publicSurface;
    // Standard robots.txt: read as-is (announced sitemaps,
    // rule counts), not used to guess forbidden paths.
    try {
      extraFetches += 1;
      const robots = await safeFetch(new URL("/robots.txt", finalUrl), resolve, {
        maxBytes: 131_072, timeoutMs: 8_000, maxRedirects: 3,
      });
      if (robots.status < 400 && !/<html[\s>]/i.test(robots.body.slice(0, 512))) {
        surface.robots = parseRobots(robots.body, finalUrl.toString());
      } else {
        surface.robots = {
          present: false, url: null, sitemaps: [],
          disallowCount: 0, allowCount: 0, crawlDelay: null,
        };
      }
    } catch {
      surface.robots = {
        present: false, url: null, sitemaps: [],
        disallowCount: 0, allowCount: 0, crawlDelay: null,
      };
    }
    // Manifest: as referenced by the page, or the standard
    // /manifest.webmanifest location when the page does not reference it.
    const manifestCandidates = partial.manifestUrl
      ? [partial.manifestUrl]
      : [new URL("/manifest.webmanifest", finalUrl).toString()];
    for (const candidate of manifestCandidates) {
      try {
        extraFetches += 1;
        const res = await safeFetch(new URL(candidate), resolve, {
          maxBytes: 131_072, timeoutMs: 8_000, maxRedirects: 3,
        });
        if (res.status < 400) {
          const parsed = parseManifest(res.body, res.url);
          if (parsed) { surface.manifest = parsed; break; }
        }
      } catch { /* manifest unreadable: honestly empty below */ }
    }
    surface.manifest ??= {
      present: false, url: partial.manifestUrl ?? null, name: null,
      shortName: null, display: null, iconCount: 0, themeColor: null,
    };
    // Service worker only as referenced by the page itself.
    if (partial.serviceWorkerUrl) {
      try {
        extraFetches += 1;
        const res = await safeFetch(new URL(partial.serviceWorkerUrl), resolve, {
          maxBytes: 262_144, timeoutMs: 8_000, maxRedirects: 3,
        });
        surface.serviceWorker = {
          present: res.status < 400 && !/<html[\s>]/i.test(res.body.slice(0, 512)),
          url: partial.serviceWorkerUrl,
        };
        if (surface.serviceWorker.present) {
          mergeApiReferences(partial, extractApiReferences(res.body, res.url, tx("service worker yang dirujuk", "referenced service worker")));
        }
      } catch {
        surface.serviceWorker = { present: false, url: partial.serviceWorkerUrl };
      }
    }
  })();
  await Promise.all([securityTask, sitemapTask, publicFilesTask]);
  partial.assetChecksCount = (partial.assetChecksCount ?? 0) + extraFetches;
}

// Polite CORS check: one homepage request with a foreign Origin that
// clearly belongs to the scanner. No payload, no preflight. Only reported
// as a problem when the foreign origin is reflected, or wildcard * is used
// together with credentials.
async function checkCors(partial: PartialScan, resolve: DnsResolver): Promise<void> {
  if (partial.httpStatus === 429) {
    partial.cors = { checked: false, problem: false, allowOrigin: null, allowCredentials: false, note: tx("Tidak diperiksa: target membatasi laju (HTTP 429).", "Not checked: the target is rate limiting (HTTP 429).") };
    return;
  }
  const foreignOrigin = "https://celah-cors-check.example";
  try {
    const res = await safeFetch(new URL(partial.finalUrl), resolve, {
      maxBytes: 65_536,
      timeoutMs: 8_000,
      maxRedirects: 3,
      headers: { origin: foreignOrigin },
    });
    partial.assetChecksCount = (partial.assetChecksCount ?? 0) + 1;
    const allowOrigin = res.headers.get("access-control-allow-origin");
    const allowCredentials = /^true$/i.test(res.headers.get("access-control-allow-credentials") ?? "");
    const reflected = allowOrigin === foreignOrigin;
    const wildcardWithCredentials = allowOrigin === "*" && allowCredentials;
    partial.cors = {
      checked: true,
      problem: reflected || wildcardWithCredentials,
      allowOrigin,
      allowCredentials,
      note: reflected
        ? tx(`Access-Control-Allow-Origin memantulkan origin asing (${foreignOrigin})${allowCredentials ? " bersama Allow-Credentials: true" : ""}. Situs lain bisa membaca respons halaman ini atas nama pengunjung.`, `Access-Control-Allow-Origin reflects a foreign origin (${foreignOrigin})${allowCredentials ? " together with Allow-Credentials: true" : ""}. Other sites can read this page's responses on behalf of visitors.`)
        : wildcardWithCredentials
          ? tx("Access-Control-Allow-Origin: * bersama Allow-Credentials: true — kombinasi yang tidak aman.", "Access-Control-Allow-Origin: * together with Allow-Credentials: true — an unsafe combination.")
          : tx("Origin asing tidak dipantulkan; tidak ada masalah CORS teramati di halaman utama.", "The foreign origin was not reflected; no CORS problem was observed on the homepage."),
    };
  } catch {
    partial.cors = { checked: false, problem: false, allowOrigin: null, allowCredentials: false, note: tx("Cek CORS tidak bisa dilakukan saat scan ini.", "The CORS check could not be performed during this scan.") };
  }
}

// One same-host http:// probe: does plain HTTP redirect to HTTPS?
// No-follow, honest UA, anti-SSRF safeFetch. Skipped when the homepage
// was refused (partial report) or rate limited, and when the site is
// already served over HTTP (that is its own finding).
async function checkHttpRedirect(partial: PartialScan, resolve: DnsResolver): Promise<void> {
  const finalUrl = new URL(partial.finalUrl);
  if (partial.partialReport || partial.httpStatus === 429 || finalUrl.protocol !== "https:") {
    partial.httpRedirect = { checked: false, status: null, location: null, redirectsToHttps: false };
    return;
  }
  try {
    const probe = new URL(`http://${finalUrl.host}/`);
    const res = await safeFetch(probe, resolve, { maxBytes: 16_384, timeoutMs: 8_000, maxRedirects: 0 });
    partial.assetChecksCount = (partial.assetChecksCount ?? 0) + 1;
    const location = res.headers.get("location");
    let redirectsToHttps = false;
    if (location) {
      try {
        const dest = new URL(location, probe);
        redirectsToHttps = dest.protocol === "https:" && dest.hostname === finalUrl.hostname;
      } catch { redirectsToHttps = false; }
    }
    partial.httpRedirect = {
      checked: true,
      status: res.status,
      location: location ? location.slice(0, 300) : null,
      redirectsToHttps,
    };
  } catch {
    partial.httpRedirect = { checked: false, status: null, location: null, redirectsToHttps: false };
  }
}

// Verified-owner-only deep checks. The gate is ownerChecksAllowed():
// public mode returns immediately with zero requests. Exposed-file
// checks use a curated short list with content-signature validation
// (SPA fallbacks are not false positives) and results are redacted to
// existence + signature, never contents. OPTIONS checks run only on
// API endpoints the site itself references, with no payloads.
export async function runOwnerDeepChecks(
  partial: PartialScan,
  resolve: DnsResolver,
): Promise<PostureFinding[]> {
  if (!ownerChecksAllowed(partial)) return [];
  const findings: PostureFinding[] = [];
  const finalUrl = new URL(partial.finalUrl);
  await Promise.all(
    EXPOSED_FILE_CHECKS.map(async (check) => {
      try {
        const res = await safeFetch(new URL(check.path, finalUrl), resolve, {
          maxBytes: 65_536, timeoutMs: 8_000, maxRedirects: 0,
        });
        partial.assetChecksCount = (partial.assetChecksCount ?? 0) + 1;
        if (res.status !== 200) return;
        if (!check.signature(res.body, res.bytes)) return;
        findings.push({
          id: `owner-exposed${check.path.replace(/[^a-z0-9]+/gi, "-")}`,
          category: "owner-exposed",
          severity: check.severity,
          confidence: "confirmed",
          title: check.label,
          evidence: tx(
            `${check.path} membalas HTTP 200 dan tanda tangan isinya cocok (mode pemilik terverifikasi; isi file tidak disimpan/ditampilkan)`,
            `${check.path} answered HTTP 200 and its content signature matched (verified-owner mode; file contents are never stored or shown)`,
          ),
          remediation: tx(
            "Blokir akses publik ke file ini di web server, hapus dari web root, dan rotasi kredensial apa pun yang pernah ada di dalamnya.",
            "Block public access to this file at the web server, remove it from the web root, and rotate any credential that was ever in it.",
          ),
          cwe: "CWE-538",
          owasp: "A05:2021 Security Misconfiguration",
          ownerOnly: true,
        });
      } catch { /* owner check failed: no claim */ }
    }),
  );
  const refs = (partial.publicSurface?.apiReferences ?? [])
    .filter((r) => r.kind === "rest")
    .slice(0, 6);
  const foreignOrigin = "https://celah-cors-check.example";
  await Promise.all(
    refs.map(async (ref) => {
      let url: URL;
      try { url = new URL(ref.url); } catch { return; }
      if (url.hostname !== finalUrl.hostname) return;
      try {
        const res = await safeFetch(url, resolve, {
          maxBytes: 16_384, timeoutMs: 8_000, maxRedirects: 0, method: "OPTIONS",
          headers: {
            origin: foreignOrigin,
            "access-control-request-method": "GET",
          },
        });
        partial.assetChecksCount = (partial.assetChecksCount ?? 0) + 1;
        const allowOrigin = res.headers.get("access-control-allow-origin");
        const allowCredentials = /^true$/i.test(res.headers.get("access-control-allow-credentials") ?? "");
        const allowMethods = res.headers.get("access-control-allow-methods") ?? res.headers.get("allow") ?? "";
        const reflected = allowOrigin === foreignOrigin;
        const wildcardCreds = allowOrigin === "*" && allowCredentials;
        if (reflected || wildcardCreds) {
          findings.push({
            id: `owner-api-cors-${url.pathname.replace(/[^a-z0-9]+/gi, "-")}`,
            category: "owner-api",
            severity: allowCredentials ? "high" : "medium",
            confidence: "confirmed",
            title: tx("CORS tidak aman di endpoint API terujuk", "Unsafe CORS on a referenced API endpoint"),
            evidence: tx(
              `OPTIONS ${url.pathname} membalas Allow-Origin: ${allowOrigin}${allowCredentials ? " + Allow-Credentials: true" : ""} (mode pemilik terverifikasi, tanpa payload)`,
              `OPTIONS ${url.pathname} answered Allow-Origin: ${allowOrigin}${allowCredentials ? " + Allow-Credentials: true" : ""} (verified-owner mode, no payloads)`,
            ),
            remediation: tx(
              "Izinkan hanya origin tepercaya secara eksplisit di API; jangan pantulkan Origin.",
              "Allow only explicitly trusted origins on the API; never reflect Origin.",
            ),
            cwe: "CWE-942",
            owasp: "API8:2023 Security Misconfiguration",
            ownerOnly: true,
          });
        } else if (/\b(?:PUT|DELETE|PATCH)\b/i.test(allowMethods)) {
          findings.push({
            id: `owner-api-methods-${url.pathname.replace(/[^a-z0-9]+/gi, "-")}`,
            category: "owner-api",
            severity: "info",
            confidence: "confirmed",
            title: tx("Metode tulis diiklankan endpoint API", "Write methods advertised by an API endpoint"),
            evidence: tx(
              `OPTIONS ${url.pathname} mengiklankan metode: ${allowMethods.slice(0, 160)} (mode pemilik terverifikasi, tanpa payload)`,
              `OPTIONS ${url.pathname} advertises methods: ${allowMethods.slice(0, 160)} (verified-owner mode, no payloads)`,
            ),
            remediation: tx(
              "Pastikan metode tulis mewajibkan autentikasi dan otorisasi per objek; uji manual dengan izin.",
              "Make sure write methods require authentication and per-object authorization; test manually with authorization.",
            ),
            cwe: null,
            owasp: "API5:2023 Broken Function Level Authorization",
            ownerOnly: true,
          });
        }
      } catch { /* OPTIONS failed: no claim */ }
    }),
  );
  return findings;
}

export async function stageCheckAssets(partial: PartialScan, resolve: DnsResolver): Promise<PartialScan> {
  const started = Date.now();
  partial.wpEvidence = partial.wpEvidence ?? [];
  // Bundle analysis runs after banner/readme evidence: the files are large
  // and must not compete for egress until version banners (which decide the
  // Confirmed verdict) have been fetched.
  const bundleChecks = partial.assetChecks.filter((a) => a.type === "js-bundle");
  const otherChecks = partial.assetChecks.filter((a) => a.type !== "js-bundle");
  await Promise.all([
    (async () => {
      await runAssetChecks(partial, otherChecks, resolve);
      partial.assetChecks = [];
      await stageDeeper(partial, resolve);
    })(),
    checkCors(partial, resolve),
    checkHttpRedirect(partial, resolve),
  ]);
  if (bundleChecks.length > 0) {
    await runAssetChecks(partial, bundleChecks, resolve);
  }
  // Verified-owner deep checks run last (they need the merged API
  // references) and are hard-gated: public mode makes zero requests.
  partial.ownerFindings = [
    ...(partial.ownerFindings ?? []),
    ...(await runOwnerDeepChecks(partial, resolve)),
  ];
  // Two distinct public evidence sources naming the same WordPress version
  // raise core version confidence to strong.
  const wp = partial.components.find((c) => c.name === "WordPress" && c.kind === "cms");
  if (wp?.version && wp.versionConfidence === "medium") {
    const sources = [...new Map(partial.wpEvidence.filter((e) => e.version === wp.version).map((e) => [e.source.id, e.source])).values()];
    if (sources.length >= 2) {
      wp.versionConfidence = "strong";
      wp.evidence = tx(`${wp.evidence.id}; versi sama dari ${sources.map((x) => x.id).join(" + ")}`, `${wp.evidence.en}; same version from ${sources.map((x) => x.en).join(" + ")}`);
    }
  }
  partial.elapsedMs = (partial.elapsedMs ?? 0) + (Date.now() - started);
  return partial;
}

// The DNS & email surface is read via the public Cloudflare
// DNS-over-HTTPS resolver: the runtime's local resolver returns proxy
// placeholder IPs (198.18.x) and does not answer MX/TXT, so its records are
// not honest to display. DoH gives real records + the AD flag for DNSSEC.
// A/AAAA/CNAME from the exact host; MX/SPF/DMARC/CAA/DS from the
// registrable domain (email and DNSSEC live there, not on subdomains).
interface DohAnswer { name?: string; type?: number; data?: string }
interface DohResponse { Status?: number; AD?: boolean; Answer?: DohAnswer[] }

async function dohQuery(name: string, type: string): Promise<DohResponse | null> {
  try {
    const res = await fetch(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}&do=1`,
      { headers: { accept: "application/dns-json", "user-agent": UA }, signal: AbortSignal.timeout(8_000) },
    );
    if (!res.ok) return null;
    return (await res.json()) as DohResponse;
  } catch {
    return null;
  }
}

// Pure SPF/DMARC parsing from TXT records (no network, testable).
export function parseEmailAuth(txtRecords: string[], dmarcRecords: string[]): {
  spf: string | null; spfAll: string | null;
  dmarc: string | null; dmarcPolicy: string | null; dmarcPct: number | null;
} {
  const spfRaw = txtRecords.find((t) => /^v=spf1(\s|$)/i.test(t)) ?? null;
  const dmarcRaw = dmarcRecords.find((t) => /^v=DMARC1(\s|;|$)/i.test(t)) ?? null;
  const pctRaw = dmarcRaw?.match(/(?:^|;)\s*pct=(\d{1,3})/i)?.[1];
  return {
    spf: spfRaw ? spfRaw.slice(0, 300) : null,
    spfAll: spfRaw?.match(/([+\-~?])all\b/i)?.[1] ?? null,
    dmarc: dmarcRaw ? dmarcRaw.slice(0, 300) : null,
    dmarcPolicy: dmarcRaw?.match(/(?:^|;)\s*p=([a-z]+)/i)?.[1]?.toLowerCase() ?? null,
    dmarcPct: pctRaw ? Number(pctRaw) : null,
  };
}

// Pure CDN/WAF detection from response headers + DNS CNAMEs (no network).
export function detectCdnWaf(headers: Headers, cname: string[] = []): CdnWafInfo[] {
  const server = headers.get("server") ?? "";
  const out: CdnWafInfo[] = [];
  for (const sig of CDN_WAF_SIGNALS) {
    const evidence = sig.test(headers, server);
    if (evidence && !out.some((c) => c.name === sig.name)) out.push({ name: sig.name, evidence });
  }
  for (const name of cname) {
    const hit = CDN_CNAME_PATTERNS.find((pat) => pat.rx.test(name));
    if (hit && !out.some((c) => c.name === hit.name)) {
      out.push({ name: hit.name, evidence: tx(`CNAME DNS mengarah ke ${name}`, `DNS CNAME points to ${name}`) });
    }
  }
  return out;
}

export async function fetchDnsSurface(hostname: string): Promise<DnsInfo | null> {
  const host = hostname.toLowerCase();
  const domain = registrableDomain(host);
  const [aRes, aaaaRes, cnameRes, mxRes, txtRes, dmarcRes, caaHostRes, caaDomainRes, dsRes] =
    await Promise.all([
      dohQuery(host, "A"),
      dohQuery(host, "AAAA"),
      dohQuery(host, "CNAME"),
      dohQuery(domain, "MX"),
      dohQuery(domain, "TXT"),
      dohQuery(`_dmarc.${domain}`, "TXT"),
      dohQuery(host, "CAA"),
      host === domain ? Promise.resolve(null) : dohQuery(domain, "CAA"),
      dohQuery(domain, "DS"),
    ]);
  if (!aRes && !mxRes && !txtRes) return null;
  const answers = (r: DohResponse | null, type: number) =>
    (r?.Answer ?? []).filter((x) => x.type === type && x.data).map((x) => x.data!);
  const txtOf = (r: DohResponse | null) =>
    answers(r, 16).map((d) => d.replace(/"\s+"/g, "").replace(/^"|"$/g, ""));
  const txtRecords = txtOf(txtRes);
  const { spf, spfAll, dmarc, dmarcPolicy, dmarcPct } = parseEmailAuth(txtRecords, txtOf(dmarcRes));
  const caa = [...new Set([...answers(caaHostRes, 257), ...answers(caaDomainRes, 257)])]
    .map((d) => d.replace(/^\d+\s+/, ""))
    .slice(0, 8);
  const hasDs = answers(dsRes, 43).length > 0;
  const ad = [aRes, mxRes, txtRes, dsRes].some((r) => r?.AD);
  return {
    host,
    domain,
    a: answers(aRes, 1).slice(0, 8),
    aaaa: answers(aaaaRes, 28).slice(0, 8),
    cname: answers(cnameRes, 5).map((d) => d.replace(/\.$/, "")).slice(0, 4),
    mx: answers(mxRes, 15)
      .map((d) => {
        const m = d.match(/^(\d+)\s+(\S+)$/);
        return m && m[2] !== "." ? { priority: Number(m[1]), exchange: m[2]!.replace(/\.$/, "") } : null;
      })
      .filter((x): x is { priority: number; exchange: string } => x !== null)
      .sort((x, y) => x.priority - y.priority)
      .slice(0, 6),
    spf, spfAll, dmarc, dmarcPolicy, dmarcPct,
    caa,
    txtCount: txtRecords.length,
    dnssec: dsRes === null && !ad ? null : Boolean(ad && (hasDs || dsRes !== null)),
    dnssecNote:
      ad && hasDs
        ? tx("Record DS ada dan rantai DNSSEC tervalidasi (AD) oleh resolver Cloudflare.", "A DS record exists and the DNSSEC chain was validated (AD) by the Cloudflare resolver.")
        : ad
          ? tx("Rantai DNSSEC tervalidasi (AD) oleh resolver Cloudflare.", "The DNSSEC chain was validated (AD) by the Cloudflare resolver.")
          : hasDs
            ? tx("Record DS ada tetapi validasi DNSSEC (AD) tidak terbukti.", "A DS record exists but DNSSEC validation (AD) was not proven.")
            : dsRes
              ? tx("Tidak ada record DS; DNSSEC tidak aktif untuk domain ini.", "No DS record; DNSSEC is not active for this domain.")
              : null,
  };
}

// ---------- Domain ownership proof (verified-owner mode) ----------
// Three proof methods, any one suffices: DNS TXT _celah-verify.<domain>
// containing celah-verify=<token>, a /.well-known/celah-verify.txt file containing
// the token, or a celah-verify meta tag on the homepage. Checks only
// read those exact paths via anti-SSRF safeFetch / DoH; there is no
// enumeration and no guessing other paths.

export function parseOwnerDomain(input: string): string {
  const url = parseTarget(input);
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (ipv4Parts(host) !== null || host.includes(":")) {
    throw new ScanError(tx("Mode pemilik hanya untuk domain, bukan alamat IP. Masukkan domain yang kamu miliki.", "Owner mode is only for domains, not IP addresses. Enter a domain you own."));
  }
  if (url.port) {
    throw new ScanError(tx("Mode pemilik memverifikasi domain tanpa port. Masukkan domainnya saja, misalnya example.com.", "Owner mode verifies a domain without a port. Enter just the domain, for example example.com."));
  }
  return host;
}

export function txtProofMatches(records: string[], token: string): boolean {
  return records.some((r) => r.trim().toLowerCase() === `celah-verify=${token.toLowerCase()}`);
}

export function fileProofMatches(body: string, token: string): boolean {
  return body
    .split(/\r?\n/)
    .map((line) => line.trim())
    .some((line) => line === token || line.toLowerCase() === `celah-verify=${token.toLowerCase()}`);
}

export function metaProofMatches(html: string, token: string): boolean {
  const tagRx = /<meta\b[^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = tagRx.exec(html)) !== null) {
    const tag = m[0];
    const name = tag.match(/\bname=["']([^"']+)["']/i)?.[1];
    const content = tag.match(/\bcontent=["']([^"']+)["']/i)?.[1];
    if (name?.toLowerCase() === "celah-verify" && content?.trim() === token) return true;
  }
  return false;
}

export interface OwnerProofCheck {
  method: OwnerVerifiedInfo["method"];
  found: boolean;
  detail: LocalizedText;
}

export async function checkOwnerProof(
  domain: string,
  token: string,
  resolve: DnsResolver,
): Promise<OwnerProofCheck[]> {
  const dnsTask = (async (): Promise<OwnerProofCheck> => {
    const name = `_celah-verify.${domain}`;
    const res = await dohQuery(name, "TXT");
    if (!res) return { method: "dns-txt", found: false, detail: tx(`Record TXT ${name} tidak bisa dibaca saat ini.`, `TXT record ${name} could not be read right now.`) };
    const records = (res.Answer ?? [])
      .filter((x) => x.type === 16 && x.data)
      .map((x) => x.data!.replace(/"\s+"/g, "").replace(/^"|"$/g, ""));
    return txtProofMatches(records, token)
      ? { method: "dns-txt", found: true, detail: tx(`Record TXT ${name} memuat token verifikasi ini.`, `TXT record ${name} contains this verification token.`) }
      : {
          method: "dns-txt",
          found: false,
          detail: records.length
            ? tx(`Record TXT ${name} terbaca (${records.length}) tetapi belum memuat celah-verify=<token ini>. DNS bisa butuh waktu menyebar.`, `TXT record ${name} was readable (${records.length}) but does not yet contain celah-verify=<this token>. DNS can take time to propagate.`)
            : tx(`Belum ada record TXT di ${name}. DNS bisa butuh waktu menyebar setelah dipasang.`, `No TXT record at ${name} yet. DNS can take time to propagate after it is added.`),
        };
  })();
  const fileTask = (async (): Promise<OwnerProofCheck> => {
    const url = new URL(`https://${domain}/.well-known/celah-verify.txt`);
    try {
      const res = await safeFetch(url, resolve, { maxBytes: 16_384, timeoutMs: 8_000, maxRedirects: 3 });
      const finalHost = new URL(res.url).hostname.toLowerCase();
      if (res.status >= 400) {
        return { method: "well-known", found: false, detail: tx(`File /.well-known/celah-verify.txt membalas HTTP ${res.status}.`, `The /.well-known/celah-verify.txt file returned HTTP ${res.status}.`) };
      }
      if (finalHost !== domain) {
        return { method: "well-known", found: false, detail: tx(`File verifikasi dialihkan ke host lain (${finalHost}); bukti harus tinggal di ${domain} sendiri.`, `The verification file redirected to another host (${finalHost}); the proof must stay on ${domain} itself.`) };
      }
      return fileProofMatches(res.body, token)
        ? { method: "well-known", found: true, detail: tx("File /.well-known/celah-verify.txt berisi token verifikasi ini.", "The /.well-known/celah-verify.txt file contains this verification token.") }
        : { method: "well-known", found: false, detail: tx("File /.well-known/celah-verify.txt terbaca tetapi isinya bukan token ini.", "The /.well-known/celah-verify.txt file was readable but its contents are not this token.") };
    } catch (e) {
      return {
        method: "well-known",
        found: false,
        detail: e instanceof ScanError ? e.localized : tx("File verifikasi tidak bisa diambil saat ini.", "The verification file could not be fetched right now."),
      };
    }
  })();
  const metaTask = (async (): Promise<OwnerProofCheck> => {
    try {
      const res = await safeFetch(new URL(`https://${domain}/`), resolve, {
        maxBytes: 1_500_000,
        timeoutMs: 12_000,
        maxRedirects: 5,
      });
      const finalHost = new URL(res.url).hostname.toLowerCase();
      if (res.status >= 400) {
        return {
          method: "meta-tag",
          found: false,
          detail: tx(`Halaman utama membalas HTTP ${res.status}, meta tag tidak terbaca. Pakai bukti DNS TXT atau file well-known, atau putihkan user agent CELAH di WAF-mu dulu.`, `The homepage returned HTTP ${res.status}, so the meta tag could not be read. Use DNS TXT or well-known file proof, or allowlist the CELAH user agent in your WAF first.`),
        };
      }
      if (finalHost !== domain) {
        return { method: "meta-tag", found: false, detail: tx(`Halaman utama dialihkan ke host lain (${finalHost}); verifikasi host itu sendiri atau pakai bukti DNS TXT.`, `The homepage redirected to another host (${finalHost}); verify that host itself or use DNS TXT proof.`) };
      }
      return metaProofMatches(res.body, token)
        ? { method: "meta-tag", found: true, detail: tx("Meta tag celah-verify di halaman utama memuat token ini.", "The celah-verify meta tag on the homepage contains this token.") }
        : { method: "meta-tag", found: false, detail: tx("Meta tag celah-verify belum ditemukan di halaman utama.", "The celah-verify meta tag was not found on the homepage yet.") };
    } catch (e) {
      return {
        method: "meta-tag",
        found: false,
        detail: e instanceof ScanError ? e.localized : tx("Halaman utama tidak bisa diambil saat ini.", "The homepage could not be fetched right now."),
      };
    }
  })();
  return Promise.all([dnsTask, fileTask, metaTask]);
}

// Surface score: a header/TLS/DNS/cookie/CORS/mixed/SRI/security.txt summary.
// Fully separate from the CVE verdict — a good score does not erase CVEs,
// a bad score does not invent CVEs. Unreadable items are not counted.
export function computeSurfaceScore(partial: PartialScan): SurfaceScore {
  const items: SurfaceScore["items"] = [];
  const push = (key: string, label: LocalizedText, status: SurfaceScore["items"][number]["status"], detail: LocalizedText) =>
    items.push({ key, label, status, detail });

  const headers = partial.securityHeaders ?? [];
  if (headers.length > 0) {
    const present = headers.filter((h) => h.present).length;
    push("header", tx("Header keamanan", "Security headers"),
      present >= 6 ? "good" : present >= 3 ? "attention" : "bad",
      tx(`${present}/${headers.length} header keamanan terpasang${partial.partialReport ? " (dari respons penolakan)" : ""}`, `${present}/${headers.length} security headers present${partial.partialReport ? " (from the refusal response)" : ""}`));
  } else push("header", tx("Header keamanan", "Security headers"), "unknown", tx("header tidak terbaca", "headers not readable"));

  const isHttps = partial.finalUrl.startsWith("https:");
  if (!isHttps) push("tls", tx("TLS", "TLS"), "bad", tx("halaman dilayani lewat HTTP", "page served over HTTP"));
  else if (!partial.tls) push("tls", tx("TLS", "TLS"), "unknown", tx("sertifikat tidak bisa diambil", "certificate could not be fetched"));
  else if (partial.tls.daysLeft !== null && partial.tls.daysLeft < 0)
    push("tls", tx("TLS", "TLS"), "bad", tx(`sertifikat kedaluwarsa ${-partial.tls.daysLeft} hari lalu`, `certificate expired ${-partial.tls.daysLeft} days ago`));
  else if (!partial.tls.authorized) push("tls", tx("TLS", "TLS"), "bad", tx("rantai sertifikat tidak terverifikasi", "certificate chain not verified"));
  else if (partial.tls.daysLeft !== null && partial.tls.daysLeft < 30)
    push("tls", tx("TLS", "TLS"), "attention", tx(`sertifikat sisa ${partial.tls.daysLeft} hari`, `certificate has ${partial.tls.daysLeft} days left`));
  else push("tls", tx("TLS", "TLS"), "good", tx(`${partial.tls.protocol ?? "TLS"} · sisa ${partial.tls.daysLeft ?? "?"} hari`, `${partial.tls.protocol ?? "TLS"} · ${partial.tls.daysLeft ?? "?"} days left`));

  const dns = partial.dns;
  if (!dns) push("dns", tx("DNS & email", "DNS & email"), "unknown", tx("record DNS tidak terbaca", "DNS records not readable"));
  else {
    const dmarcStrong = dns.dmarcPolicy === "reject" || dns.dmarcPolicy === "quarantine";
    const spfStrong = dns.spfAll === "-" || dns.spfAll === "~";
    if (dmarcStrong && spfStrong) push("dns", tx("DNS & email", "DNS & email"), "good", tx(`SPF ${dns.spfAll}all · DMARC p=${dns.dmarcPolicy}${dns.dnssec ? " · DNSSEC aktif" : ""}`, `SPF ${dns.spfAll}all · DMARC p=${dns.dmarcPolicy}${dns.dnssec ? " · DNSSEC active" : ""}`));
    else if (dns.spf || dns.dmarc)
      push("dns", tx("DNS & email", "DNS & email"), "attention",
        tx(`${dns.spf ? `SPF ${dns.spfAll ?? "?"}all` : "tanpa SPF"} · ${dns.dmarc ? `DMARC p=${dns.dmarcPolicy ?? "?"}` : "tanpa DMARC"}`, `${dns.spf ? `SPF ${dns.spfAll ?? "?"}all` : "no SPF"} · ${dns.dmarc ? `DMARC p=${dns.dmarcPolicy ?? "?"}` : "no DMARC"}`));
    else push("dns", tx("DNS & email", "DNS & email"), "bad", tx("tanpa SPF dan tanpa DMARC — domain mudah dipalsukan untuk email", "no SPF and no DMARC — the domain is easy to spoof for email"));
  }

  const cookies = partial.cookies ?? [];
  if (cookies.length === 0) push("cookie", tx("Cookie", "Cookies"), "unknown", tx("tidak ada cookie teramati", "no cookies observed"));
  else {
    const noSecure = isHttps ? cookies.filter((c) => !c.secure).length : 0;
    const noHttpOnly = cookies.filter((c) => !c.httpOnly).length;
    const noSameSite = cookies.filter((c) => !c.sameSite).length;
    if (noSecure > 0) push("cookie", tx("Cookie", "Cookies"), "attention", tx(`${noSecure}/${cookies.length} cookie tanpa flag Secure`, `${noSecure}/${cookies.length} cookies without the Secure flag`));
    else if (noHttpOnly > 0 || noSameSite > 0)
      push("cookie", tx("Cookie", "Cookies"), "attention", tx(`${cookies.length} cookie · ${noHttpOnly} tanpa HttpOnly · ${noSameSite} tanpa SameSite`, `${cookies.length} cookies · ${noHttpOnly} without HttpOnly · ${noSameSite} without SameSite`));
    else push("cookie", tx("Cookie", "Cookies"), "good", tx(`${cookies.length} cookie berflag Secure/HttpOnly/SameSite`, `${cookies.length} cookies with Secure/HttpOnly/SameSite flags`));
  }

  if (!partial.cors?.checked) push("cors", tx("CORS", "CORS"), "unknown", partial.cors?.note ?? tx("tidak diperiksa", "not checked"));
  else if (partial.cors.problem) push("cors", tx("CORS", "CORS"), "bad", partial.cors.note);
  else push("cors", tx("CORS", "CORS"), "good", tx("origin asing tidak dipantulkan", "foreign origin not reflected"));

  const mixed = partial.mixedContent;
  const thirdParty = partial.thirdPartyScripts ?? [];
  const sriTotal = thirdParty.reduce((n, t) => n + t.count, 0);
  const sriOk = thirdParty.reduce((n, t) => n + t.sriCount, 0);
  if (partial.partialReport) push("assets", tx("Mixed content & SRI", "Mixed content & SRI"), "unknown", tx("halaman utama tidak terbaca", "homepage not readable"));
  else if (mixed && mixed.count > 0) push("assets", tx("Mixed content & SRI", "Mixed content & SRI"), "bad", tx(`${mixed.count} aset http:// di halaman https`, `${mixed.count} http:// assets on an https page`));
  else if (sriTotal > 0 && sriOk < sriTotal) push("assets", tx("Mixed content & SRI", "Mixed content & SRI"), "attention", tx(`SRI ${sriOk}/${sriTotal} script pihak ketiga`, `SRI on ${sriOk}/${sriTotal} third-party scripts`));
  else push("assets", tx("Mixed content & SRI", "Mixed content & SRI"), "good", sriTotal > 0 ? tx(`SRI lengkap ${sriOk}/${sriTotal}, tanpa mixed content`, `Full SRI ${sriOk}/${sriTotal}, no mixed content`) : tx("tanpa mixed content", "no mixed content"));

  if (partial.securityTxt?.present) push("securitytxt", tx("security.txt", "security.txt"), "good", tx("kontak keamanan diterbitkan", "security contact published"));
  else if (partial.securityTxt) push("securitytxt", tx("security.txt", "security.txt"), "attention", tx("tidak ditemukan", "not found"));
  else push("securitytxt", tx("security.txt", "security.txt"), "unknown", tx("tidak diperiksa", "not checked"));

  const weights: Record<string, number> = { header: 25, tls: 25, dns: 20, cookie: 10, cors: 10, assets: 5, securitytxt: 5 };
  const points: Record<string, number> = { good: 1, attention: 0.5, bad: 0 };
  let earned = 0;
  let total = 0;
  for (const item of items) {
    if (item.status === "unknown") continue;
    const w = weights[item.key] ?? 0;
    total += w;
    earned += w * (points[item.status] ?? 0);
  }
  const score = total > 0 ? Math.round((earned / total) * 100) : 0;
  const label = score >= 85 ? tx("Kuat", "Strong") : score >= 65 ? tx("Cukup", "Fair") : score >= 40 ? tx("Perlu perhatian", "Needs attention") : tx("Lemah", "Weak");
  return { score, label, items };
}

// ---------- Stage 3: CVE matching (OSV) + KEV + EPSS ----------

interface OsvVuln {
  id: string;
  summary?: string;
  aliases?: string[];
  severity?: { type: string; score: string }[];
  database_specific?: { severity?: string };
  references?: { type?: string; url?: string }[];
  affected?: {
    package?: { name?: string; ecosystem?: string };
    ranges?: { type?: string; events?: { introduced?: string; fixed?: string; last_affected?: string }[] }[];
    versions?: string[];
  }[];
}

export function cvss3BaseScore(vector: string): number | null {
  const m = vector.match(/CVSS:3\.[01]\/(.+)/);
  if (!m?.[1]) return null;
  const parts = Object.fromEntries(
    m[1].split("/").map((kv) => {
      const [k, v] = kv.split(":");
      return [k ?? "", v ?? ""];
    }),
  );
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[parts.AV ?? ""];
  const ac = { L: 0.77, H: 0.44 }[parts.AC ?? ""];
  const ui = { N: 0.85, R: 0.62 }[parts.UI ?? ""];
  const scopeChanged = parts.S === "C";
  const pr = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }[parts.PR ?? ""]
    : { N: 0.85, L: 0.62, H: 0.27 }[parts.PR ?? ""];
  const impactVal = { H: 0.56, L: 0.22, N: 0 } as Record<string, number>;
  const c = impactVal[parts.C ?? ""];
  const i = impactVal[parts.I ?? ""];
  const a = impactVal[parts.A ?? ""];
  if ([av, ac, ui, pr, c, i, a].some((v) => v === undefined)) return null;
  const iss = 1 - (1 - c!) * (1 - i!) * (1 - a!);
  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av! * ac! * pr! * ui!;
  const raw = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  return Math.ceil(raw * 10) / 10;
}

function severityWord(score: number | null, label: string | undefined): LocalizedText | null {
  if (score !== null) {
    if (score >= 9) return tx("Kritis", "Critical");
    if (score >= 7) return tx("Tinggi", "High");
    if (score >= 4) return tx("Sedang", "Medium");
    if (score > 0) return tx("Rendah", "Low");
    return tx("Tidak ada", "None");
  }
  if (!label) return null;
  const map: Record<string, LocalizedText> = {
    CRITICAL: tx("Kritis", "Critical"),
    HIGH: tx("Tinggi", "High"),
    MODERATE: tx("Sedang", "Medium"),
    MEDIUM: tx("Sedang", "Medium"),
    LOW: tx("Rendah", "Low"),
  };
  return map[label.toUpperCase()] ?? tx(label, label);
}

async function queryOsv(npmPackage: string, version: string): Promise<OsvVuln[]> {
  const res = await fetch("https://api.osv.dev/v1/query", {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": UA },
    body: JSON.stringify({ package: { name: npmPackage, ecosystem: "npm" }, version }),
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) throw new Error(`OSV responded with HTTP ${res.status}`);
  const data = (await res.json()) as { vulns?: OsvVuln[] };
  return data.vulns ?? [];
}

export async function fetchKev(): Promise<Map<string, string | null>> {
  const res = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {
    headers: { "user-agent": UA },
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`KEV responded with HTTP ${res.status}`);
  const { body } = await readCapped(res, 24_000_000);
  const data = JSON.parse(body) as { vulnerabilities?: { cveID?: string; dateAdded?: string }[] };
  const out = new Map<string, string | null>();
  for (const v of data.vulnerabilities ?? []) {
    if (v.cveID) out.set(v.cveID, v.dateAdded ?? null);
  }
  return out;
}

async function fetchEpss(cveIds: string[]): Promise<Map<string, { epss: number; percentile: number | null }>> {
  const out = new Map<string, { epss: number; percentile: number | null }>();
  if (cveIds.length === 0) return out;
  const res = await fetch(`https://api.first.org/data/v1/epss?cve=${cveIds.slice(0, 100).join(",")}`, {
    headers: { "user-agent": UA },
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) throw new Error(`EPSS responded with HTTP ${res.status}`);
  const data = (await res.json()) as { data?: { cve?: string; epss?: string; percentile?: string }[] };
  for (const row of data.data ?? []) {
    if (row.cve && row.epss) {
      out.set(row.cve, { epss: Number(row.epss), percentile: row.percentile ? Number(row.percentile) : null });
    }
  }
  return out;
}

// ---------- WordPress/PHP/server advisory matching (WPVulnerability) ----------
// Source: the free keyless public API https://www.wpvulnerability.net/
// (core by exact version, plugin/theme by slug with operator ranges,
// PHP/Apache/nginx by branch). OSV does not cover this ecosystem (real
// queries return empty) and NVD CPE is too loose (94 results for the
// latest WordPress version), so neither is used here.

interface WpvSource {
  id?: string;
  name?: string;
  link?: string;
  description?: string | null;
  date?: string;
}
interface WpvOperator {
  min_version?: string | null;
  min_operator?: string | null;
  max_version?: string | null;
  max_operator?: string | null;
  unfixed?: string | number | null;
}
interface WpvVuln {
  uuid: string;
  name?: string | null;
  operator?: WpvOperator | null;
  source?: WpvSource[];
  impact?: { cvss3?: { vector?: string; score?: string; severity?: string } } | unknown[];
}
interface WpvData {
  name?: string | null;
  vulnerability?: WpvVuln[] | null;
  date_end?: string | null;
  closed?: string | number | null;
  closed_reason?: string | null;
}

async function fetchJsonCapped(url: string, maxBytes: number): Promise<unknown> {
  const res = await fetch(url, {
    headers: { "user-agent": UA, accept: "application/json" },
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
  const { body } = await readCapped(res, maxBytes);
  return JSON.parse(body) as unknown;
}

async function fetchWpv(path: string): Promise<WpvData | null> {
  const data = (await fetchJsonCapped(`https://www.wpvulnerability.net/${path}`, 4_000_000)) as {
    error?: number;
    data?: WpvData | null;
  };
  if (data.error !== 0 || !data.data) return null;
  return data.data;
}

function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : 0));
  const pb = b.split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : 0));
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

function operatorMatches(version: string, op: WpvOperator | null | undefined): boolean {
  if (!op) return true;
  if (op.min_version) {
    const c = compareVersions(version, op.min_version);
    if (op.min_operator === "gt" ? c <= 0 : c < 0) return false;
  }
  if (op.max_version) {
    const c = compareVersions(version, op.max_version);
    if (op.max_operator === "lt" ? c >= 0 : c > 0) return false;
  }
  return true;
}

function operatorRangeText(op: WpvOperator | null | undefined): LocalizedText | null {
  if (!op) return null;
  const parts: string[] = [];
  if (op.min_version) parts.push(`${op.min_operator === "gt" ? ">" : ">="} ${op.min_version}`);
  if (op.max_version) parts.push(`${op.max_operator === "lt" ? "<" : "<="} ${op.max_version}`);
  if (!parts.length && String(op.unfixed) !== "1") return null;
  const unfixed = String(op.unfixed) === "1";
  return tx(
    [...parts, ...(unfixed ? ["belum ada perbaikan"] : [])].join(", "),
    [...parts, ...(unfixed ? ["no fix yet"] : [])].join(", "),
  );
}

function wpvFindings(
  comp: Component,
  vulns: WpvVuln[],
  confidence: Finding["confidence"],
  kev: Map<string, string | null> | null,
): Finding[] {
  // One advisory can appear several times (per source); merge by uuid.
  const byUuid = new Map<string, WpvVuln & { source: WpvSource[] }>();
  for (const v of vulns) {
    const existing = byUuid.get(v.uuid);
    if (existing) existing.source.push(...(v.source ?? []));
    else byUuid.set(v.uuid, { ...v, source: [...(v.source ?? [])] });
  }
  const out: Finding[] = [];
  for (const vuln of byUuid.values()) {
    const cveSource = vuln.source.find((s) => s.id?.startsWith("CVE-"));
    const euvdSource = vuln.source.find((s) => s.id?.startsWith("EUVD-"));
    const cveId = cveSource?.id ?? euvdSource?.id ?? "Advisory (no CVE)";
    const described = [...vuln.source]
      .filter((s) => s.description)
      .sort((a, b) => (b.description?.length ?? 0) - (a.description?.length ?? 0))[0];
    const advisorySummary = cveSource?.description ?? described?.description ?? vuln.name ?? null;
    const rawSummary = (advisorySummary ?? "")
      .replace(/^\[en\]\s*/, "")
      .replace(/\s+/g, " ")
      .trim();
    const summaryText = rawSummary.length > 340 ? `${rawSummary.slice(0, 337)}…` : rawSummary;
    const summary = advisorySummary
      ? tx(summaryText, summaryText)
      : tx("Detail dampak tidak disediakan sumber data.", "Impact details were not provided by the data source.");
    const impact = !Array.isArray(vuln.impact) ? vuln.impact?.cvss3 : undefined;
    const cvss = impact?.score ? Number(impact.score) : null;
    const nameRange = vuln.source
      .map((s) => s.name?.match(/(<=|<)\s*(\d+\.\d+(?:\.\d+)?)/))
      .find((m) => m?.[2]);
    const seenRef = new Set<string>();
    const references = vuln.source
      .filter((s): s is WpvSource & { link: string } => Boolean(s.link && /^https?:\/\//i.test(s.link)))
      .filter((s) => (seenRef.has(s.link) ? false : (seenRef.add(s.link), true)))
      .slice(0, 6)
      .map((s) => ({
        type: s.link.includes("cve.org") ? "CVE" : s.link.includes("wordfence") ? "Wordfence" : s.link.includes("patchstack") ? "Patchstack" : "Advisory",
        url: s.link,
      }));
    out.push({
      id: vuln.uuid,
      component: comp.name,
      version: comp.version!,
      cveId,
      severityLabel: severityWord(cvss, impact?.severity),
      cvss: cvss !== null && Number.isFinite(cvss) ? cvss : null,
      cvssVector: impact?.vector ?? null,
      summary,
      fixedVersion:
        vuln.operator?.max_version && vuln.operator.max_operator === "lt" ? vuln.operator.max_version : null,
      affectedRange:
        operatorRangeText(vuln.operator) ??
        (nameRange
          ? tx(`${nameRange[1]} ${nameRange[2]}`, `${nameRange[1]} ${nameRange[2]}`)
          : tx(`terdampak pada versi ${comp.version} (advisory WPVulnerability)`, `affected at version ${comp.version} (WPVulnerability advisory)`)),
      references,
      kev: kev ? kev.has(cveId) : false,
      kevDateAdded: kev?.get(cveId) ?? null,
      epss: null,
      epssPercentile: null,
      confidence,
      evidence: comp.evidence,
      sources: ["WPVulnerability"],
    });
  }
  return out;
}

interface EolCycle {
  cycle: string;
  eol?: string | boolean;
  support?: string | boolean;
  latest?: string;
}

async function fetchEolCycles(product: string): Promise<EolCycle[]> {
  const data = await fetchJsonCapped(`https://endoflife.date/api/${product}.json`, 524_288);
  return Array.isArray(data) ? (data as EolCycle[]) : [];
}

const todayIso = () => new Date().toISOString().slice(0, 10);

async function matchWordPressCore(
  comp: Component,
  kev: Map<string, string | null> | null,
  findings: Finding[],
): Promise<void> {
  const version = comp.version!;
  if (/-(alpha|beta|rc)/i.test(version)) {
    comp.note = tx(`Versi ${version} adalah prerelease; advisory rilis stabil tidak diterapkan, belum terverifikasi.`, `Version ${version} is a prerelease; stable-release advisories are not applied, so this is unverified.`);
    return;
  }
  // Official WordPress.org status per version: latest/outdated/insecure.
  let stableStatus: string | null = null;
  try {
    const stable = (await fetchJsonCapped("https://api.wordpress.org/core/stable-check/1.0/", 262_144)) as Record<string, string>;
    stableStatus = stable[version] ?? null;
  } catch { /* official status is not required for advisory matching */ }
  const eolParts: LocalizedText[] = [];
  if (stableStatus === "insecure") {
    eolParts.push(tx(`WordPress.org menandai ${version} insecure — ada kerentanan yang belum tertambal di versi ini.`, `WordPress.org marks ${version} insecure — there are unpatched vulnerabilities in this version.`));
  } else if (stableStatus === "outdated") {
    eolParts.push(tx(`WordPress.org menandai ${version} outdated — ada rilis lebih baru.`, `WordPress.org marks ${version} outdated — a newer release exists.`));
  }
  try {
    const cycle = version.split(".").slice(0, 2).join(".");
    const found = (await fetchEolCycles("wordpress")).find((c) => c.cycle === cycle);
    if (found && typeof found.support === "string" && found.support < todayIso()) {
      eolParts.push(tx(`Siklus ${cycle} selesai dukungan fitur ${found.support} (endoflife.date); keamanan cabang bergantung backport.`, `Cycle ${cycle} ended feature support on ${found.support} (endoflife.date); branch security depends on backports.`));
    }
  } catch { /* endoflife is optional */ }
  if (eolParts.length) comp.eol = tx(eolParts.map((x) => x.id).join(" "), eolParts.map((x) => x.en).join(" "));

  const data = await fetchWpv(`core/${encodeURIComponent(version)}/`);
  if (!data) throw new Error("WPVulnerability core did not respond");
  if (Array.isArray(data.vulnerability) && data.vulnerability.length > 0) {
    comp.checkedCve = true;
    findings.push(
      ...wpvFindings(comp, data.vulnerability, comp.versionConfidence === "strong" ? "confirmed" : "possible", kev),
    );
  } else if (stableStatus === "latest" || stableStatus === "outdated") {
    comp.checkedCve = true;
  } else if (stableStatus === "insecure") {
    comp.note = tx("WordPress.org menandai versi ini insecure, tetapi daftar advisory-nya tidak tersedia; belum terverifikasi.", "WordPress.org marks this version insecure, but its advisory list is unavailable; unverified.");
  } else {
    comp.note = tx(`Versi WordPress ${version} tidak dikenal sumber advisory; belum terverifikasi, bukan aman.`, `WordPress version ${version} is not known to the advisory source; unverified, not safe.`);
  }
}

async function matchWpPluginTheme(
  comp: Component,
  kev: Map<string, string | null> | null,
  findings: Finding[],
): Promise<void> {
  const kindPath = comp.kind === "plugin" ? "plugin" : "theme";
  const data = await fetchWpv(`${kindPath}/${encodeURIComponent(comp.slug!)}/`);
  if (!data) throw new Error("WPVulnerability plugin/theme did not respond");
  if (!data.name) {
    comp.note = tx(`Slug ${comp.slug} tidak ada di database WPVulnerability (mungkin custom/premium); belum terverifikasi, bukan aman.`, `Slug ${comp.slug} is not in the WPVulnerability database (possibly custom/premium); unverified, not safe.`);
    return;
  }
  comp.checkedCve = true;
  if (String(data.closed) === "1") {
    comp.eol = tx(`${comp.kind === "plugin" ? "Plugin" : "Theme"} ini ditutup di WordPress.org${data.closed_reason ? `: ${data.closed_reason}` : ""}.`, `This ${comp.kind === "plugin" ? "plugin" : "theme"} is closed on WordPress.org${data.closed_reason ? `: ${data.closed_reason}` : ""}.`);
  }
  const matching = (data.vulnerability ?? []).filter((v) => operatorMatches(comp.version!, v.operator));
  findings.push(
    ...wpvFindings(comp, matching, comp.versionConfidence === "strong" ? "confirmed" : "possible", kev),
  );
}

async function matchSoftwareBanner(
  comp: Component,
  endpoint: "php" | "nginx" | "apache",
  kev: Map<string, string | null> | null,
  findings: Finding[],
): Promise<void> {
  const version = comp.version!;
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    comp.note = tx(`Versi patch ${comp.name} tidak terekspos (${version}); rentang CVE tidak bisa dicocokkan persis, belum terverifikasi.`, `The ${comp.name} patch version is not exposed (${version}); CVE ranges cannot be matched exactly, so this is unverified.`);
    return;
  }
  const data = await fetchWpv(`${endpoint}/${encodeURIComponent(version)}/`);
  if (!data) {
    comp.note = tx(`Cabang ${comp.name} ${version} tidak dikenal sumber advisory; belum terverifikasi, bukan aman.`, `The ${comp.name} ${version} branch is not known to the advisory source; unverified, not safe.`);
    return;
  }
  comp.checkedCve = true;
  const branch = version.split(".").slice(0, 2).join(".");
  if (endpoint === "php") {
    try {
      const found = (await fetchEolCycles("php")).find((c) => c.cycle === branch);
      if (found && typeof found.eol === "string" && found.eol < todayIso()) {
        comp.eol = tx(`PHP ${branch} end-of-life sejak ${found.eol} (endoflife.date) — tidak ada patch keamanan resmi lagi.`, `PHP ${branch} has been end-of-life since ${found.eol} (endoflife.date) — no more official security patches.`);
      } else if (found && typeof found.support === "string" && found.support < todayIso() && typeof found.eol === "string") {
        comp.eol = tx(`PHP ${branch} hanya menerima patch keamanan sampai ${found.eol} (endoflife.date).`, `PHP ${branch} only receives security patches until ${found.eol} (endoflife.date).`);
      }
    } catch { /* endoflife is optional */ }
  }
  if (!comp.eol && data.date_end && data.date_end < todayIso()) {
    comp.eol = tx(`${comp.name} ${branch} end-of-life sejak ${data.date_end} (WPVulnerability).`, `${comp.name} ${branch} has been end-of-life since ${data.date_end} (WPVulnerability).`);
  }
  const matching = (data.vulnerability ?? []).filter((v) => operatorMatches(version, v.operator));
  // A banner/header alone is never Confirmed: distro backports.
  findings.push(...wpvFindings(comp, matching, "possible", kev));
}


// ---------- NVD matching (curated CPE map) ----------
// Non-ecosystem components not covered by OSV/WPVulnerability are
// matched against the NVD API 2.0 via a hand-curated CPE map:
// only products whose vendor:product mapping is certain. Queries use
// virtualMatchString so NVD configuration version ranges do the judging,
// then each cpeMatch is re-validated here (same vendor/product,
// vulnerable, version inside the range). Banners stay at most
// Possible; WordPress core follows its evidence confidence.
export interface CpeMapping { vendor: string; product: string; bannerOnly: boolean }
const CPE_MAP: Record<string, CpeMapping> = {
  "Nginx": { vendor: "f5", product: "nginx", bannerOnly: true },
  "Apache": { vendor: "apache", product: "http_server", bannerOnly: true },
  "PHP": { vendor: "php", product: "php", bannerOnly: true },
  "OpenSSL": { vendor: "openssl", product: "openssl", bannerOnly: true },
  "Node.js": { vendor: "nodejs", product: "node.js", bannerOnly: true },
  "Microsoft IIS": { vendor: "microsoft", product: "internet_information_services", bannerOnly: true },
  "LiteSpeed": { vendor: "litespeedtech", product: "litespeed_web_server", bannerOnly: true },
  "Apache Tomcat": { vendor: "apache", product: "tomcat", bannerOnly: true },
  "WordPress": { vendor: "wordpress", product: "wordpress", bannerOnly: false },
};
export function cpeForComponent(comp: Component): (CpeMapping & { cpe: string }) | null {
  const mapping = CPE_MAP[comp.name];
  if (!mapping || !comp.version) return null;
  if (comp.name === "WordPress" && comp.kind !== "cms") return null;
  if (/-(alpha|beta|rc)/i.test(comp.version)) return null;
  return { ...mapping, cpe: `cpe:2.3:a:${mapping.vendor}:${mapping.product}:${comp.version}` };
}

export interface NvdCache {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
}
interface NvdCpeMatch {
  vulnerable?: boolean;
  criteria?: string;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
}
interface NvdVuln {
  cve?: {
    id?: string;
    descriptions?: { lang?: string; value?: string }[];
    metrics?: Record<string, { cvssData?: { baseScore?: number; vectorString?: string; baseSeverity?: string } }[]>;
    weaknesses?: unknown;
    configurations?: { nodes?: { cpeMatch?: NvdCpeMatch[]; children?: { cpeMatch?: NvdCpeMatch[] }[] }[] }[];
    references?: { url?: string; source?: string }[];
  };
}
const nvdMemoryCache = new Map<string, { at: number; body: string }>();
const nvdQueryTimes: number[] = [];
async function queryNvd(cpe: string, cache?: NvdCache): Promise<NvdVuln[]> {
  const key = `nvd:${cpe}`;
  const mem = nvdMemoryCache.get(key);
  if (mem && Date.now() - mem.at < 24 * 60 * 60 * 1000) {
    return (JSON.parse(mem.body) as { vulnerabilities?: NvdVuln[] }).vulnerabilities ?? [];
  }
  if (cache) {
    try {
      const hit = await cache.get(key);
      if (hit) {
        nvdMemoryCache.set(key, { at: Date.now(), body: hit });
        return (JSON.parse(hit) as { vulnerabilities?: NvdVuln[] }).vulnerabilities ?? [];
      }
    } catch { /* cache is optional */ }
  }
  // Polite NVD rate limit: 5 requests/30 seconds without a key, 50/30 seconds
  // with a key. Bursts up to the window limit are allowed; beyond that, wait
  // for the oldest request to leave the window. Callers serialize queries.
  const apiKey = process.env.NVD_API_KEY?.trim() || null;
  const windowLimit = apiKey ? 50 : 5;
  const now = Date.now();
  while (nvdQueryTimes.length > 0 && now - nvdQueryTimes[0]! >= 30_000) nvdQueryTimes.shift();
  if (nvdQueryTimes.length >= windowLimit) {
    const wait = nvdQueryTimes[0]! + 30_000 - now;
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  }
  nvdQueryTimes.push(Date.now());
  const params = new URLSearchParams({
    virtualMatchString: `${cpe}:*:*:*:*:*:*:*`,
    resultsPerPage: "2000",
  });
  const res = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?${params}`, {
    headers: { "user-agent": UA, accept: "application/json", ...(apiKey ? { apiKey } : {}) },
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`NVD responded with HTTP ${res.status}`);
  const { body } = await readCapped(res, 8_000_000);
  nvdMemoryCache.set(key, { at: Date.now(), body });
  if (cache) {
    try { await cache.set(key, body); } catch { /* cache is optional */ }
  }
  return (JSON.parse(body) as { vulnerabilities?: NvdVuln[] }).vulnerabilities ?? [];
}

function nvdMatchForVersion(
  vuln: NvdVuln, mapping: CpeMapping, version: string,
): { range: LocalizedText | null; fixed: string | null } | null {
  const nodes = (vuln.cve?.configurations ?? []).flatMap((c) => c.nodes ?? []);
  const matches = nodes.flatMap((n) => [...(n.cpeMatch ?? []), ...(n.children ?? []).flatMap((ch) => ch.cpeMatch ?? [])]);
  for (const m of matches) {
    if (m.vulnerable === false || !m.criteria) continue;
    const parts = m.criteria.split(":");
    // cpe:2.3:a:vendor:product:version:...
    if (parts[3] !== mapping.vendor || parts[4] !== mapping.product) continue;
    const criteriaVersion = parts[5] ?? "*";
    if (criteriaVersion !== "*" && criteriaVersion !== "-" && compareVersions(version, criteriaVersion) !== 0) continue;
    if (m.versionStartIncluding && compareVersions(version, m.versionStartIncluding) < 0) continue;
    if (m.versionStartExcluding && compareVersions(version, m.versionStartExcluding) <= 0) continue;
    if (m.versionEndIncluding && compareVersions(version, m.versionEndIncluding) > 0) continue;
    if (m.versionEndExcluding && compareVersions(version, m.versionEndExcluding) >= 0) continue;
    const rangeParts: string[] = [];
    if (m.versionStartIncluding) rangeParts.push(`>= ${m.versionStartIncluding}`);
    if (m.versionStartExcluding) rangeParts.push(`> ${m.versionStartExcluding}`);
    if (m.versionEndIncluding) rangeParts.push(`<= ${m.versionEndIncluding}`);
    if (m.versionEndExcluding) rangeParts.push(`< ${m.versionEndExcluding}`);
    return {
      range: rangeParts.length ? tx(rangeParts.join(", "), rangeParts.join(", ")) : tx(`versi ${version} (konfigurasi CPE NVD)`, `version ${version} (NVD CPE configuration)`),
      fixed: m.versionEndExcluding ?? null,
    };
  }
  return null;
}

export function nvdFindings(
  comp: Component, vulns: NvdVuln[], kev: Map<string, string | null> | null,
): Finding[] {
  const mapping = cpeForComponent(comp);
  if (!mapping || !comp.version) return [];
  const out: Finding[] = [];
  for (const vuln of vulns) {
    const cveId = vuln.cve?.id;
    if (!cveId?.startsWith("CVE-")) continue;
    const hit = nvdMatchForVersion(vuln, mapping, comp.version);
    if (!hit) continue;
    const metric =
      vuln.cve?.metrics?.cvssMetricV31?.[0] ?? vuln.cve?.metrics?.cvssMetricV30?.[0] ??
      vuln.cve?.metrics?.cvssMetricV2?.[0];
    const cvss = metric?.cvssData?.baseScore ?? null;
    const summaryRaw = vuln.cve?.descriptions?.find((d) => d.lang === "en")?.value ?? null;
    const summary = summaryRaw?.replace(/\s+/g, " ").trim() ?? null;
    const seenRef = new Set<string>();
    const references = (vuln.cve?.references ?? [])
      .filter((r): r is { url: string; source?: string } => Boolean(r.url && /^https?:\/\//i.test(r.url)))
      .filter((r) => (seenRef.has(r.url) ? false : (seenRef.add(r.url), true)))
      .slice(0, 6)
      .map((r) => ({ type: "NVD", url: r.url }));
    out.push({
      id: `${comp.name}|${cveId}`,
      component: comp.name,
      version: comp.version,
      cveId,
      severityLabel: severityWord(cvss, metric?.cvssData?.baseSeverity),
      cvss,
      cvssVector: metric?.cvssData?.vectorString ?? null,
      summary: summary ? tx(summary.length > 340 ? `${summary.slice(0, 337)}…` : summary, summary.length > 340 ? `${summary.slice(0, 337)}…` : summary) : tx("Detail dampak tidak disediakan sumber data.", "Impact details were not provided by the data source."),
      fixedVersion: hit.fixed,
      affectedRange: hit.range,
      references,
      kev: kev ? kev.has(cveId) : false,
      kevDateAdded: kev?.get(cveId) ?? null,
      epss: null,
      epssPercentile: null,
      // Server/runtime banners are never Confirmed (backports).
      confidence: mapping.bannerOnly || comp.versionConfidence !== "strong" ? "possible" : "confirmed",
      evidence: comp.evidence,
      sources: ["NVD"],
    });
  }
  return out;
}

// Merge identical component+CVE findings from OSV/GHSA/WPVulnerability/NVD:
// sources, aliases, and references combine; the highest confidence
// supported by evidence is kept; empty fields fill from other sources.
export function dedupeFindings(findings: Finding[]): Finding[] {
  const byKey = new Map<string, Finding>();
  for (const f of findings) {
    const key = f.cveId.startsWith("CVE-") || f.cveId.startsWith("GHSA-")
      ? `${f.component}|${f.cveId}` : f.id;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, { ...f, sources: [...(f.sources ?? [])], aliases: [...(f.aliases ?? [])] });
      continue;
    }
    existing.sources = [...new Set([...(existing.sources ?? []), ...(f.sources ?? [])])];
    existing.aliases = [...new Set([...(existing.aliases ?? []), ...(f.aliases ?? [])])];
    if (f.confidence === "confirmed") existing.confidence = "confirmed";
    existing.cvss = existing.cvss ?? f.cvss;
    existing.cvssVector = existing.cvssVector ?? f.cvssVector;
    existing.severityLabel = existing.severityLabel ?? f.severityLabel;
    existing.fixedVersion = existing.fixedVersion ?? f.fixedVersion;
    existing.affectedRange = existing.affectedRange ?? f.affectedRange;
    if ((f.summary?.en.length ?? 0) > (existing.summary?.en.length ?? 0)) existing.summary = f.summary;
    const seen = new Set(existing.references.map((r) => r.url));
    for (const r of f.references) {
      if (!seen.has(r.url) && existing.references.length < 8) existing.references.push(r);
    }
    existing.kev = existing.kev || f.kev;
    existing.kevDateAdded = existing.kevDateAdded ?? f.kevDateAdded;
  }
  return [...byKey.values()];
}

export async function stageMatchCves(
  partial: PartialScan,
  kev: Map<string, string | null> | null,
  opts?: { nvdCache?: NvdCache },
): Promise<ScanResult> {
  const matchStarted = Date.now();
  const findings: Finding[] = [];
  const notes = [...partial.notes];
  // Three.js version safety net: a bare revision (160) is not an npm version.
  for (const c of partial.components) {
    if (c.name === "Three.js" && c.version && /^\d+$/.test(c.version)) {
      c.version = `0.${c.version}.0`;
    }
  }
  const checkable = partial.components.filter(
    (c) =>
      c.npmPackage &&
      c.version &&
      // The ckeditor4 npm package is only valid for CKEditor 4; v5+ is not claimed.
      !(c.name === "CKEditor" && !c.version.startsWith("4.")),
  );
  let osvFailed = false;

  await Promise.all(
    checkable.map(async (comp) => {
      try {
        const vulns = await queryOsv(comp.npmPackage!, comp.version!);
        comp.checkedCve = true;
        for (const vuln of vulns) {
          const cveId = vuln.aliases?.find((a) => a.startsWith("CVE-")) ?? vuln.id;
          // OSV aggregates the GitHub Advisory Database: GHSA aliases are
          // shown explicitly and sources labeled as-is.
          const ghsaAliases = [...new Set([vuln.id, ...(vuln.aliases ?? [])].filter((a) => a.startsWith("GHSA-")))];
          const vector = vuln.severity?.find((s) => s.type.startsWith("CVSS_V3"))?.score;
          const cvss = vector ? cvss3BaseScore(vector) : null;
          let fixed: string | null = null;
          const rangeParts: string[] = [];
          for (const aff of vuln.affected ?? []) {
            if (aff.package?.name !== comp.npmPackage) continue;
            for (const range of aff.ranges ?? []) {
              let introduced: string | null = null;
              for (const ev of range.events ?? []) {
                if (ev.introduced) introduced = ev.introduced;
                if (ev.fixed) {
                  fixed = ev.fixed;
                  rangeParts.push(introduced && introduced !== "0" ? `>= ${introduced}, < ${ev.fixed}` : `< ${ev.fixed}`);
                }
                if (ev.last_affected) {
                  rangeParts.push(introduced && introduced !== "0" ? `>= ${introduced}, <= ${ev.last_affected}` : `<= ${ev.last_affected}`);
                }
              }
            }
            if (rangeParts.length === 0 && aff.versions && aff.versions.length > 0) {
              rangeParts.push(aff.versions.length <= 6 ? aff.versions.join(", ") : `${aff.versions.slice(0, 6).join(", ")} … (${aff.versions.length} versions)`);
            }
          }
          const seenRef = new Set<string>();
          const references = (vuln.references ?? [])
            .filter((r): r is { type?: string; url: string } => Boolean(r.url && /^https?:\/\//i.test(r.url)))
            .filter((r) => (seenRef.has(r.url) ? false : (seenRef.add(r.url), true)))
            .slice(0, 6)
            .map((r) => ({ type: r.type ?? "WEB", url: r.url }));
          findings.push({
            id: `${comp.name}|${cveId}`,
            component: comp.name,
            version: comp.version!,
            cveId,
            severityLabel: severityWord(cvss, vuln.database_specific?.severity),
            cvss,
            cvssVector: vector ?? null,
            summary: vuln.summary ? tx(vuln.summary, vuln.summary) : tx("Detail dampak tidak disediakan sumber data.", "Impact details were not provided by the data source."),
            fixedVersion: fixed,
            affectedRange: rangeParts.length ? tx([...new Set(rangeParts)].join("; "), [...new Set(rangeParts)].join("; ")) : null,
            references,
            kev: kev ? kev.has(cveId) : false,
            kevDateAdded: kev?.get(cveId) ?? null,
            epss: null,
            epssPercentile: null,
            confidence: comp.versionConfidence === "strong" ? "confirmed" : "possible",
            evidence: comp.evidence,
            sources: ghsaAliases.length > 0 ? ["OSV", "GHSA"] : ["OSV"],
            aliases: ghsaAliases,
          });
        }
      } catch {
        osvFailed = true;
      }
    }),
  );
  if (osvFailed) notes.push(tx("Sebagian pencocokan CVE ke OSV gagal; hasil bisa belum lengkap. Coba scan ulang.", "Some CVE matching against OSV failed; results may be incomplete. Try scanning again."));

  // WordPress core/plugin/theme, PHP, nginx, Apache via WPVulnerability.
  let wpvFailed = false;
  const wpvTasks: Promise<void>[] = [];
  for (const comp of partial.components) {
    if (!comp.version) continue;
    const run = (fn: () => Promise<void>) =>
      wpvTasks.push(fn().catch(() => { wpvFailed = true; }));
    if (comp.name === "WordPress" && comp.kind === "cms") {
      run(() => matchWordPressCore(comp, kev, findings));
    } else if ((comp.kind === "plugin" || comp.kind === "theme") && comp.slug) {
      run(() => matchWpPluginTheme(comp, kev, findings));
    } else if (comp.name === "PHP" && comp.kind === "runtime") {
      run(() => matchSoftwareBanner(comp, "php", kev, findings));
    } else if (comp.name === "Nginx" && comp.kind === "server") {
      run(() => matchSoftwareBanner(comp, "nginx", kev, findings));
    } else if (comp.name === "Apache" && comp.kind === "server") {
      run(() => matchSoftwareBanner(comp, "apache", kev, findings));
    }
  }
  await Promise.all(wpvTasks);
  if (wpvFailed) {
    notes.push(tx("Sebagian pencocokan advisory WordPress/PHP/server ke WPVulnerability gagal; hasil bisa belum lengkap. Coba scan ulang.", "Some WordPress/PHP/server advisory matching against WPVulnerability failed; results may be incomplete. Try scanning again."));
  }

  // NVD for CPE-mapped non-ecosystem components (serial, polite rate
  // limit, 24-hour cache). NVD failure does not erase other sources' results.
  let nvdFailed = false;
  const nvdComponents = partial.components.filter((c) => cpeForComponent(c)).slice(0, 6);
  for (const comp of nvdComponents) {
    const mapping = cpeForComponent(comp)!;
    try {
      const vulns = await queryNvd(mapping.cpe, opts?.nvdCache);
      findings.push(...nvdFindings(comp, vulns, kev));
      comp.checkedCve = true;
      if (mapping.bannerOnly && comp.note?.en.includes("advisory source is available in CELAH yet")) {
        comp.note = tx("Versi dari banner saja; dicocokkan ke NVD, maksimal Kemungkinan karena patch backport distro bisa membuat CVE tidak berlaku.", "Version from the banner only; matched against NVD, at most Possible because distro backport patches can make a CVE inapplicable.");
      }
    } catch {
      nvdFailed = true;
    }
  }
  if (nvdFailed) {
    notes.push(tx("Sebagian pencocokan CVE ke NVD gagal (rate limit/jaringan); hasil bisa belum lengkap. Coba scan ulang.", "Some CVE matching against NVD failed (rate limit/network); results may be incomplete. Try scanning again."));
  }

  // Dedupe per component+CVE across sources (OSV/GHSA/WPVulnerability/NVD)
  const deduped = dedupeFindings(findings);

  let epssChecked = false;
  try {
    const epss = await fetchEpss([...new Set(deduped.map((f) => f.cveId).filter((id) => id.startsWith("CVE-")))]);
    epssChecked = true;
    for (const f of deduped) {
      const row = epss.get(f.cveId);
      f.epss = row?.epss ?? null;
      f.epssPercentile = row?.percentile ?? null;
    }
  } catch {
    notes.push(tx("Data EPSS tidak bisa diambil saat scan ini; temuan tampil tanpa skor EPSS.", "EPSS data could not be fetched during this scan; findings are shown without EPSS scores."));
  }
  if (kev === null) {
    notes.push(tx("Katalog CISA KEV tidak bisa diambil saat scan ini; status eksploitasi aktif tidak ditampilkan.", "The CISA KEV catalog could not be fetched during this scan; active-exploitation status is not shown."));
  }

  deduped.sort((x, y) => {
    if (x.kev !== y.kev) return x.kev ? -1 : 1;
    if ((y.cvss ?? -1) !== (x.cvss ?? -1)) return (y.cvss ?? -1) - (x.cvss ?? -1);
    return (y.epss ?? -1) - (x.epss ?? -1);
  });

  // Stack order: framework, CMS, plugin/theme, library, build tool,
  // runtime, server, third-party scripts; name breaks ties.
  const kindRank: Record<Component["kind"], number> = {
    framework: 0, cms: 1, plugin: 2, theme: 3, library: 4, build: 5, runtime: 6, server: 7, script: 8,
  };
  partial.components.sort(
    (a, b) => kindRank[a.kind] - kindRank[b.kind] || a.name.localeCompare(b.name),
  );

  // Safe only when every core component was successfully CVE-matched.
  // Third-party scripts and build tools have no CVE verdict of their own;
  // a server behind a CDN, a versionless theme, etc. hold the verdict at Unverified.
  const coreKinds: Component["kind"][] = ["server", "runtime", "cms", "plugin", "theme", "framework", "library"];
  const uncheckedCore = partial.components.some((c) => coreKinds.includes(c.kind) && !c.checkedCve);
  const anyChecked = partial.components.some((c) => c.checkedCve);
  // A partial report is never judged anything but Unverified:
  // the homepage was unreadable, and banner findings (if any) stay
  // Possible and do not lift the verdict.
  const verdict = partial.partialReport
    ? "unverified"
    : deduped.some((f) => f.confidence === "confirmed")
    ? "danger"
    : deduped.length > 0
      ? "possible"
      : uncheckedCore || !anyChecked
        ? "unverified"
        : "safe";

  if (partial.deepScan && partial.ownerVerified) {
    notes.push(tx(
      `Scan dalam mode pemilik terverifikasi (${partial.ownerVerified.domain}, bukti ${partial.ownerVerified.method}): inventaris aset lebih besar dan sampai 30 halaman sitemap diperiksa atas izin pemilik domain. User agent tetap jujur "${UA}", tanpa menyamar, tanpa bypass WAF, tanpa brute force, dan versi plugin/theme hanya dari slug yang sudah terdeteksi di HTML.`,
      `Deep scan in verified-owner mode (${partial.ownerVerified.domain}, ${partial.ownerVerified.method} proof): a larger asset inventory and up to 30 sitemap pages were inspected with the domain owner's permission. The user agent stayed honest "${UA}", with no impersonation, no WAF bypass, no brute force, and plugin/theme versions only from slugs already detected in the HTML.`,
    ));
  }
  if (partial.render?.rendered) {
    notes.push(tx(
      `Halaman utama dirender sungguhan dengan Chromium headless (user agent jujur "${UA}", ${partial.render.requests} request diintersep dan divalidasi anti-SSRF, ${partial.render.blockedRequests} diblokir, ${partial.render.runtimeAssets} aset runtime terbaca). Marker framework dan versi hanya diklaim dari DOM/global hasil render yang terbaca.`,
      `The homepage was genuinely rendered with headless Chromium (honest user agent "${UA}", ${partial.render.requests} requests intercepted and validated anti-SSRF, ${partial.render.blockedRequests} blocked, ${partial.render.runtimeAssets} runtime assets readable). Framework markers and versions are only claimed from the readable rendered DOM/globals.`,
    ));
  } else if (partial.render?.note) {
    notes.push(partial.render.note);
  }
  if (partial.bundleAnalysis && (partial.bundleAnalysis.bundlesChecked > 0 || partial.bundleAnalysis.inlineChecked > 0)) {
    notes.push(
      partial.render?.rendered
        ? tx(`Analisis bundle JS melengkapi render (${partial.bundleAnalysis.bundlesChecked} bundle, ${partial.bundleAnalysis.inlineChecked} script inline, ${partial.bundleAnalysis.sourceMapsChecked} source map publik). Versi hanya diklaim bila terbaca dari pola khas di bundle atau DOM hasil render.`, `JS bundle analysis complemented the render (${partial.bundleAnalysis.bundlesChecked} bundles, ${partial.bundleAnalysis.inlineChecked} inline scripts, ${partial.bundleAnalysis.sourceMapsChecked} public source maps). Versions are only claimed when readable from characteristic patterns in the bundle or the rendered DOM.`)
        : tx(`Framework/library SPA dideteksi lewat analisis bundle JS (${partial.bundleAnalysis.bundlesChecked} bundle, ${partial.bundleAnalysis.inlineChecked} script inline, ${partial.bundleAnalysis.sourceMapsChecked} source map publik), bukan render browser: JavaScript target tidak dijalankan pada scan ini. Versi hanya diklaim bila terbaca dari pola khas di bundle; library di bundle tanpa versi terbaca tetap belum terverifikasi.`, `SPA frameworks/libraries were detected via JS bundle analysis (${partial.bundleAnalysis.bundlesChecked} bundles, ${partial.bundleAnalysis.inlineChecked} inline scripts, ${partial.bundleAnalysis.sourceMapsChecked} public source maps), not browser rendering: the target's JavaScript was not executed in this scan. Versions are only claimed when readable from characteristic patterns in the bundle; libraries in the bundle without a readable version remain unverified.`),
    );
  }
  return {
    target: partial.target,
    ownerVerified: partial.ownerVerified ?? null,
    deepScan: Boolean(partial.deepScan && partial.ownerVerified),
    finalUrl: partial.finalUrl,
    httpStatus: partial.httpStatus,
    scannedAt: new Date().toISOString(),
    durationMs: (partial.elapsedMs ?? 0) + (Date.now() - matchStarted),
    pageTitle: partial.pageTitle ?? null,
    faviconUrl: partial.faviconUrl ?? null,
    serverHeader: partial.serverHeader ?? null,
    assetCount: partial.assetCount ?? 0,
    assetChecksCount: partial.assetChecksCount ?? 0,
    redirectChain: partial.redirectChain ?? [],
    securityHeaders: partial.securityHeaders ?? [],
    tls: partial.tls ?? null,
    thirdPartyScripts: partial.thirdPartyScripts ?? [],
    securityTxt: partial.securityTxt ?? null,
    sitemap: partial.sitemap ?? null,
    partialReport: partial.partialReport ?? false,
    partialReason: partial.partialReason ?? null,
    dns: partial.dns ?? null,
    cookies: partial.cookies ?? [],
    cors: partial.cors ?? null,
    mixedContent: partial.mixedContent ?? null,
    cdnWaf: partial.cdnWaf ?? [],
    surfaceScore: computeSurfaceScore(partial),
    deepCheck: computeDeepCheck(
      {
        finalUrl: partial.finalUrl,
        httpStatus: partial.httpStatus,
        partialReport: partial.partialReport ?? false,
        securityHeaders: partial.securityHeaders ?? [],
        tls: partial.tls ?? null,
        dns: partial.dns ?? null,
        cookies: partial.cookies ?? [],
        cors: partial.cors ?? null,
        mixedContent: partial.mixedContent ?? null,
        thirdPartyScripts: partial.thirdPartyScripts ?? [],
        components: partial.components,
        serverHeader: partial.serverHeader ?? null,
        xPoweredBy: partial.xPoweredBy ?? null,
        publicSurface: partial.publicSurface ?? null,
        pageSignals: partial.pageSignals ?? null,
        secretHits: partial.secretHits ?? [],
        httpRedirect: partial.httpRedirect ?? null,
        ownerFindings: partial.ownerFindings ?? [],
      },
      deduped,
      null,
    ),
    bundleAnalysis: partial.bundleAnalysis ?? null,
    publicSurface: partial.publicSurface ?? null,
    render: partial.render ?? null,
    subdomains: null,
    verdict,
    findings: deduped,
    components: partial.components.map((c) => ({ ...c, slug: c.slug ?? null, eol: c.eol ?? null })),
    notes,
    kevChecked: kev !== null,
    epssChecked,
  };
}

// ---------- Monitoring: re-match stored stack & webhook alerts ----------

// A monitor check does not touch the target at all: versioned
// baseline components are re-matched against OSV/WPVulnerability/KEV/EPSS.
// checkedCve is reset so source failures do not inherit old status.
export async function rematchStoredStack(
  baseline: ScanResult,
  kev: Map<string, string | null> | null,
  opts?: { nvdCache?: NvdCache },
): Promise<ScanResult> {
  const partial: PartialScan = {
    target: baseline.target,
    ownerVerified: null,
    deepScan: false,
    finalUrl: baseline.finalUrl,
    httpStatus: baseline.httpStatus,
    startedAtMs: Date.now(),
    elapsedMs: 0,
    pageTitle: baseline.pageTitle,
    faviconUrl: baseline.faviconUrl,
    faviconData: null,
    serverHeader: baseline.serverHeader,
    assetCount: baseline.assetCount,
    assetChecksCount: baseline.assetChecksCount,
    redirectChain: baseline.redirectChain,
    securityHeaders: baseline.securityHeaders,
    tls: baseline.tls,
    thirdPartyScripts: baseline.thirdPartyScripts,
    securityTxt: baseline.securityTxt,
    sitemap: baseline.sitemap,
    partialReport: baseline.partialReport ?? false,
    partialReason: baseline.partialReason ?? null,
    dns: baseline.dns ?? null,
    cookies: baseline.cookies ?? [],
    cors: baseline.cors ?? null,
    mixedContent: baseline.mixedContent ?? null,
    cdnWaf: baseline.cdnWaf ?? [],
    bundleAnalysis: baseline.bundleAnalysis ?? null,
    // Signal-dependent posture findings carry over from the baseline
    // scan; header/DNS/cookie findings recompute from stored evidence.
    pageSignals: null,
    secretHits: [],
    httpRedirect: null,
    ownerFindings: (baseline.deepCheck?.findings ?? []).filter(
      (f) => f.ownerOnly || ["content", "disclosure", "secrets"].includes(f.category),
    ),
    xPoweredBy: null,
    publicSurface: baseline.publicSurface ?? null,
    render: baseline.render ?? null,
    components: baseline.components.map((c) => ({ ...c, checkedCve: false })),
    assetChecks: [],
    wpEvidence: [],
    notes: [
      ...baseline.notes.filter((n) => !n.en.startsWith("Monitor check")),
      tx(`Pemeriksaan pantauan ${new Date().toISOString().slice(0, 10)}: CVE dicocokkan ulang untuk stack tersimpan dari scan terakhir, tanpa scan ulang ke target. Perubahan stack di situs perlu scan manual.`, `Monitor check ${new Date().toISOString().slice(0, 10)}: CVEs were re-matched for the stored stack from the last scan, without re-scanning the target. Stack changes on the site require a manual scan.`),
    ],
  };
  const result = await stageMatchCves(partial, kev, opts);
  result.subdomains = baseline.subdomains ?? null;
  if (result.deepCheck && result.subdomains) {
    result.deepCheck.priorityQueue = buildPriorityQueue(
      result.findings,
      result.deepCheck.findings,
      result.subdomains.entries,
    );
  }
  return result;
}

// Owner webhook alerts: must be public HTTPS, passing the same
// anti-SSRF validation as scan targets. Redirects are not followed so a
// webhook cannot bounce the POST to a non-public address.
export async function validateWebhookUrl(input: string, resolve: DnsResolver): Promise<URL> {
  const raw = input.trim();
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ScanError(tx("URL webhook tidak valid. Tempel URL webhook HTTPS lengkap dari Telegram/Discord/Slack milikmu.", "Invalid webhook URL. Paste the full HTTPS webhook URL from your Telegram/Discord/Slack."));
  }
  if (url.protocol !== "https:") {
    throw new ScanError(tx("Webhook harus HTTPS. URL http ditolak.", "The webhook must be HTTPS. http URLs are rejected."));
  }
  if (url.username || url.password) {
    throw new ScanError(tx("URL webhook dengan kredensial tidak diterima.", "Webhook URLs with credentials are not accepted."));
  }
  const host = url.hostname.toLowerCase();
  const blockedSuffix = [".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".intranet"];
  if (!host || host === "localhost" || blockedSuffix.some((s) => host.endsWith(s))) {
    throw new ScanError(tx("Host webhook adalah target non-publik, ditolak.", "The webhook host is a non-public target and was rejected."));
  }
  const isIpLiteral = ipv4Parts(host) !== null || host.includes(":");
  if (isIpLiteral) {
    if (isPrivateIp(host, false)) {
      throw new ScanError(tx("Alamat webhook non-publik, ditolak demi keamanan.", "Non-public webhook address, rejected for safety."));
    }
  } else if (!host.includes(".")) {
    throw new ScanError(tx("Host webhook bukan domain publik (tidak ada titik).", "The webhook host is not a public domain (no dot)."));
  }
  await assertPublicHost(url, resolve);
  return url;
}

export async function sendWebhookAlert(
  webhookUrl: string,
  payload: Record<string, unknown>,
  resolve: DnsResolver,
): Promise<{ ok: boolean; status: number | null; error: LocalizedText | null }> {
  try {
    const url = await validateWebhookUrl(webhookUrl, resolve);
    const res = await fetch(url.toString(), {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/json", "user-agent": UA },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(8000),
    });
    await res.body?.cancel().catch(() => undefined);
    // Re-resolve after sending: rebinding detection like safeFetch.
    await assertPublicHost(url, resolve);
    if (res.status >= 200 && res.status < 300) return { ok: true, status: res.status, error: null };
    return {
      ok: false,
      status: res.status,
      error:
        res.status >= 300 && res.status < 400
          ? tx("Webhook menjawab redirect; redirect tidak diikuti demi keamanan.", "The webhook responded with a redirect; redirects are not followed for safety.")
          : tx(`Webhook menjawab HTTP ${res.status}.`, `The webhook responded with HTTP ${res.status}.`),
    };
  } catch (e) {
    return {
      ok: false,
      status: null,
      error: e instanceof ScanError ? e.localized : tx("Webhook tidak bisa dihubungi (timeout atau koneksi ditolak).", "The webhook could not be reached (timeout or connection refused)."),
    };
  }
}

// ---------- Subdomain surface from the CT log (crt.sh) ----------
// Subdomain names only from certificates once issued in the
// public Certificate Transparency log. No name guessing, no
// DNS enumeration, no port scanning. crt.sh is known slow and sometimes
// returns 502: one retry only for fast failures, a 40-second timeout
// per attempt (crt.sh observed at 37-41 seconds when successful),
// successful results cached by the caller for 24 hours.
// Failures are reported honestly and do not fail the main scan.

const SUBDOMAIN_PRIORITY = [
  "www", "api", "app", "admin", "login", "auth", "portal", "dashboard",
  "mail", "webmail", "dev", "staging", "beta", "test", "blog", "shop",
  "support", "status", "wiki", "forum", "forums", "git", "vpn", "remote",
  "cdn", "static", "assets", "docs", "help", "secure", "account", "my",
];

export function sortSubdomains(names: string[], domain: string): string[] {
  const rank = (name: string) => {
    const labels = name.slice(0, -(domain.length + 1)).split(".");
    const first = labels[labels.length - 1] ?? "";
    const priority = SUBDOMAIN_PRIORITY.indexOf(first);
    return { depth: labels.length, priority: priority === -1 ? 999 : priority };
  };
  return [...names].sort((a, b) => {
    const ra = rank(a);
    const rb = rank(b);
    return ra.depth - rb.depth || ra.priority - rb.priority || a.localeCompare(b);
  });
}

// Pure crt.sh CT-log entry parsing (no network, testable):
// dedupe, wildcards and email addresses dropped, only valid subdomains of
// the target domain kept (the domain itself is not a subdomain).
export function parseCtEntries(
  rows: { name_value?: string; common_name?: string }[],
  domain: string,
): string[] {
  const names = new Set<string>();
  const hostRx = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
  for (const row of rows) {
    for (const raw of `${row.name_value ?? ""}\n${row.common_name ?? ""}`.split("\n")) {
      const name = raw.trim().toLowerCase().replace(/\.$/, "");
      if (!name || name.startsWith("*.") || name.includes("@")) continue;
      if (name === domain || !name.endsWith(`.${domain}`)) continue;
      if (name.length > 253 || !hostRx.test(name)) continue;
      names.add(name);
    }
  }
  return sortSubdomains([...names], domain);
}

export async function fetchCtSubdomains(domain: string): Promise<{ names: string[]; totalFound: number }> {
  const url = `https://crt.sh/?Identity=${encodeURIComponent(`%.${domain}`)}&output=json&exclude=expired`;
  let lastError = tx("crt.sh tidak bisa dihubungi saat ini.", "crt.sh could not be reached right now.");
  for (let attempt = 0; attempt < 2; attempt++) {
    const started = Date.now();
    try {
      const res = await fetch(url, {
        headers: { "user-agent": UA, accept: "application/json" },
        signal: AbortSignal.timeout(40_000),
      });
      if (!res.ok) {
        lastError = tx(`crt.sh membalas HTTP ${res.status}.`, `crt.sh responded with HTTP ${res.status}.`);
        await res.body?.cancel().catch(() => undefined);
        // Retry only fast failures (transient 502); slow ones get no
        // extra load.
        if (attempt === 0 && Date.now() - started < 10_000) {
          await new Promise((r) => setTimeout(r, 2_000));
          continue;
        }
        break;
      }
      const { body, truncated } = await readCapped(res, 4_000_000);
      if (truncated) {
        throw new ScanError(tx(`Data CT log ${domain} terlalu besar untuk dibaca utuh saat ini.`, `CT log data for ${domain} is too large to read in full right now.`));
      }
      const rows = JSON.parse(body) as { name_value?: string; common_name?: string }[];
      if (!Array.isArray(rows)) throw new ScanError(tx("Respons crt.sh tidak terbaca sebagai daftar sertifikat.", "The crt.sh response could not be read as a certificate list."));
      const sorted = parseCtEntries(rows, domain);
      return { names: sorted, totalFound: sorted.length };
    } catch (e) {
      if (e instanceof ScanError) throw e;
      lastError =
        e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError")
          ? tx("crt.sh tidak merespons dalam 40 detik (layanan CT log sedang lambat).", "crt.sh did not respond within 40 seconds (the CT log service is slow).")
          : tx("crt.sh tidak bisa dihubungi saat ini.", "crt.sh could not be reached right now.");
      break;
    }
  }
  throw new ScanError(lastError);
}

// Light surface check of one subdomain: one homepage GET via the
// same anti-SSRF safeFetch. The brief stack comes only from
// headers/initial HTML; no CVE claims here.
async function checkOneSubdomain(name: string, resolve: DnsResolver): Promise<SubdomainEntry> {
  const entry: SubdomainEntry = {
    name, checked: true, status: null, title: null, server: null, cdnWaf: [], stack: [], note: null,
  };
  try {
    const page = await safeFetch(new URL(`https://${name}/`), resolve, {
      maxBytes: 131_072,
      timeoutMs: 6_000,
      maxRedirects: 3,
    });
    entry.status = page.status;
    entry.server = page.headers.get("server");
    const headerFp = headerFingerprint(page);
    entry.cdnWaf = headerFp.cdnWaf.map((c) => c.name);
    const stack: string[] = [];
    const pushStack = (label: string) => {
      if (label && !stack.includes(label) && stack.length < 8) stack.push(label);
    };
    for (const c of headerFp.components) {
      if (c.kind !== "script") pushStack(c.version ? `${c.name} ${c.version}` : c.name);
    }
    if (page.status >= 400) {
      entry.note =
        page.status === 403
          ? tx("Menolak diambil (HTTP 403) — kemungkinan WAF/proteksi bot; stack belum terverifikasi.", "Refused to be fetched (HTTP 403) — likely a WAF/bot protection; stack unverified.")
          : page.status === 401
            ? tx("Meminta autentikasi (HTTP 401).", "Requires authentication (HTTP 401).")
            : tx(`Membalas HTTP ${page.status}.`, `Responded with HTTP ${page.status}.`);
      entry.stack = stack;
      return entry;
    }
    const html = page.body;
    entry.title =
      html.match(/<title[^>]*>([^<]{1,200})<\/title>/i)?.[1]
        ?.replace(/&amp;/g, "&").replace(/\s+/g, " ").trim() || null;
    const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1]
      ?? html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i)?.[1];
    if (generator) pushStack(generator.trim().slice(0, 60));
    if (/\/wp-content\/|\/wp-includes\//.test(html)) pushStack("WordPress");
    for (const marker of HTML_MARKERS) {
      if (marker.rx.test(html)) pushStack(marker.name);
    }
    const refRx = /<(?:script|link)\b[^>]*\b(?:src|href)=["']([^"']+)["']/gi;
    let refMatch: RegExpExecArray | null;
    let seen = 0;
    while ((refMatch = refRx.exec(html)) !== null && seen < 120 && stack.length < 8) {
      seen += 1;
      let path = "";
      try { path = new URL(refMatch[1]!, page.url).pathname.toLowerCase(); } catch { continue; }
      for (const lib of LIB_DEFS) {
        const m = libMatchesPath(lib, path);
        if (m) {
          pushStack(m.version ? `${lib.name} ${m.version}` : lib.name);
          break;
        }
      }
    }
    entry.stack = stack;
    return entry;
  } catch (e) {
    entry.note =
      e instanceof ScanError && e.localized.en.includes("could not be resolved")
        ? tx("Tidak resolve di DNS — subdomain mungkin sudah mati, sertifikatnya saja yang tercatat di CT log.", "Does not resolve in DNS — the subdomain may be dead, with only its certificate recorded in the CT log.")
        : e instanceof ScanError
          ? e.localized
          : tx("Tidak bisa dihubungi saat pemeriksaan ini.", "Could not be reached during this check.");
    return entry;
  }
}

export async function checkSubdomainSurface(
  names: string[],
  resolve: DnsResolver,
): Promise<SubdomainEntry[]> {
  const entries: SubdomainEntry[] = [];
  // Batches of 8 to stay polite to the domain owner's infrastructure.
  for (let start = 0; start < names.length; start += 8) {
    entries.push(...(await Promise.all(names.slice(start, start + 8).map((n) => checkOneSubdomain(n, resolve)))));
  }
  for (const entry of entries) {
    const interest = rankSubdomainInterest(entry);
    entry.interesting = interest.interesting;
    entry.interestReasons = interest.reasons;
  }
  // Interesting ones first, CT order preserved within each group.
  return entries.sort((a, b) => Number(b.interesting ?? false) - Number(a.interesting ?? false));
}
