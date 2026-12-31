// Mesin scan CELAH: ambil permukaan publik domain, fingerprint stack,
// cocokkan CVE. Tanpa brute force, tanpa payload, tanpa enumerasi direktori.


export type VersionConfidence = "kuat" | "sedang" | "tidak diketahui";

export interface Component {
  name: string;
  kind: "server" | "runtime" | "cms" | "plugin" | "theme" | "library" | "script" | "framework" | "build";
  version: string | null;
  versionConfidence: VersionConfidence;
  evidence: string;
  npmPackage: string | null;
  note: string | null;
  checkedCve: boolean;
  // Slug WordPress.org untuk plugin/theme; dipakai pencocokan advisory.
  slug?: string | null;
  // Keterangan end-of-life / status dukungan dari sumber advisory, bila ada.
  eol?: string | null;
}

export interface Finding {
  id: string;
  component: string;
  version: string;
  cveId: string;
  severityLabel: string | null;
  cvss: number | null;
  cvssVector: string | null;
  summary: string;
  fixedVersion: string | null;
  affectedRange: string | null;
  references: { type: string; url: string }[];
  kev: boolean;
  kevDateAdded: string | null;
  epss: number | null;
  epssPercentile: number | null;
  confidence: "terkonfirmasi" | "kemungkinan";
  evidence: string;
  // Sumber advisory yang menyebut temuan ini (OSV, GHSA, WPVulnerability,
  // NVD). Temuan yang sama dari beberapa sumber digabung, sumbernya
  // digabungkan, tidak diduplikat.
  sources: string[];
  // Alias advisory eksplisit (mis. GHSA-xxxx dari OSV), bila ada.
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
  dnssecNote: string | null;
}

export interface CookieInfo {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
}

export interface CorsInfo {
  checked: boolean;
  problem: boolean;
  allowOrigin: string | null;
  allowCredentials: boolean;
  note: string;
}

export interface MixedContentInfo {
  count: number;
  examples: string[];
}

export interface CdnWafInfo {
  name: string;
  evidence: string;
}

export interface SurfaceScore {
  score: number;
  label: string;
  items: {
    key: string;
    label: string;
    status: "baik" | "perhatian" | "buruk" | "tidak diketahui";
    detail: string;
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

// Mode pemilik terverifikasi: pemilik membuktikan kepemilikan domain
// (DNS TXT / file well-known / meta tag), lalu mengizinkan scan dalam
// dengan user agent jujur yang sama. Bukan bypass WAF, bukan menyamar:
// WAF pemilik sendiri yang memutihkan UA CELAH atas izin pemiliknya.
export interface OwnerVerifiedInfo {
  domain: string;
  method: "dns-txt" | "well-known" | "meta-tag";
  verifiedAt: string;
  expiresAt: string;
}

// Analisis bundle JS: CELAH tidak menjalankan headless browser,
// jadi halaman TIDAK dirender. Yang dilakukan adalah membaca
// bundle JS yang dirujuk halaman (banner/pola khas framework di kode
// minified + source map publik bila dirujuk) dengan user agent jujur
// yang sama. Metode ini dilabeli apa adanya di laporan.
export interface BundleAnalysisInfo {
  method: "analisis-bundle";
  bundlesChecked: number;
  inlineChecked: number;
  sourceMapsChecked: number;
}

// Render headless sungguhan (standalone, opsional CELAH_RENDER=1):
// Chromium sistem menjalankan JavaScript halaman utama dengan user
// agent jujur yang sama, semua request diintersep dan divalidasi
// anti-SSRF. Label "render-headless" hanya bila render benar-benar
// terjadi; gagal/timeout jatuh ke analisis bundle apa adanya.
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
  method: "render-headless" | "analisis-bundle";
  rendered: boolean;
  requests: number;
  blockedRequests: number;
  runtimeAssets: number;
  note: string | null;
}

// Permukaan subdomain dari Certificate Transparency log publik
// (crt.sh): hanya nama yang pernah muncul di sertifikat terbit, tanpa
// tebakan/enumerasi. Pemeriksaan ringan maks 20 teratas; CVE subdomain
// hanya dari scan penuh per subdomain, tidak diklaim di sini.
export interface SubdomainEntry {
  name: string;
  checked: boolean;
  status: number | null;
  title: string | null;
  server: string | null;
  cdnWaf: string[];
  stack: string[];
  note: string | null;
  // Ditandai menarik dari fakta publik saja: hidup, stack berversi,
  // atau judul publik admin/login. Bukan klaim kerentanan.
  interesting?: boolean;
  interestReasons?: string[];
}

// Permukaan file publik standar + referensi API yang dirujuk situs
// sendiri. Referensi API hanya dicatat keberadaan/metodenya dari
// HTML/bundle; endpoint-nya tidak dipanggil, tanpa payload, tanpa
// introspeksi GraphQL.
export interface ApiReference {
  kind: "rest" | "graphql" | "websocket";
  method: string | null;
  url: string;
  source: string;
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
  error: string | null;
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
  partialReason: string | null;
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
  verdict: "bahaya" | "kemungkinan" | "aman" | "belum";
  findings: Finding[];
  components: Component[];
  notes: string[];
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
  partialReason: string | null;
  dns: DnsInfo | null;
  cookies: CookieInfo[];
  cors: CorsInfo | null;
  mixedContent: MixedContentInfo | null;
  cdnWaf: CdnWafInfo[];
  bundleAnalysis: BundleAnalysisInfo | null;
  publicSurface?: PublicSurface | null;
  // URL manifest/service worker yang dirujuk halaman (internal tahap 2).
  manifestUrl?: string | null;
  serviceWorkerUrl?: string | null;
  render?: RenderInfo | null;
  components: Component[];
  assetChecks: AssetCheck[];
  wpEvidence: { version: string; source: string }[];
  notes: string[];
}

export interface AssetCheck {
  type: "js-banner" | "css-banner" | "wp-readme" | "wp-theme-css" | "wp-json" | "wp-core-readme" | "wp-feed" | "js-bundle";
  url: string;
  componentName: string;
}

export class ScanError extends Error {}

const UA = "CELAH/0.1 (+https://github.com/faudzanulhakim/celah-coys)";
// User agent persis yang dikirim semua fetch CELAH, ditampilkan apa
// adanya di panduan whitelist WAF mode pemilik. Tidak pernah diganti
// menyamar browser, termasuk pada scan dalam pemilik terverifikasi.
export const CELAH_USER_AGENT = UA;
const VERSION_RX = /\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?/;

// ---------- Validasi target (anti-SSRF) ----------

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
  // 198.18.0.0/15 adalah rentang benchmarking, bukan publik: ditolak.
  // Pengecualian hanya bila operator menyalakan
  // CELAH_ALLOW_PROXY_PLACEHOLDER=1 di lingkungan yang DNS-nya memang
  // memberi placeholder proxy egress (bukan untuk deploy publik biasa).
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
  if (!raw) throw new ScanError("Isi domain atau URL dulu.");
  const withScheme = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    throw new ScanError(`"${raw}" bukan domain atau URL yang valid.`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ScanError("Hanya http dan https yang bisa di-scan.");
  }
  if (url.username || url.password) {
    throw new ScanError("URL dengan kredensial tidak diterima.");
  }
  const host = url.hostname.toLowerCase();
  if (!host) throw new ScanError("Domain tidak terbaca dari input itu.");
  const blockedSuffix = [".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".intranet"];
  if (host === "localhost" || blockedSuffix.some((s) => host.endsWith(s))) {
    throw new ScanError(`${host} adalah target non-publik, ditolak. CELAH hanya men-scan domain publik.`);
  }
  const isIpLiteral = ipv4Parts(host) !== null || host.includes(":");
  if (isIpLiteral) {
    if (isPrivateIp(host, false)) {
      throw new ScanError(`${host} adalah alamat non-publik, ditolak. CELAH hanya men-scan domain publik.`);
    }
  } else if (!host.includes(".")) {
    throw new ScanError(`${host} bukan domain publik (tidak ada titik).`);
  }
  url.hash = "";
  return url;
}

export type DnsResolver = (hostname: string) => Promise<string[]>;

// Guard request render headless: validasi yang sama persis dengan
// safeFetch (skema http/https, host non-publik ditolak, DNS harus
// mengarah ke alamat publik). Dipakai intersep CDP per request.
export async function assertPublicRenderUrl(url: URL, resolve: DnsResolver): Promise<void> {
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new ScanError("Skema non-http ditolak.");
  }
  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal") ||
      host.endsWith(".lan") || host.endsWith(".home") || host.endsWith(".corp") || host.endsWith(".intranet")) {
    throw new ScanError("Target non-publik ditolak.");
  }
  if ((ipv4Parts(host) !== null || host.includes(":")) && isPrivateIp(host, false)) {
    throw new ScanError("Alamat non-publik ditolak.");
  }
  if (!host.includes(".") && ipv4Parts(host) === null && !host.includes(":")) {
    throw new ScanError("Host bukan domain publik.");
  }
  await assertPublicHost(url, resolve);
}

async function assertPublicHost(url: URL, resolve: DnsResolver): Promise<void> {
  const host = url.hostname.toLowerCase();
  if (ipv4Parts(host) !== null || host.includes(":")) return; // sudah dicek parseTarget / redirect
  let addresses: string[];
  try {
    addresses = await resolve(host);
  } catch {
    throw new ScanError(`Domain ${host} tidak bisa di-resolve. Periksa ejaannya.`);
  }
  if (addresses.length === 0) {
    throw new ScanError(`Domain ${host} tidak bisa di-resolve. Periksa ejaannya.`);
  }
  if (addresses.some((a) => isPrivateIp(a, true))) {
    throw new ScanError(`${host} mengarah ke alamat non-publik, ditolak demi keamanan.`);
  }
}

// ---------- Fetch aman ----------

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
  opts: { maxBytes: number; timeoutMs: number; maxRedirects?: number; headers?: Record<string, string> },
): Promise<FetchResult> {
  let url = startUrl;
  const redirectChain: { url: string; status: number }[] = [];
  const setCookies: string[] = [];
  const maxRedirects = opts.maxRedirects ?? 5;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new ScanError("Redirect ke skema non-http ditolak.");
    }
    const host = url.hostname.toLowerCase();
    if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
      throw new ScanError("Redirect ke target non-publik ditolak.");
    }
    if ((ipv4Parts(host) !== null || host.includes(":")) && isPrivateIp(host, false)) {
      throw new ScanError("Redirect ke alamat non-publik ditolak.");
    }
    await assertPublicHost(url, resolve);
    let res: Response;
    try {
      res = await fetch(url.toString(), {
        redirect: "manual",
        headers: { "user-agent": UA, accept: "text/html,application/xhtml+xml,text/css,text/javascript,application/json,*/*;q=0.5", ...(opts.headers ?? {}) },
        signal: AbortSignal.timeout(opts.timeoutMs),
      });
    } catch (e) {
      if (e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError")) {
        throw new ScanError(`${url.hostname} tidak merespons dalam ${Math.round(opts.timeoutMs / 1000)} detik (timeout).`);
      }
      throw new ScanError(`${url.hostname} tidak bisa dihubungi. Domain mungkin tidak aktif atau menolak koneksi.`);
    }
    // Deteksi rebinding: resolusi ulang setelah fetch; bila alamat berubah
    // ke non-publik, respons dibuang. Pinning koneksi tidak tersedia lewat
    // fetch runtime ini, jadi ini mitigasi deteksi, bukan pencegahan penuh.
    await assertPublicHost(url, resolve);
    redirectChain.push({ url: url.toString(), status: res.status });
    setCookies.push(...setCookiesOf(res.headers));
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      if (!location) {
        const { body, bytes, truncated } = await readCapped(res, opts.maxBytes);
        return { url: url.toString(), status: res.status, headers: res.headers, body, bytes, truncated, redirectChain, setCookies };
      }
      if (hop === maxRedirects) throw new ScanError("Terlalu banyak redirect dari target.");
      url = new URL(location, url);
      continue;
    }
    const { body, bytes, truncated } = await readCapped(res, opts.maxBytes);
    return { url: url.toString(), status: res.status, headers: res.headers, body, bytes, truncated, redirectChain, setCookies };
  }
  throw new ScanError("Terlalu banyak redirect dari target.");
}

// ---------- Permukaan file publik + referensi API ----------
// Parser murni (tanpa jaringan): robots.txt, manifest, referensi API
// yang dirujuk HTML/bundle sendiri. Referensi API hanya dicatat;
// endpoint tidak dipanggil, tanpa payload/introspeksi.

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
      try { sitemaps.push(new URL(value, baseUrl).toString()); } catch { /* abaikan */ }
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
    // Query dibuang: bisa memuat token; yang dicatat hanya host+path.
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return null;
  }
}

// Referensi API dari teks yang dirujuk situs sendiri (HTML/bundle).
// Metode hanya dari pola panggilan yang terbaca (fetch/axios/XHR);
// sisanya null. GraphQL dicatat keberadaannya, tidak diintrospeksi.
export function extractApiReferences(text: string, baseUrl: string, source: string): ApiReference[] {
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
  // axios.get/post/...("...") dan $.ajax({url:..., type:...})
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
  // Atribut/konfigurasi yang menunjuk endpoint API/GraphQL situs sendiri.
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

// Peringkat subdomain menarik dari fakta publik saja.
export function rankSubdomainInterest(entry: SubdomainEntry): { interesting: boolean; reasons: string[] } {
  const reasons: string[] = [];
  if (entry.checked && entry.status !== null && entry.status < 400) reasons.push(`hidup (HTTP ${entry.status})`);
  if (entry.stack.some((x) => /\d+\.\d+/.test(x))) reasons.push("stack berversi terbaca");
  if (entry.title && /\b(admin|login|sign in|dashboard|portal|wp-admin)\b/i.test(entry.title)) {
    reasons.push("judul publik admin/login");
  }
  if (/^(admin|login|auth|portal|dashboard|api|dev|staging|test|beta)\./i.test(entry.name)) {
    reasons.push("nama subdomain sensitif tercatat di CT log");
  }
  return { interesting: reasons.length > 0, reasons };
}

// ---------- Fingerprint tahap 1: halaman utama ----------

// Katalog deteksi framework/library dari nama file & path aset.
// Aturan anti-false-positive: token harus muncul sebagai segmen path atau
// nama file yang khas (bukan substring bebas); token pendek/generik
// (vue, react, d3, three, ...) wajib di nama file atau pola berversi
// token@versi / /token/versi/. Versi hanya dari pola berversi itu,
// query ?ver=, atau banner file (tahap 2). Urutan: yang spesifik dulu
// (jquery-ui sebelum jquery, vue-router sebelum vue, dst).
interface LibDef {
  name: string;
  npm: string | null;
  kind: "library" | "framework";
  tokens: string[];
  bannerRx?: RegExp;
  strictFile?: boolean; // token wajib di nama file / pola berversi
  cssOk?: boolean; // boleh cocok dari <link> CSS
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
  // Library JS populer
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
  // Library modern + UI kit (token khas, bukan substring vendor polos)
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

// Versi dari pola berversi di path: token@1.2.3, /token/1.2.3/, token-1.2.3.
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

const NO_CVE_NOTE = (name: string) => `Sumber advisory CVE ${name} belum tersedia di CELAH; belum terverifikasi, bukan aman.`;
const NO_VERSION_NOTE = "Versi tidak terekspos dari permukaan publik; CVE tidak diklaim.";

function upsertComponent(list: Component[], comp: Component): void {
  const existing = list.find((c) => c.name === comp.name && c.kind === comp.kind);
  if (!existing) {
    list.push(comp);
    return;
  }
  // Bukti terkuat menang: keyakinan versi, lalu ada/tidaknya versi.
  const rank = (c: Component) =>
    (c.versionConfidence === "kuat" ? 4 : c.versionConfidence === "sedang" ? 2 : 0) + (c.version ? 1 : 0);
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

// Marker khas di HTML: atribut/global yang hanya ditulis framework itu.
// Substring pendek/nama vendor polos tidak dipakai; semua pola di bawah
// adalah string khas yang panjang.
const HTML_MARKERS: {
  rx: RegExp; name: string; kind: Component["kind"]; npm: string | null;
  evidence: string; versionGroup?: boolean;
}[] = [
  { rx: /ng-version=["'](\d+\.\d+\.\d+)["']/, name: "Angular", kind: "framework", npm: "@angular/core", evidence: "Atribut ng-version pada elemen root Angular", versionGroup: true },
  { rx: /_nghost-[a-z0-9-]+/, name: "Angular", kind: "framework", npm: "@angular/core", evidence: "Atribut _nghost- khas Angular di DOM" },
  { rx: /\bng-app=/, name: "AngularJS", kind: "framework", npm: "angular", evidence: "Atribut ng-app khas AngularJS" },
  { rx: /data-reactroot|data-reactid=/, name: "React", kind: "framework", npm: "react", evidence: "Atribut data-reactroot/data-reactid khas React" },
  { rx: /data-v-app/, name: "Vue", kind: "framework", npm: "vue", evidence: "Atribut data-v-app khas mount Vue 3" },
  { rx: /window\.__NUXT__|__NUXT__\s*=|data-n-head/, name: "Nuxt", kind: "framework", npm: "nuxt", evidence: "Global __NUXT__/data-n-head khas Nuxt" },
  { rx: /__NEXT_DATA__|self\.__next_f/, name: "Next.js", kind: "framework", npm: "next", evidence: "Global __NEXT_DATA__/__next_f khas Next.js" },
  { rx: /data-sveltekit/, name: "SvelteKit", kind: "framework", npm: "@sveltejs/kit", evidence: "Atribut data-sveltekit khas SvelteKit" },
  { rx: /data-svelte-h/, name: "Svelte", kind: "framework", npm: "svelte", evidence: "Atribut data-svelte-h khas Svelte" },
  { rx: /<astro-island|data-astro-cid/, name: "Astro", kind: "framework", npm: "astro", evidence: "Elemen <astro-island>/data-astro-cid khas Astro" },
  { rx: /id=["']___gatsby["']/, name: "Gatsby", kind: "framework", npm: "gatsby", evidence: "Elemen #___gatsby khas Gatsby" },
  { rx: /__remixContext|__remixManifest/, name: "Remix", kind: "framework", npm: "@remix-run/react", evidence: "Global __remixContext khas Remix" },
  { rx: /class=["'][^"']*\bember-(view|application)\b/, name: "Ember", kind: "framework", npm: "ember-source", evidence: "Class ember-view/ember-application khas Ember" },
  { rx: /\bx-data=/, name: "Alpine.js", kind: "framework", npm: "alpinejs", evidence: "Atribut x-data khas Alpine.js" },
  { rx: /\bhx-(get|post|put|patch|delete|trigger)=/, name: "HTMX", kind: "framework", npm: "htmx.org", evidence: "Atribut hx-* khas HTMX" },
  { rx: /q:version=["'](\d+\.\d+\.\d+)["']/, name: "Qwik", kind: "framework", npm: "@builder.io/qwik", evidence: "Atribut q:version pada container Qwik", versionGroup: true },
  { rx: /q:container/, name: "Qwik", kind: "framework", npm: "@builder.io/qwik", evidence: "Atribut q:container khas Qwik" },
  { rx: /_\$HY\s*=/, name: "Solid", kind: "framework", npm: "solid-js", evidence: "Global _$HY khas hidrasi Solid" },
  { rx: /__REDUX_DEVTOOLS/, name: "Redux", kind: "library", npm: "redux", evidence: "Global __REDUX_DEVTOOLS khas Redux" },
  { rx: /--tw-(translate|rotate|scale|shadow|ring|backdrop)-/, name: "Tailwind CSS", kind: "library", npm: "tailwindcss", evidence: "Variabel CSS --tw-* khas output Tailwind CSS" },
  { rx: /class=["'][^"']*\bfa-(solid|regular|brands)\s+fa-/, name: "Font Awesome", kind: "library", npm: "@fortawesome/fontawesome-free", evidence: "Class ikon fa-solid/fa-brands khas Font Awesome" },
  { rx: /webpackChunk|__webpack_require__|webpackJsonp/, name: "Webpack", kind: "build", npm: null, evidence: "Global webpackChunk/__webpack_require__ khas bundle Webpack" },
  { rx: /parcelRequire/, name: "Parcel", kind: "build", npm: null, evidence: "Global parcelRequire khas bundle Parcel" },
  { rx: /\/@vite\/client/, name: "Vite", kind: "build", npm: null, evidence: "Client HMR /@vite/client khas Vite" },
  { rx: /drupalSettings|data-drupal-selector/, name: "Drupal", kind: "cms", npm: null, evidence: "drupalSettings/data-drupal-selector khas Drupal" },
  { rx: /[?&]option=com_[a-z]+/, name: "Joomla", kind: "cms", npm: null, evidence: "Parameter option=com_* khas Joomla" },
  { rx: /Mage\.Cookies|Magento_[A-Za-z]+/, name: "Magento", kind: "cms", npm: null, evidence: "Global Mage.Cookies/modul Magento_* khas Magento" },
  { rx: /Shopify\.theme|myshopify\.com/, name: "Shopify", kind: "cms", npm: null, evidence: "Global Shopify.theme/domain myshopify.com khas Shopify" },
  { rx: /name=["']csrfmiddlewaretoken["']/, name: "Django", kind: "framework", npm: null, evidence: "Field csrfmiddlewaretoken khas Django" },
  { rx: /name=["']csrf-param["']\s+content=["']authenticity_token["']/, name: "Ruby on Rails", kind: "framework", npm: null, evidence: "Meta csrf-param authenticity_token khas Ruby on Rails" },
  { rx: /name=["']__VIEWSTATE["']/, name: "ASP.NET", kind: "framework", npm: null, evidence: "Field __VIEWSTATE khas ASP.NET Web Forms" },
  { rx: /class=["'][^"']*\bsf-toolbar\b|\/_wdt\//, name: "Symfony", kind: "framework", npm: null, evidence: "Toolbar profiler sf-toolbar/_wdt khas Symfony" },
  { rx: /YII_CSRF_TOKEN|\/yii\.js(\?|["'])/, name: "Yii", kind: "framework", npm: null, evidence: "Token YII_CSRF_TOKEN/aset yii.js khas Yii" },
  { rx: /id=["']__docusaurus["']/, name: "Docusaurus", kind: "framework", npm: "@docusaurus/core", evidence: "Elemen #__docusaurus khas Docusaurus" },
  { rx: /data-wf-page=|data-wf-site=/, name: "Webflow", kind: "cms", npm: null, evidence: "Atribut data-wf-page/data-wf-site khas Webflow" },
  { rx: /static\.parastorage\.com|_wixCssStates|wix-warmup-data/, name: "Wix", kind: "cms", npm: null, evidence: "Aset static.parastorage.com/global Wix khas Wix" },
  { rx: /static1\.squarespace\.com|Static\.SQUARESPACE_CONTEXT/, name: "Squarespace", kind: "cms", npm: null, evidence: "Aset static1.squarespace.com/SQUARESPACE_CONTEXT khas Squarespace" },
  { rx: /framerusercontent\.com|data-framer-name=/, name: "Framer", kind: "cms", npm: null, evidence: "Aset framerusercontent.com/data-framer-name khas Framer" },
  { rx: /wire:id=|livewire\.js|wire:snapshot/, name: "Laravel Livewire", kind: "framework", npm: null, evidence: "Atribut wire:id/wire:snapshot khas Laravel Livewire" },
  { rx: /data-page=["']\{&quot;component&quot;/, name: "Inertia.js", kind: "framework", npm: "@inertiajs/core", evidence: "Atribut data-page JSON component khas Inertia.js" },
  { rx: /data-phx-main|phx-click=/, name: "Phoenix LiveView", kind: "framework", npm: null, evidence: "Atribut data-phx-main/phx-click khas Phoenix LiveView" },
  { rx: /_blazor\/|blazor\.webassembly\.js|blazor\.server\.js/, name: "Blazor", kind: "framework", npm: null, evidence: "Aset _blazor/blazor.*.js khas Blazor" },
  { rx: /VAADIN\/|vaadin-[a-z-]+/, name: "Vaadin", kind: "framework", npm: null, evidence: "Aset VAADIN/komponen vaadin-* khas Vaadin" },
  { rx: /\/typo3conf\/|typo3temp\//, name: "TYPO3", kind: "cms", npm: null, evidence: "Path typo3conf/typo3temp khas TYPO3" },
  { rx: /\/umbraco\/|umbraco\.cms/i, name: "Umbraco", kind: "cms", npm: null, evidence: "Path /umbraco/ khas Umbraco" },
  { rx: /\/etc\.clientlibs\/|cq\.designer/i, name: "Adobe Experience Manager", kind: "cms", npm: null, evidence: "Path /etc.clientlibs/ khas Adobe Experience Manager" },
  { rx: /__NEXT_DATA__[^<]*"preview":true|contentful\.com\/spaces\//, name: "Contentful", kind: "cms", npm: null, evidence: "Referensi Contentful spaces API khas Contentful" },
  { rx: /cdn\.sanity\.io\/(images|files)\//, name: "Sanity", kind: "cms", npm: null, evidence: "Aset cdn.sanity.io khas Sanity" },
  { rx: /id=["']app["'][^>]*data-server-rendered|__INITIAL_STATE__/, name: "Vue SSR", kind: "framework", npm: "vue", evidence: "data-server-rendered/__INITIAL_STATE__ khas Vue SSR" },
  { rx: /data-turbo-track|Turbo\.session/, name: "Hotwire Turbo", kind: "framework", npm: "@hotwired/turbo", evidence: "Atribut data-turbo-track khas Hotwire Turbo" },
  { rx: /data-controller=["'][a-z-]+["'][^>]*data-action=/, name: "Stimulus", kind: "framework", npm: "@hotwired/stimulus", evidence: "Pasangan data-controller+data-action khas Stimulus" },
];


// Layanan pihak ketiga terekspos: analytics, payment, chat, font,
// captcha, peta, video, search, auth, realtime. Pola wajib khas
// (host+path loader atau global unik), bukan nama vendor polos.
// Versi tidak diklaim untuk layanan; statusnya belum terverifikasi.
export interface ServiceDef { name: string; category: string; rx: RegExp; evidence: string }
export const SERVICE_DEFS: ServiceDef[] = [
  { name: "Google Tag Manager", category: "analytics", rx: /googletagmanager\.com\/gtm\.js\?id=GTM-/i, evidence: "Loader googletagmanager.com/gtm.js?id=GTM-*" },
  { name: "Google Analytics", category: "analytics", rx: /googletagmanager\.com\/gtag\/js\?id=G-|google-analytics\.com\/(analytics|ga)\.js/i, evidence: "Loader gtag/js?id=G-* atau google-analytics.com/analytics.js" },
  { name: "Meta Pixel", category: "analytics", rx: /connect\.facebook\.net\/[a-z_]+\/fbevents\.js|fbq\(\s*['"]init['"]/i, evidence: "Loader connect.facebook.net/fbevents.js / fbq('init')" },
  { name: "TikTok Pixel", category: "analytics", rx: /analytics\.tiktok\.com\/i18n\/pixel|ttq\.load\(/i, evidence: "Loader analytics.tiktok.com/i18n/pixel" },
  { name: "Hotjar", category: "analytics", rx: /static\.hotjar\.com\/c\/hotjar-|hjBootstrap/i, evidence: "Loader static.hotjar.com/c/hotjar-*" },
  { name: "Microsoft Clarity", category: "analytics", rx: /clarity\.ms\/tag\//i, evidence: "Loader clarity.ms/tag/*" },
  { name: "Mixpanel", category: "analytics", rx: /cdn\.mxpnl\.com\/libs\/mixpanel|mixpanel\.init\(/i, evidence: "Loader cdn.mxpnl.com/libs/mixpanel" },
  { name: "Segment", category: "analytics", rx: /cdn\.segment\.com\/analytics\.js|analytics\.load\(["'][A-Za-z0-9]{10,}["']\)/i, evidence: "Loader cdn.segment.com/analytics.js" },
  { name: "Amplitude", category: "analytics", rx: /cdn\.amplitude\.com\/(libs|script)\/|amplitude\.getInstance\(/i, evidence: "Loader cdn.amplitude.com" },
  { name: "Plausible Analytics", category: "analytics", rx: /plausible\.io\/js\/(script|plausible)/i, evidence: "Loader plausible.io/js/script" },
  { name: "Matomo", category: "analytics", rx: /matomo\.js|_paq\.push\(\[["']trackPageView/i, evidence: "Loader matomo.js/_paq trackPageView" },
  { name: "Sentry", category: "monitoring", rx: /browser\.sentry-cdn\.com\/|Sentry\.init\(\{[^}]*dsn/i, evidence: "Loader browser.sentry-cdn.com / Sentry.init dsn" },
  { name: "Bugsnag", category: "monitoring", rx: /d2wy8f7a9ursnm\.cloudfront\.net\/|Bugsnag\.start\(/i, evidence: "Loader Bugsnag cloudfront / Bugsnag.start" },
  { name: "LogRocket", category: "monitoring", rx: /cdn\.logrocket\.io\/LogRocket|LogRocket\.init\(/i, evidence: "Loader cdn.logrocket.io/LogRocket" },
  { name: "FullStory", category: "analytics", rx: /edge\.fullstory\.com\/s\/fs\.js|_fs_host/i, evidence: "Loader edge.fullstory.com/s/fs.js" },
  { name: "Intercom", category: "chat", rx: /widget\.intercom\.io\/widget\/|Intercom\(\s*['"]boot['"]/i, evidence: "Loader widget.intercom.io/widget/*" },
  { name: "Crisp", category: "chat", rx: /client\.crisp\.chat\/l\.js|\$crisp\.push/i, evidence: "Loader client.crisp.chat/l.js" },
  { name: "Drift", category: "chat", rx: /js\.driftt\.com\/include\//i, evidence: "Loader js.driftt.com/include/*" },
  { name: "Zendesk Chat", category: "chat", rx: /static\.zdassets\.com\/ekr\/snippet|zE\(\s*['"]webWidget['"]/i, evidence: "Loader static.zdassets.com/ekr/snippet" },
  { name: "Tawk.to", category: "chat", rx: /embed\.tawk\.to\//i, evidence: "Loader embed.tawk.to/*" },
  { name: "HubSpot", category: "marketing", rx: /js\.hs-scripts\.com\/|js\.hsforms\.net\//i, evidence: "Loader js.hs-scripts.com/js.hsforms.net" },
  { name: "Stripe", category: "payment", rx: /js\.stripe\.com\/v3|Stripe\(\s*['"]pk_(live|test)_/i, evidence: "Loader js.stripe.com/v3" },
  { name: "PayPal Checkout", category: "payment", rx: /paypal\.com\/sdk\/js\?client-id=/i, evidence: "Loader paypal.com/sdk/js?client-id=*" },
  { name: "Midtrans Snap", category: "payment", rx: /app\.(sandbox\.)?midtrans\.com\/snap\/snap\.js|snap\.pay\(/i, evidence: "Loader app.midtrans.com/snap/snap.js" },
  { name: "Xendit", category: "payment", rx: /js\.xendit\.co\/|checkout\.xendit\.co\//i, evidence: "Loader js.xendit.co/checkout.xendit.co" },
  { name: "DOKU Checkout", category: "payment", rx: /jokul\.doku\.com\/jokul-checkout-js|checkout\.doku\.com\//i, evidence: "Loader jokul.doku.com/checkout.doku.com" },
  { name: "reCAPTCHA", category: "captcha", rx: /google\.com\/recaptcha\/api\.js|grecaptcha\.render\(/i, evidence: "Loader google.com/recaptcha/api.js" },
  { name: "hCaptcha", category: "captcha", rx: /js\.hcaptcha\.com\/1\/api\.js|hcaptcha\.render\(/i, evidence: "Loader js.hcaptcha.com/1/api.js" },
  { name: "Cloudflare Turnstile", category: "captcha", rx: /challenges\.cloudflare\.com\/turnstile\/v0\/api\.js|cf-turnstile/i, evidence: "Loader challenges.cloudflare.com/turnstile" },
  { name: "Google Fonts", category: "font", rx: /fonts\.googleapis\.com\/css2?\?family=/i, evidence: "Stylesheet fonts.googleapis.com/css?family=*" },
  { name: "Adobe Fonts", category: "font", rx: /use\.typekit\.net\/[a-z0-9]+\.css/i, evidence: "Stylesheet use.typekit.net/*.css" },
  { name: "Fontshare", category: "font", rx: /api\.fontshare\.com\/v2\/css\?f=/i, evidence: "Stylesheet api.fontshare.com/v2/css" },
  { name: "jsDelivr CDN", category: "cdn-aset", rx: /cdn\.jsdelivr\.net\/(npm|gh)\//i, evidence: "Aset dari cdn.jsdelivr.net/npm|gh" },
  { name: "unpkg CDN", category: "cdn-aset", rx: /unpkg\.com\/[a-z@][^\s"']*@\d/i, evidence: "Aset berversi dari unpkg.com" },
  { name: "cdnjs", category: "cdn-aset", rx: /cdnjs\.cloudflare\.com\/ajax\/libs\//i, evidence: "Aset dari cdnjs.cloudflare.com/ajax/libs" },
  { name: "Google Maps", category: "peta", rx: /maps\.googleapis\.com\/maps\/api\/js|maps\.google\.com\/maps\?/i, evidence: "Loader maps.googleapis.com/maps/api/js" },
  { name: "Mapbox", category: "peta", rx: /api\.mapbox\.com\/mapbox-gl-js\/|mapboxgl\.accessToken/i, evidence: "Loader api.mapbox.com/mapbox-gl-js" },
  { name: "YouTube Embed", category: "video", rx: /youtube(-nocookie)?\.com\/embed\//i, evidence: "Iframe youtube.com/embed/*" },
  { name: "Vimeo Embed", category: "video", rx: /player\.vimeo\.com\/video\//i, evidence: "Iframe player.vimeo.com/video/*" },
  { name: "Disqus", category: "komentar", rx: /[a-z0-9-]+\.disqus\.com\/embed\.js|disqus_config/i, evidence: "Loader *.disqus.com/embed.js" },
  { name: "Algolia", category: "search", rx: /algolianet\.com|algoliasearch\(/i, evidence: "Endpoint algolianet.com/algoliasearch()" },
  { name: "Firebase", category: "backend", rx: /firebasejs\/|firebaseapp\.com|initializeApp\(\{[^}]*apiKey/i, evidence: "SDK firebasejs/firebaseapp.com" },
  { name: "Supabase", category: "backend", rx: /[a-z0-9]+\.supabase\.co\/(rest|auth|storage)\/v1\//i, evidence: "Endpoint *.supabase.co/rest|auth|storage/v1" },
  { name: "Auth0", category: "auth", rx: /cdn\.auth0\.com\/js\/auth0|auth0\.WebAuth\(/i, evidence: "Loader cdn.auth0.com/js/auth0" },
  { name: "Clerk", category: "auth", rx: /clerk\.[a-z0-9.-]+\/npm\/@clerk|data-clerk-/i, evidence: "Loader Clerk/data-clerk-*" },
  { name: "OneSignal", category: "push", rx: /cdn\.onesignal\.com\/sdks\/|OneSignal\.init\(/i, evidence: "Loader cdn.onesignal.com/sdks" },
  { name: "Pusher", category: "realtime", rx: /js\.pusher\.com\/\d+\.\d+\/pusher|new Pusher\(/i, evidence: "Loader js.pusher.com/*/pusher" },
  { name: "Ably", category: "realtime", rx: /cdn\.ably\.com\/lib\/ably|new Ably\.Realtime\(/i, evidence: "Loader cdn.ably.com/lib/ably" },
  { name: "Cloudinary", category: "media", rx: /res\.cloudinary\.com\/[a-z0-9_-]+\/(image|video)\/upload\//i, evidence: "Aset res.cloudinary.com/*/image/upload" },
  { name: "imgix", category: "media", rx: /[a-z0-9-]+\.imgix\.net\/[^\s"']+\?[^\s"']*(auto=|w=|fit=)/i, evidence: "Aset *.imgix.net dengan parameter transformasi" },
];

// Deteksi murni layanan pihak ketiga dari HTML + URL aset (tanpa jaringan).
export function detectServices(html: string, assetUrls: string[] = []): Component[] {
  const haystack = `${html}\n${assetUrls.join("\n")}`;
  const out: Component[] = [];
  for (const def of SERVICE_DEFS) {
    if (!def.rx.test(haystack)) continue;
    out.push({
      name: def.name,
      kind: "script",
      version: null,
      versionConfidence: "tidak diketahui",
      evidence: `${def.evidence} (kategori ${def.category})`,
      npmPackage: null,
      note: "Layanan pihak ketiga terekspos; versi layanan tidak diumumkan, CVE tidak diklaim.",
      checkedCve: false,
    });
  }
  return out;
}

// Versi dari query string aset: ?ver= / ?version= pola x.y(.z(.w)) dan
// ?v= hanya x.y.z penuh (v pendek terlalu sering cache-buster biasa).
// Hanya dipakai bila token asetnya khas (plugin/theme/library terdeteksi),
// keyakinannya tetap sedang sampai dikuatkan banner/readme.
export function versionFromQuery(url: URL): string | null {
  for (const key of ["ver", "version"]) {
    const v = url.searchParams.get(key);
    if (v && /^\d+\.\d+(\.\d+){0,2}$/.test(v)) return v;
  }
  const v = url.searchParams.get("v");
  if (v && /^\d+\.\d+\.\d+$/.test(v)) return v;
  return null;
}

// Domain registrable heuristik (label kedua go/co/ac/or/sch/mil/net/
// com/org/gov/edu + ccTLD 2 huruf = 3 label). Dipakai permukaan DNS/
// email dan query CT log subdomain.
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

// ---------- Analisis bundle JS (pengganti jujur render SPA) ----------
// CELAH tidak punya headless browser: halaman tidak
// dirender dan CELAH tidak mengklaim render. Bundle JS yang dirujuk
// halaman dibaca apa adanya (user agent jujur, safeFetch anti-SSRF,
// batas jumlah/ukuran) dan dicari pola khas framework/library yang
// hanya ditulis kode itu sendiri: banner lisensi, pasangan
// rendererPackageName+version React, pasangan ng-version Angular,
// global __VUE__, string error khas, dst. Substring nama vendor polos
// tidak dipakai. Versi hanya dari pola yang mengikat versi ke
// library-nya; library terdeteksi tanpa versi = belum terverifikasi.
// Source map publik yang dirujuk bundle dibaca daftar paket
// node_modules-nya: itu bukti library ada di bundle, bukan bukti
// versi, jadi labelnya tetap belum terverifikasi.
interface BundleRule {
  name: string;
  kind: Component["kind"];
  npm: string | null;
  marker: RegExp;
  version?: RegExp;
  // Cari version generik dalam jendela karakter setelah marker.
  versionNear?: number;
  versionConfidence?: VersionConfidence;
  transform?: (v: string) => string;
  evidence: string;
}

const BUNDLE_RULES: BundleRule[] = [
  {
    name: "React", kind: "framework", npm: "react",
    marker: /rendererPackageName\s*:\s*["']react-dom["']|react(?:-dom)?\.production(?:\.min)?\.js|Symbol\.for\(["']react\.(?:transitional\.)?element["']\)/,
    version: /version\s*:\s*["'](\d+\.\d+\.\d+)["']\s*,\s*rendererPackageName\s*:\s*["']react-dom["']|rendererPackageName\s*:\s*["']react-dom["'][^}]{0,120}?reconcilerVersion\s*:\s*["'](\d+\.\d+\.\d+)["']/,
    evidence: "pola rendererPackageName \"react-dom\" khas ReactDOM di bundle",
  },
  {
    name: "Angular", kind: "framework", npm: "@angular/core",
    marker: /ɵɵdefineComponent|ɵɵdefineInjectable|ɵɵdefineDirective/,
    version: /ng-version[`"']\s*,\s*[`"'](\d+\.\d+\.\d+)(?:\+[^`"']*)?[`"']/,
    evidence: "instruksi Ivy ɵɵdefineComponent khas Angular di bundle",
  },
  {
    name: "Vue", kind: "framework", npm: "vue",
    marker: /__VUE__\s*=\s*(?:!0|true)|createSSRApp/,
    version: /\bvue v(\d+\.\d+\.\d+)\b/,
    evidence: "global __VUE__/createSSRApp khas runtime Vue di bundle",
  },
  {
    name: "Nuxt", kind: "framework", npm: "nuxt",
    marker: /__nuxt_app_ctx__|__NUXT__\s*=/,
    evidence: "global __nuxt_app_ctx__ khas Nuxt di bundle",
  },
  {
    name: "Next.js", kind: "framework", npm: "next",
    marker: /__NEXT_DATA__|self\.__next_f/,
    evidence: "global __NEXT_DATA__/__next_f khas Next.js di bundle",
  },
  {
    name: "SvelteKit", kind: "framework", npm: "@sveltejs/kit",
    marker: /__sveltekit/,
    evidence: "global __sveltekit khas SvelteKit di bundle",
  },
  {
    name: "Svelte", kind: "framework", npm: "svelte",
    marker: /svelte\.dev\/e\/|data-svelte-h/,
    evidence: "URL error svelte.dev/e/ khas runtime Svelte di bundle",
  },
  {
    name: "Alpine.js", kind: "framework", npm: "alpinejs",
    marker: /Alpine Expression Error/,
    version: /version\s*:\s*["'](\d+\.\d+\.\d+)["']\s*,\s*flushAndStopDeferringMutations/,
    evidence: "string \"Alpine Expression Error\" khas Alpine.js di bundle",
  },
  {
    name: "HTMX", kind: "framework", npm: "htmx.org",
    marker: /allowNestedOobSwaps/,
    versionNear: 240,
    evidence: "konfigurasi allowNestedOobSwaps khas HTMX di bundle",
  },
  {
    name: "Solid", kind: "framework", npm: "solid-js",
    marker: /_\$HY\s*=/,
    evidence: "global _$HY khas hidrasi Solid di bundle",
  },
  {
    name: "Lit", kind: "framework", npm: "lit",
    marker: /_\$litType\$|lit-html/,
    evidence: "penanda _$litType$/lit-html khas Lit di bundle",
  },
  {
    name: "jQuery", kind: "library", npm: "jquery",
    marker: /jQuery (?:JavaScript Library )?v\d+\.\d+\.\d+/,
    version: /jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)/,
    evidence: "banner lisensi jQuery di bundle",
  },
  {
    name: "Lodash", kind: "library", npm: "lodash",
    marker: /Unsupported core-js use\. Try https:\/\/npms\.io|Lodash <https:\/\/lodash\.com\/>/,
    evidence: "string internal khas Lodash di bundle",
  },
  {
    name: "Axios", kind: "library", npm: "axios",
    marker: /isAxiosError|ERR_BAD_REQUEST/,
    evidence: "penanda isAxiosError/ERR_BAD_REQUEST khas Axios di bundle",
  },
  {
    name: "Moment", kind: "library", npm: "moment",
    marker: /_isAMomentObject|isMoment/,
    evidence: "penanda _isAMomentObject khas Moment di bundle",
  },
  {
    name: "Three.js", kind: "library", npm: "three",
    marker: /WebGLRenderer/,
    version: /REVISION\s*[:=]\s*["'](\d+(?:\.\d+\.\d+)?)["']/,
    transform: (v) => (/^\d+$/.test(v) ? `0.${v}.0` : v),
    evidence: "WebGLRenderer + REVISION khas Three.js di bundle",
  },
  {
    name: "Bootstrap", kind: "library", npm: "bootstrap",
    marker: /Bootstrap v\d+\.\d+\.\d+|data-bs-toggle/,
    version: /Bootstrap v(\d+\.\d+\.\d+)/,
    evidence: "banner/atribut data-bs-* khas Bootstrap di bundle",
  },
  {
    name: "DOMPurify", kind: "library", npm: "dompurify",
    marker: /DOMPurify/,
    version: /DOMPurify (\d+\.\d+\.\d+)/,
    evidence: "banner DOMPurify di bundle",
  },
  {
    name: "Handlebars", kind: "library", npm: "handlebars",
    marker: /Handlebars\.template|handlebars v\d/i,
    version: /handlebars v(\d+\.\d+\.\d+)/i,
    evidence: "Handlebars.template/banner khas Handlebars di bundle",
  },
  {
    name: "Socket.IO", kind: "library", npm: "socket.io-client",
    marker: /socket\.io-client|Socket\.IO \d/,
    version: /Socket\.IO (\d+\.\d+\.\d+)/,
    evidence: "banner Socket.IO di bundle",
  },
  {
    name: "GSAP", kind: "library", npm: "gsap",
    marker: /GSAP \d|gsap\.ticker/,
    version: /GSAP (\d+\.\d+\.\d+)/,
    evidence: "banner/gsap.ticker khas GSAP di bundle",
  },
  {
    name: "Swiper", kind: "library", npm: "swiper",
    marker: /swiper-slide|Swiper \d/,
    version: /Swiper (\d+\.\d+\.\d+)/,
    evidence: "class swiper-slide/banner khas Swiper di bundle",
  },
  {
    name: "Chart.js", kind: "library", npm: "chart.js",
    marker: /Chart\.js v\d|chartjs/,
    version: /Chart\.js v(\d+\.\d+\.\d+)/,
    evidence: "banner Chart.js di bundle",
  },
  {
    name: "Leaflet", kind: "library", npm: "leaflet",
    marker: /Leaflet \d|leaflet-pane/,
    version: /Leaflet (\d+\.\d+\.\d+)/,
    evidence: "banner/class leaflet-pane khas Leaflet di bundle",
  },
  {
    name: "core-js", kind: "library", npm: "core-js",
    marker: /__core-js_shared__/,
    version: /push\(\{version\s*:\s*["'](\d+\.\d+\.\d+)["']\s*,\s*mode\s*:\s*["']global["']/,
    evidence: "registri __core-js_shared__ khas core-js di bundle",
  },
  {
    name: "Redux", kind: "library", npm: "redux",
    marker: /@@redux\//,
    evidence: "action type @@redux/ khas Redux di bundle",
  },
  {
    name: "Zone.js", kind: "library", npm: "zone.js",
    marker: /__zone_symbol__/,
    evidence: "penanda __zone_symbol__ khas Zone.js di bundle",
  },
  {
    name: "Webpack", kind: "build", npm: null,
    marker: /webpackChunk|__webpack_require__|webpackJsonp/,
    evidence: "global webpackChunk/__webpack_require__ khas bundle Webpack",
  },
  {
    name: "Parcel", kind: "build", npm: null,
    marker: /parcelRequire/,
    evidence: "global parcelRequire khas bundle Parcel",
  },
  {
    name: "Vite", kind: "build", npm: null,
    marker: /__vite__mapDeps|__vite__preload/,
    evidence: "penanda __vite__mapDeps/__vite__preload khas bundle Vite",
  },
];

const NO_BUNDLE_VERSION_NOTE =
  "Terdeteksi dari analisis bundle JS; versi tidak terbaca dari bundle, CVE tidak diklaim.";

// Analisis satu badan bundle/script inline. Menggabung komponen lewat
// upsert yang sama; bukti menyebut sumbernya persis.
function analyzeBundleBody(partial: { components: Component[] }, body: string, sourceLabel: string): void {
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
      // Moment menulis f.version="x.y.z"; hanya diklaim bila bundle
      // hanya punya satu nilai .version= yang berbeda, agar tidak
      // tertukar library lain di bundle yang sama.
      const values = new Set(
        [...body.matchAll(/\.version\s*=\s*["'](\d+\.\d+\.\d+)["']/g)].map((m) => m[1]!),
      );
      if (values.size === 1) version = [...values][0] ?? null;
    }
    upsertComponent(partial.components, {
      name: rule.name,
      kind: rule.kind,
      version,
      versionConfidence: version ? (rule.versionConfidence ?? (rule.name === "Moment" ? "sedang" : "kuat")) : "tidak diketahui",
      evidence: version
        ? `Analisis bundle ${sourceLabel}: ${rule.evidence}, versi ${version} terbaca di bundle`
        : `Analisis bundle ${sourceLabel}: ${rule.evidence}`,
      npmPackage: rule.npm,
      note: version ? null : NO_BUNDLE_VERSION_NOTE,
      checkedCve: false,
    });
  }
}

// Helper murni untuk pengujian: komponen dari satu badan bundle.
export function detectBundleComponents(body: string, sourceLabel = "bundle"): Component[] {
  const partial: { components: Component[] } = { components: [] };
  analyzeBundleBody(partial, body, sourceLabel);
  return partial.components;
}

// Gabungkan hasil probe DOM render headless ke komponen. Versi hanya
// dari yang terbaca di DOM/global hasil render; marker tanpa versi
// tetap belum terverifikasi. Aset runtime yang benar-benar dimuat
// browser dibaca pola path-nya seperti fingerprint aset biasa.
export function applyRenderProbe(partial: PartialScan, probe: RenderProbe): void {
  const add = (
    name: string, kind: Component["kind"], npm: string | null,
    version: string | null, evidence: string,
  ) => {
    upsertComponent(partial.components, {
      name, kind, version,
      versionConfidence: version ? "kuat" : "tidak diketahui",
      evidence: `Render headless: ${evidence}`,
      npmPackage: npm,
      note: version ? null : "Terdeteksi dari DOM hasil render; versi tidak terbaca, CVE tidak diklaim.",
      checkedCve: false,
    });
  };
  if (probe.ngVersion) add("Angular", "framework", "@angular/core", probe.ngVersion, `atribut ng-version="${probe.ngVersion}" di DOM hasil render`);
  else if (probe.angularGlobal) add("Angular", "framework", "@angular/core", null, "global Angular terbaca di halaman hasil render");
  if (probe.reactVersion || probe.reactRoot) {
    add("React", "framework", "react", probe.reactVersion,
      probe.reactVersion ? `global React versi ${probe.reactVersion} terbaca sesudah render` : "root React (data-reactroot/__reactContainer) di DOM hasil render");
  }
  if (probe.vueVersion || probe.vueApp) {
    add("Vue", "framework", "vue", probe.vueVersion,
      probe.vueVersion ? `global Vue versi ${probe.vueVersion} terbaca sesudah render` : "aplikasi Vue (data-v-app/__vue_app__) di DOM hasil render");
  }
  if (probe.nextData) add("Next.js", "framework", "next", null, "__NEXT_DATA__/__next_f hadir sesudah render");
  if (probe.nuxtApp) add("Nuxt", "framework", "nuxt", null, "__NUXT__/__nuxt_app_ctx__ hadir sesudah render");
  if (probe.svelteMarkers) add("Svelte", "framework", "svelte", null, "marker Svelte (data-svelte-h/__sveltekit) di DOM hasil render");
  if (probe.alpineVersion) add("Alpine.js", "framework", "alpinejs", probe.alpineVersion, `global Alpine versi ${probe.alpineVersion} terbaca sesudah render`);
  if (probe.jqueryVersion) add("jQuery", "library", "jquery", probe.jqueryVersion, `global jQuery versi ${probe.jqueryVersion} terbaca sesudah render`);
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
        versionConfidence: version ? "kuat" : "tidak diketahui",
        evidence: `Render headless: aset runtime ${url.pathname} benar-benar dimuat browser${version ? `, versi ${version} dari path/query aset` : ""}`,
        npmPackage: def.npm,
        note: version ? null : NO_VERSION_NOTE,
        checkedCve: false,
      });
      break;
    }
  }
  if (partial.render) partial.render.runtimeAssets = runtimeAssets;
}

// Paket node_modules dari source map publik -> komponen. Hanya paket
// yang pemetaannya jelas; sisanya diabaikan, bukan ditebak.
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
      versionConfidence: "tidak diketahui",
      evidence: `Source map publik ${mapLabel} menyebut paket ${pkg} di node_modules (ada di bundle; versi tidak terbaca dari source map)`,
      npmPackage: mapped.npm,
      note: "Ada di bundle menurut source map publik; versi tidak terbaca, CVE tidak diklaim.",
      checkedCve: false,
    });
  }
}

// ---------- Permukaan header: CDN/WAF, cookie, fingerprint header ----------
// Dipakai laporan normal maupun parsial (target menolak halaman utama):
// yang dibaca hanya header respons yang memang dikirim target.

export function parseCookies(setCookies: string[]): CookieInfo[] {
  const out: CookieInfo[] = [];
  const seen = new Set<string>();
  for (const raw of setCookies) {
    // Satu string bisa memuat beberapa cookie bila runtime menggabungkannya;
    // pisah hanya pada pola ", nama=" agar Expires ber-koma tidak pecah.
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
      });
      if (out.length >= 20) return out;
    }
  }
  return out;
}

const CDN_WAF_SIGNALS: { name: string; test: (h: Headers, server: string) => string | null }[] = [
  {
    name: "Cloudflare",
    test: (h, server) =>
      h.get("cf-ray") ? "Header CF-Ray hadir" : /^cloudflare$/i.test(server.trim()) ? "Header Server: cloudflare" : null,
  },
  {
    name: "Akamai",
    test: (h, server) =>
      h.get("akamai-grn") || h.get("akamai-request-bc")
        ? "Header Akamai-GRN/Akamai-Request-BC hadir"
        : /akamaighost/i.test(server)
          ? `Header Server: ${server}`
          : null,
  },
  {
    name: "Fastly",
    test: (h) =>
      h.get("x-fastly-request-id") || h.get("fastly-stats")
        ? "Header khas Fastly hadir"
        : /^cache-[a-z0-9-]+/i.test(h.get("x-served-by") ?? "") && /varnish/i.test(h.get("via") ?? "")
          ? "Header X-Served-By cache-* + Via Varnish khas Fastly"
          : null,
  },
  {
    name: "Imperva",
    test: (h) => (h.get("x-iinfo") ? "Header X-Iinfo khas Imperva hadir" : null),
  },
  {
    name: "Sucuri",
    test: (h, server) =>
      h.get("x-sucuri-id") || h.get("x-sucuri-cache")
        ? "Header X-Sucuri-* hadir"
        : /sucuri/i.test(server)
          ? `Header Server: ${server}`
          : null,
  },
  {
    name: "AWS CloudFront",
    test: (h, server) =>
      h.get("x-amz-cf-id") || h.get("x-amz-cf-pop")
        ? "Header X-Amz-Cf-* khas CloudFront hadir"
        : /cloudfront/i.test(server) || /cloudfront\.net/i.test(h.get("via") ?? "")
          ? "Banner/Via CloudFront terdeteksi"
          : null,
  },
  { name: "Vercel", test: (h) => (h.get("x-vercel-id") || h.get("x-vercel-cache") ? "Header X-Vercel-* khas Vercel hadir" : null) },
  { name: "Netlify", test: (h) => (h.get("x-nf-request-id") ? "Header X-Nf-Request-Id khas Netlify hadir" : null) },
  { name: "GitHub Pages", test: (h, server) => (h.get("x-github-request-id") && /github\.com/i.test(server) ? "Header X-GitHub-Request-Id + Server: GitHub.com" : null) },
  { name: "Firebase Hosting", test: (h) => (h.get("x-firebase-appcheck") || /firebase/i.test(h.get("x-served-by") ?? "") ? "Header khas Firebase Hosting hadir" : null) },
  { name: "Azure CDN", test: (h) => (h.get("x-azure-ref") || h.get("x-azure-requestchain") ? "Header X-Azure-* khas Azure CDN hadir" : null) },
  { name: "Google Cloud CDN", test: (h) => (/google/i.test(h.get("via") ?? "") && h.get("x-goog-generation") ? "Via Google + X-Goog-Generation khas Google Cloud CDN" : null) },
  { name: "BunnyCDN", test: (h, server) => (h.get("cdn-pullzone") || /bunnycdn/i.test(server) ? "Header CDN-Pullzone/Server BunnyCDN hadir" : null) },
  { name: "KeyCDN", test: (h, server) => (h.get("x-edge-location") && /keycdn/i.test(server) ? "Header X-Edge-Location + Server KeyCDN" : null) },
  { name: "StackPath", test: (h) => (h.get("x-sp-url") || h.get("x-sp-waf") ? "Header X-SP-* khas StackPath hadir" : null) },
  { name: "Edgio", test: (h) => (h.get("x-edgio-cache") || h.get("x-ec-debug") ? "Header X-Edgio-*/X-EC-Debug khas Edgio hadir" : null) },
  { name: "Gcore CDN", test: (h, server) => (h.get("x-gcore-cache") || /gcore/i.test(server) ? "Header X-Gcore-Cache/Server Gcore hadir" : null) },
  { name: "CDN77", test: (h, server) => (h.get("x-cdn77-cache") || /cdn77/i.test(server) ? "Header X-CDN77-Cache khas CDN77 hadir" : null) },
  { name: "Alibaba Cloud CDN", test: (h) => (h.get("x-swift-cachetime") || h.get("ali-swift-global-savetime") ? "Header X-Swift-*/Ali-Swift-* khas Alibaba Cloud CDN hadir" : null) },
  { name: "Tencent Cloud CDN", test: (h) => (h.get("x-nws-log-uuid") || h.get("x-cache-lookup") && h.get("x-cdn-forward") ? "Header X-NWS-Log-UUID khas Tencent Cloud CDN hadir" : null) },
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

function upsertCdnWaf(partial: PartialScan, name: string, evidence: string): void {
  if (!partial.cdnWaf.some((c) => c.name === name)) partial.cdnWaf.push({ name, evidence });
  upsertComponent(partial.components, {
    name,
    kind: "server",
    version: null,
    versionConfidence: "tidak diketahui",
    evidence,
    npmPackage: null,
    note: "Lapisan CDN/WAF terdeteksi; server origin di belakangnya tersembunyi, jadi lapisannya belum terverifikasi — bukan aman.",
    checkedCve: false,
  });
}

// CNAME khas CDN dari DNS melengkapi deteksi header (dipanggil setelah
// record DNS dibaca di action scanStart).
export function mergeCdnWafFromDns(partial: PartialScan): void {
  for (const cname of partial.dns?.cname ?? []) {
    const hit = CDN_CNAME_PATTERNS.find((p) => p.rx.test(cname));
    if (hit) upsertCdnWaf(partial, hit.name, `CNAME DNS mengarah ke ${cname}`);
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
        versionConfidence: "tidak diketahui",
        evidence,
        npmPackage: null,
        note: "Lapisan CDN/WAF terdeteksi; server origin di belakangnya tersembunyi, jadi lapisannya belum terverifikasi — bukan aman.",
        checkedCve: false,
      });
    }
  }
  // Cookie khas Imperva hanya terbaca dari nama cookie-nya.
  const cookieNames = page.setCookies.join("; ");
  if (/visid_incap_|incap_ses_/i.test(cookieNames) && !cdnWaf.some((c) => c.name === "Imperva")) {
    cdnWaf.push({ name: "Imperva", evidence: "Cookie visid_incap/incap_ses khas Imperva" });
    upsertComponent(components, {
      name: "Imperva",
      kind: "server",
      version: null,
      versionConfidence: "tidak diketahui",
      evidence: "Cookie visid_incap/incap_ses khas Imperva",
      npmPackage: null,
      note: "Lapisan CDN/WAF terdeteksi; server origin di belakangnya tersembunyi, jadi lapisannya belum terverifikasi — bukan aman.",
      checkedCve: false,
    });
  }
// Header server / runtime
if (server && !/^cloudflare$/i.test(server.trim())) {
  const m = server.match(/^([A-Za-z][\w.-]*?)(?:\/(\d+\.\d+(?:\.\d+)?))?(?:\s|$)/);
  const rawName = (m?.[1] ?? server).toLowerCase();
  const version = m?.[2] ?? null;
  // Nama kanonis server yang dikenal; nginx/Apache dicocokkan advisory-nya
  // (WPVulnerability), IIS/LiteSpeed/OpenResty belum ada sumbernya.
  const canonical: Record<string, string> = {
    nginx: "Nginx", apache: "Apache", "microsoft-iis": "Microsoft IIS",
    litespeed: "LiteSpeed", openresty: "OpenResty", tomcat: "Apache Tomcat",
    "apache-coyote": "Apache Tomcat", coyote: "Apache Tomcat",
    akamaighost: "Akamai", cloudfront: "AWS CloudFront", sucuri: "Sucuri",
  };
  const name = canonical[rawName] ?? prettySlug(rawName);
  const matchable = rawName === "nginx" || rawName === "apache";
  // Banner CDN/WAF sudah jadi komponen dari deteksi header khas di bawah.
  if (!cdnWaf.some((c) => c.name === name)) upsertComponent(components, {
    name,
    kind: "server",
    version,
    versionConfidence: version ? "sedang" : "tidak diketahui",
    evidence: `Header Server: ${server}`,
    npmPackage: null,
    note: !version
      ? "Banner tidak menyebut versi."
      : matchable
        ? "Versi dari banner server saja; patch backport distro bisa membuat CVE tidak berlaku, jadi maksimal Kemungkinan, tidak pernah Terkonfirmasi."
        : `Sumber advisory CVE ${name} belum tersedia di CELAH; banner saja tidak cukup untuk vonis, belum terverifikasi.`,
    checkedCve: false,
  });
}
// Token OpenSSL/Node.js di banner (mis. Apache/2.4.57 (Unix)
// OpenSSL/1.1.1t): versi banner saja, maksimal Kemungkinan, dicocokkan
// ke NVD lewat peta CPE terkurasi.
const opensslToken = `${server} ${page.headers.get("x-powered-by") ?? ""}`.match(/OpenSSL\/(\d+\.\d+\.\d+[a-z]?)/i);
if (opensslToken?.[1]) {
  upsertComponent(components, {
    name: "OpenSSL", kind: "runtime", version: opensslToken[1],
    versionConfidence: "sedang",
    evidence: `Token OpenSSL/${opensslToken[1]} di header Server/X-Powered-By`,
    npmPackage: null,
    note: "Versi dari banner saja; patch backport distro bisa membuat CVE tidak berlaku, jadi maksimal Kemungkinan, tidak pernah Terkonfirmasi.",
    checkedCve: false,
  });
}
const nodeToken = `${server} ${page.headers.get("x-powered-by") ?? ""}`.match(/\bNode(?:\.js)?\/(\d+\.\d+\.\d+)/i);
if (nodeToken?.[1]) {
  upsertComponent(components, {
    name: "Node.js", kind: "runtime", version: nodeToken[1],
    versionConfidence: "sedang",
    evidence: `Token Node/${nodeToken[1]} di header Server/X-Powered-By`,
    npmPackage: null,
    note: "Versi dari banner saja; maksimal Kemungkinan, tidak pernah Terkonfirmasi dari banner.",
    checkedCve: false,
  });
}
const poweredBy = page.headers.get("x-powered-by");
if (poweredBy) {
  const php = poweredBy.match(/PHP\/(\d+\.\d+(?:\.\d+)?)/i);
  // Framework yang mengumumkan diri persis di X-Powered-By.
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
      versionConfidence: "sedang",
      evidence: `Header X-Powered-By: ${poweredBy}`,
      npmPackage: null,
      note: "Versi dari header saja; patch backport distro bisa membuat CVE tidak berlaku, jadi maksimal Kemungkinan, tidak pernah Terkonfirmasi.",
      checkedCve: false,
    });
  } else if (known) {
    const version = poweredBy.match(VERSION_RX)?.[0] ?? null;
    upsertComponent(components, {
      name: known.name,
      kind: "framework",
      version,
      versionConfidence: version ? "sedang" : "tidak diketahui",
      evidence: `Header X-Powered-By: ${poweredBy}`,
      npmPackage: known.npm,
      note: version && !known.npm ? NO_CVE_NOTE(known.name) : version ? null : NO_VERSION_NOTE,
      checkedCve: false,
    });
  } else {
    upsertComponent(components, {
      name: poweredBy.split(/[<(/]/)[0]?.trim() || poweredBy,
      kind: "runtime",
      version: poweredBy.match(VERSION_RX)?.[0] ?? null,
      versionConfidence: "sedang",
      evidence: `Header X-Powered-By: ${poweredBy}`,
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
    versionConfidence: version ? "sedang" : "tidak diketahui",
    evidence: `Header X-AspNet-Version: ${aspNetVersion}`,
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
    versionConfidence: "tidak diketahui",
    evidence: "Header X-Drupal-Cache hadir",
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
    versionConfidence: "tidak diketahui",
    evidence: `Header X-Application-Context: ${page.headers.get("x-application-context")}`,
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
    versionConfidence: "tidak diketahui",
    evidence: `Header Server: ${server} (Werkzeug adalah server pengembangan Flask)`,
    npmPackage: null,
    note: "Versi pada banner adalah versi Werkzeug, bukan Flask; CVE tidak diklaim.",
    checkedCve: false,
  });
}
const setCookie = [...page.setCookies, page.headers.get("set-cookie") ?? ""].join(", ");
const cookieSignals: { rx: RegExp; name: string; kind: Component["kind"]; evidence: string }[] = [
  { rx: /laravel_session/i, name: "Laravel", kind: "framework", evidence: "Cookie laravel_session" },
  { rx: /(?:^|[,;]\s*)ci_session=/i, name: "CodeIgniter", kind: "framework", evidence: "Cookie ci_session" },
  { rx: /(?:^|[,;]\s*)csrftoken=/i, name: "Django", kind: "framework", evidence: "Cookie csrftoken" },
  { rx: /ASP\.NET_SessionId/i, name: "ASP.NET", kind: "framework", evidence: "Cookie ASP.NET_SessionId" },
  { rx: /(?:^|[,;]\s*)_shopify_[ys]=/i, name: "Shopify", kind: "cms", evidence: "Cookie _shopify_y/_shopify_s" },
  { rx: /mage-cache-sessid/i, name: "Magento", kind: "cms", evidence: "Cookie mage-cache-sessid" },
  { rx: /(?:^|[,;]\s*)PHPSESSID=/i, name: "PHP", kind: "runtime", evidence: "Cookie PHPSESSID khas sesi PHP" },
  { rx: /(?:^|[,;]\s*)JSESSIONID=/i, name: "Java Servlet", kind: "runtime", evidence: "Cookie JSESSIONID khas Java Servlet" },
  { rx: /(?:^|[,;]\s*)connect\.sid=/i, name: "Express", kind: "framework", evidence: "Cookie connect.sid khas Express/Node.js" },
  { rx: /(?:^|[,;]\s*)_rails_session=/i, name: "Ruby on Rails", kind: "framework", evidence: "Cookie _rails_session" },
  { rx: /(?:^|[,;]\s*)sessionid=/i, name: "Django", kind: "framework", evidence: "Cookie sessionid khas Django" },
  { rx: /wordpress_logged_in_/i, name: "WordPress", kind: "cms", evidence: "Cookie wordpress_logged_in_*" },
  { rx: /(?:^|[,;]\s*)PrestaShop-/i, name: "PrestaShop", kind: "cms", evidence: "Cookie PrestaShop-*" },
  { rx: /(?:^|[,;]\s*)OCSESSID=/i, name: "OpenCart", kind: "cms", evidence: "Cookie OCSESSID khas OpenCart" },
  { rx: /(?:^|[,;]\s*)MoodleSession=/i, name: "Moodle", kind: "cms", evidence: "Cookie MoodleSession" },
  { rx: /(?:^|[,;]\s*)DokuWiki=/i, name: "DokuWiki", kind: "cms", evidence: "Cookie DokuWiki" },
];
for (const sig of cookieSignals) {
  if (sig.rx.test(setCookie)) {
    upsertComponent(components, {
      name: sig.name,
      kind: sig.kind,
      version: null,
      versionConfidence: "tidak diketahui",
      evidence: sig.evidence,
      npmPackage: null,
      note: NO_VERSION_NOTE,
      checkedCve: false,
    });
  }
}

  // Link header khas WordPress REST API mengumumkan CMS tanpa membuka halaman.
  const linkHeader = page.headers.get("link") ?? "";
  let wordpressSeen = false;
  if (/wp-json|api\.w\.org/i.test(linkHeader)) {
    wordpressSeen = true;
    upsertComponent(components, {
      name: "WordPress",
      kind: "cms",
      version: null,
      versionConfidence: "tidak diketahui",
      evidence: "Header Link mengumumkan endpoint /wp-json/ (api.w.org)",
      npmPackage: null,
      note: "Versi core tidak terekspos dari header; CVE tidak diklaim.",
      checkedCve: false,
    });
  }
  return { components, cdnWaf, cookies: parseCookies(page.setCookies), wordpressSeen };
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
      // frame-ancestors di CSP adalah pengganti modern X-Frame-Options.
      const fa = page.headers.get("content-security-policy")?.match(/frame-ancestors[^;]*/i)?.[0];
      if (fa) return { name, present: true, value: `${fa.trim()} (dari CSP)`.slice(0, 220) };
    }
    return { name, present: value !== null, value: value ? value.slice(0, 220) : null };
  });
  const headerFp = headerFingerprint(page);
  if (page.status >= 400) {
    // Laporan parsial: target menolak halaman utama (WAF/proteksi bot,
    // auth, rate limit, atau error server). CELAH tidak menyamar jadi
    // browser dan tidak menembus proteksi; yang dilaporkan hanya yang
    // bisa dibaca sopan dari respons penolakan itu sendiri, ditambah
    // TLS/DNS/security.txt di tahap berikutnya. Vonis dipaksa Belum
    // terverifikasi di tahap pencocokan.
    const retryAfter = page.headers.get("retry-after");
    const reason =
      page.status === 401
        ? "meminta autentikasi (HTTP 401)"
        : page.status === 403
          ? "menolak diambil (HTTP 403) — kemungkinan WAF/proteksi bot atau izin akses"
          : page.status === 404
            ? "membalas HTTP 404 untuk halaman utama"
            : page.status === 429
              ? `membatasi laju permintaan (HTTP 429)${retryAfter ? `, Retry-After: ${retryAfter}` : ""}`
              : page.status >= 500
                ? `membalas error server (HTTP ${page.status})`
                : `membalas HTTP ${page.status}`;
    const partialReason = `${target.hostname} ${reason}. Halaman utama tidak terbaca, jadi stack dan CVE-nya belum terverifikasi — bukan aman. Laporan parsial ini hanya dari header respons, TLS, DNS, dan security.txt yang bisa dibaca sopan.`;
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
            `Domain ini terverifikasi milikmu, tetapi WAF/proteksi di depannya masih menolak user agent jujur "${UA}". Putihkan user agent itu di WAF milikmu sendiri (panduan di Panel Mode pemilik), lalu scan dalam lagi — CELAH tidak menyamar dan tidak menembus proteksi.`,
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
  // Favicon diambil server lewat jalur fetch tervalidasi dan disajikan dari
  // blob sendiri; browser penampil tidak pernah menghubungi host target.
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
  const notes: string[] = [];
  const wpEvidence: PartialScan["wpEvidence"] = [];

  // Meta generator
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1]
    ?? html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i)?.[1];
  let wordpressSeen = headerFp.wordpressSeen;
  if (generator) {
    // Generator yang dikenal: nama persis + versi dari string generator.
    // Yang punya paket npm jelas (Astro, Gatsby, Docusaurus, VitePress)
    // dicocokkan CVE-nya; sisanya jujur belum terverifikasi.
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
        if (genVersion) wpEvidence.push({ version: genVersion, source: "meta generator" });
      }
      upsertComponent(components, {
        name: known.name,
        kind: known.kind,
        version: genVersion,
        versionConfidence: genVersion ? "sedang" : "tidak diketahui",
        evidence: `Meta generator: ${generator}`,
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
        versionConfidence: genVersion ? "sedang" : "tidak diketahui",
        evidence: `Meta generator: ${generator}`,
        npmPackage: null,
        note: genVersion ? NO_CVE_NOTE(name) : NO_VERSION_NOTE,
        checkedCve: false,
      });
    }
  }

  // Aset yang dirujuk halaman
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
      // abaikan URL aset rusak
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
        if (!wpEvidence.some((e) => e.source === "query versi aset inti")) {
          wpEvidence.push({ version: verClean, source: "query versi aset inti" });
        }
        upsertComponent(components, {
          name: "WordPress",
          kind: "cms",
          version: verClean,
          versionConfidence: "sedang",
          evidence: `Query versi aset inti: ${path} (versi ${verClean})`,
          npmPackage: null,
          note: null,
          checkedCve: false,
        });
      }
      continue;
    }
    // Path aset khas framework/CMS: cukup khas untuk berdiri sendiri.
    const pathMarkers: { test: boolean; name: string; kind: Component["kind"]; npm: string | null; evidence: string }[] = [
      { test: path.includes("/_next/static/"), name: "Next.js", kind: "framework", npm: "next", evidence: `Aset khas Next.js: ${path}` },
      { test: path.includes("/_nuxt/"), name: "Nuxt", kind: "framework", npm: "nuxt", evidence: `Aset khas Nuxt: ${path}` },
      { test: path.includes("/_astro/"), name: "Astro", kind: "framework", npm: "astro", evidence: `Aset khas Astro: ${path}` },
      { test: path.includes("/_app/immutable/"), name: "SvelteKit", kind: "framework", npm: "@sveltejs/kit", evidence: `Aset khas SvelteKit: ${path}` },
      { test: path.includes("/page-data/"), name: "Gatsby", kind: "framework", npm: "gatsby", evidence: `Aset khas Gatsby: ${path}` },
      { test: path.includes("/sites/default/files/") || path.includes("/core/misc/drupal"), name: "Drupal", kind: "cms", npm: null, evidence: `Aset khas Drupal: ${path}` },
      { test: path.includes("/media/jui/") || path.includes("/media/system/js/"), name: "Joomla", kind: "cms", npm: null, evidence: `Aset khas Joomla: ${path}` },
      { test: /\/static\/version\d+\//.test(path), name: "Magento", kind: "cms", npm: null, evidence: `Aset khas Magento: ${path}` },
      { test: path.includes("/content/themes/"), name: "Ghost", kind: "cms", npm: null, evidence: `Aset theme Ghost: ${path}` },
      { test: asset.url.hostname === "cdn.shopify.com", name: "Shopify", kind: "cms", npm: null, evidence: `Aset dari cdn.shopify.com: ${path}` },
      { test: path.includes("/typo3conf/") || path.includes("/typo3temp/"), name: "TYPO3", kind: "cms", npm: null, evidence: `Aset khas TYPO3: ${path}` },
      { test: path.includes("/etc.clientlibs/"), name: "Adobe Experience Manager", kind: "cms", npm: null, evidence: `Aset khas Adobe Experience Manager: ${path}` },
      { test: path.includes("/_framer/") || asset.url.hostname === "framerusercontent.com", name: "Framer", kind: "cms", npm: null, evidence: `Aset khas Framer: ${path}` },
      { test: asset.url.hostname === "static.parastorage.com", name: "Wix", kind: "cms", npm: null, evidence: `Aset dari static.parastorage.com: ${path}` },
      { test: asset.url.hostname === "static1.squarespace.com", name: "Squarespace", kind: "cms", npm: null, evidence: `Aset dari static1.squarespace.com: ${path}` },
      { test: path.includes("/livewire/") || path.includes("/vendor/livewire/"), name: "Laravel Livewire", kind: "framework", npm: null, evidence: `Aset khas Laravel Livewire: ${path}` },
      { test: path.includes("/_blazor/"), name: "Blazor", kind: "framework", npm: null, evidence: `Aset khas Blazor: ${path}` },
      { test: path.includes("/VAADIN/"), name: "Vaadin", kind: "framework", npm: null, evidence: `Aset khas Vaadin: ${path}` },
    ];
    const marker = pathMarkers.find((m) => m.test);
    if (marker) {
      upsertComponent(components, {
        name: marker.name,
        kind: marker.kind,
        version: null,
        versionConfidence: "tidak diketahui",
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
        versionConfidence: version ? "sedang" : "tidak diketahui",
        evidence: `Script Play CDN Tailwind: ${asset.url.toString()}`,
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
          versionConfidence: version ? "sedang" : "tidak diketahui",
          evidence: `${isCss ? "Stylesheet" : "Script"} dimuat: ${asset.url.toString()}`,
          npmPackage: lib.npm,
          note: version
            ? "Versi dari nama/path file; dikuatkan dari banner file bila terbaca."
            : NO_VERSION_NOTE,
          checkedCve: false,
        });
        // Banner file menguatkan versi (dan bisa memberi versi yang belum ada).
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
      versionConfidence: version ? "kuat" : "tidak diketahui",
      evidence: version ? `${marker.evidence}: ${m[0]}` : marker.evidence,
      npmPackage: marker.npm,
      note: version ? null : NO_VERSION_NOTE,
      checkedCve: false,
    });
  }
  // Vite produksi: dua sinyal sekaligus (module script ber-hash di /assets/
  // + modulepreload) — satu sinyal saja tidak cukup.
  if (
    /<script[^>]+type=["']module["'][^>]+src=["'][^"']*\/assets\/[^"']*-[A-Za-z0-9_-]{8,}\.js["']/.test(html) &&
    /rel=["']modulepreload["']/.test(html)
  ) {
    upsertComponent(components, {
      name: "Vite",
      kind: "build",
      version: null,
      versionConfidence: "tidak diketahui",
      evidence: "Pola aset khas Vite: module script ber-hash di /assets/ + modulepreload",
      npmPackage: null,
      note: NO_VERSION_NOTE,
      checkedCve: false,
    });
  }
  // Banner di CSS terkompilasi (Tailwind/Bootstrap/Font Awesome) diperiksa
  // tahap 2; maksimal 3 berkas CSS pertama yang dirujuk.
  for (const url of cssCandidates.slice(0, deep ? 12 : 6)) {
    assetChecks.push({ type: "css-banner", url, componentName: "" });
  }

  // Analisis bundle JS (bukan render): bundle se-host yang dirujuk
  // halaman (script + modulepreload) diantrekan tahap 2, diprioritaskan
  // module script dan nama khas bundle SPA. Batas 6 publik / 12 pemilik.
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

  // Script inline besar di HTML yang sama dianalisis langsung dari
  // halaman yang sudah diambil (tanpa request tambahan).
  const bundleAnalysis: BundleAnalysisInfo = {
    method: "analisis-bundle",
    bundlesChecked: 0,
    inlineChecked: 0,
    sourceMapsChecked: 0,
  };
  const inlineScripts = [...html.matchAll(/<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)]
    .map((m) => m[1] ?? "")
    .filter((body) => body.length > 2000)
    .sort((a, b) => b.length - a.length)
    .slice(0, 5);
  for (const body of inlineScripts) {
    analyzeBundleBody({ components }, body.slice(0, 524_288), "script inline halaman utama");
    bundleAnalysis.inlineChecked += 1;
  }

  if (wordpressSeen && !components.some((c) => c.name === "WordPress")) {
    upsertComponent(components, {
      name: "WordPress",
      kind: "cms",
      version: null,
      versionConfidence: "tidak diketahui",
      evidence: "Path /wp-content/ pada aset halaman",
      npmPackage: null,
      note: "Versi core tidak terekspos; CVE tidak diklaim.",
      checkedCve: false,
    });
  }
  if (wordpressSeen) {
    // readme.html publik menguatkan versi core; RSS generator dan /wp-json/
    // hanya bila versi belum terbaca sama sekali.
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
      versionConfidence: ver ? "sedang" : "tidak diketahui",
      evidence: ver
        ? `Aset /wp-content/plugins/${slug}/ dengan query versi ${ver}`
        : `Aset /wp-content/plugins/${slug}/ tanpa versi terbaca`,
      npmPackage: null,
      note: ver ? null : "Versi plugin tidak terbaca; CVE tidak diklaim.",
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
      versionConfidence: ver ? "sedang" : "tidak diketahui",
      evidence: ver
        ? `Aset /wp-content/themes/${slug}/ dengan query versi ${ver}`
        : `Aset /wp-content/themes/${slug}/ tanpa versi terbaca`,
      npmPackage: null,
      note: ver ? null : "Versi theme tidak terbaca; CVE tidak diklaim.",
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
      versionConfidence: "tidak diketahui",
      evidence: `${info.count} script pihak ketiga dari ${host} (mis. ${info.example}), SRI pada ${info.sri} dari ${info.count}`,
      npmPackage: null,
      note: info.sri < info.count ? "Sebagian script tanpa Subresource Integrity (SRI)." : "Semua script memakai SRI.",
      checkedCve: false,
    });
  }

  if (page.truncated) notes.push("Halaman utama sangat besar; hanya bagian awal yang diperiksa.");
  if (components.length === 0) {
    notes.push("Tidak ada teknologi yang bisa diidentifikasi dari permukaan publik halaman ini.");
  }

  // Prioritas bukti tahap 2: banner JS/CSS (menentukan CVE) dulu, lalu
  // readme/header WordPress; total dibatasi agar scan tetap cepat.
  const checkRank = (a: AssetCheck) =>
    a.type === "js-banner" ? 0 : a.type === "js-bundle" ? 1 : a.type === "css-banner" ? 2 : a.type === "wp-json" || a.type === "wp-feed" ? 4 : 3;
  const trimmedChecks = [...assetChecks].sort((a, b) => checkRank(a) - checkRank(b)).slice(0, deep ? 110 : 48);
  // Mixed content: subresource http:// di halaman https (script, style,
  // gambar, iframe, media). Tautan <a> bukan mixed content, tidak dihitung.
  let mixedContent: MixedContentInfo | null = null;
  if (finalUrl.protocol === "https:") {
    const mixed = new Set<string>();
    const subRx = /<(script|link|img|iframe|source|video|audio|embed|object)\b[^>]*>/gi;
    let mm: RegExpExecArray | null;
    while ((mm = subRx.exec(html)) !== null && mixed.size < 50) {
      const tag = mm[0];
      // <link> hanya subresource bila rel-nya stylesheet/icon/preload;
      // link alternate/feed/canonical tidak dimuat browser sebagai aset.
      if (mm[1]!.toLowerCase() === "link") {
        const rel = (tag.match(/\brel=["']([^"']+)["']/i)?.[1] ?? "").toLowerCase();
        if (!/(stylesheet|icon|preload|modulepreload)/.test(rel)) continue;
      }
      const ref = tag.match(/\b(?:src|href|data)=["'](http:\/\/[^"']+)["']/i)?.[1];
      if (ref) mixed.add(ref.slice(0, 220));
    }
    mixedContent = { count: mixed.size, examples: [...mixed].slice(0, 5) };
  }
  // Layanan pihak ketiga + referensi API dari HTML/aset yang dirujuk
  // situs sendiri. Manifest/service worker hanya yang dirujuk halaman.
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
    apiReferences: extractApiReferences(html, page.url, "halaman utama"),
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
    publicSurface,
    manifestUrl,
    serviceWorkerUrl,
    components,
    assetChecks: trimmedChecks,
    wpEvidence,
    notes,
  };
}

// ---------- Fingerprint tahap 2: bukti versi dari aset + scan lebih dalam ----------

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
          // Analisis bundle, bukan render: pola khas framework/library
          // di badan bundle, lalu source map publik yang dirujuknya
          // (se-host dengan bundle, maks 3 per scan).
          partial.bundleAnalysis ??= { method: "analisis-bundle", bundlesChecked: 0, inlineChecked: 0, sourceMapsChecked: 0 };
          partial.bundleAnalysis.bundlesChecked += 1;
          analyzeBundleBody(partial, res.body, url.pathname);
          mergeApiReferences(partial, extractApiReferences(res.body, url.toString(), `bundle ${url.pathname}`));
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
                  mergeApiReferences(partial, []);
                  if (partial.publicSurface) {
                    partial.publicSurface.sourceMaps.count += 1;
                    if (partial.publicSurface.sourceMaps.examples.length < 6) {
                      partial.publicSurface.sourceMaps.examples.push(mapUrl.pathname);
                    }
                  }
                }
              }
            } catch { /* source map gagal diambil: hasil bundle tetap dipakai */ }
          }
        } else
        if (check.type === "js-banner" && comp) {
          const lib = LIB_DEFS.find((l) => l.name === check.componentName && l.bannerRx);
          const m = lib?.bannerRx ? res.body.slice(0, 131_072).match(lib.bannerRx) : null;
          if (m?.[1]) {
            // Three.js mengumumkan REVISION (mis. 160) = versi npm 0.160.0.
            comp.version = comp.name === "Three.js" && /^\d+$/.test(m[1]) ? `0.${m[1]}.0` : m[1];
            comp.versionConfidence = "kuat";
            comp.evidence = `Banner versi di file ${url.pathname}: "${m[0]}"`;
            comp.note = null;
          }
        } else if (check.type === "css-banner") {
          // CSS terkompilasi sering membawa banner versi di komentar awal.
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
                versionConfidence: "kuat",
                evidence: `Banner versi di CSS ${url.pathname}: "${m[0]}"`,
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
            comp.versionConfidence = "kuat";
            comp.evidence = `${url.pathname} → Stable tag: ${m[1]}`;
            comp.note = null;
          }
        } else if (check.type === "wp-theme-css" && comp) {
          const m = res.body.slice(0, 8192).match(/^\s*Version:\s*(\d+\.\d+(?:\.\d+)?)/im);
          if (m?.[1]) {
            comp.version = m[1];
            comp.versionConfidence = "kuat";
            comp.evidence = `Header ${url.pathname} → Version: ${m[1]}`;
            comp.note = null;
          }
        } else if (check.type === "wp-core-readme" && comp) {
          // readme.html bawaan WordPress mengumumkan versi core persis.
          const m = res.body.slice(0, 65_536).match(/Version\s+(\d+\.\d+(?:\.\d+)?)/);
          if (m?.[1] && /wordpress/i.test(res.body.slice(0, 65_536))) {
            partial.wpEvidence.push({ version: m[1], source: "readme.html" });
            if (!comp.version) {
              comp.version = m[1];
              comp.versionConfidence = "kuat";
              comp.evidence = `/readme.html publik → Version ${m[1]}`;
              comp.note = null;
            } else if (comp.version === m[1]) {
              comp.versionConfidence = "kuat";
              comp.evidence = `${comp.evidence}; dikuatkan /readme.html → Version ${m[1]}`;
            } else {
              comp.note = `readme.html menyebut versi ${m[1]}, berbeda dari bukti lain (${comp.version}); versi belum dikuatkan.`;
            }
          }
        } else if (check.type === "wp-feed" && comp) {
          const m = res.body.slice(0, 131_072).match(/<generator>[^<]*[?&]v=(\d+\.\d+(?:\.\d+)?)/i);
          if (m?.[1]) {
            partial.wpEvidence.push({ version: m[1], source: "RSS generator" });
            if (!comp.version) {
              comp.version = m[1];
              comp.versionConfidence = "sedang";
              comp.evidence = `RSS /feed/ generator → WordPress ${m[1]}`;
              comp.note = null;
            }
          }
        } else if (check.type === "wp-json" && comp) {
          if (res.body.includes('"namespaces"') && !comp.version) {
            comp.evidence = "Endpoint publik /wp-json/ merespons; versi core tidak diumumkan di sana";
          }
        }
      } catch {
        // Aset gagal diambil: bukti tahap 1 tetap dipakai apa adanya.
      }
    }),
  );
}

// Fingerprint tambahan dari satu halaman publik lain (dari sitemap).
// Hanya komponen/versi baru yang digabung; bukti menyebut halamannya.
function fingerprintExtraPage(
  partial: PartialScan,
  html: string,
  pageUrl: URL,
): AssetCheck[] {
  const deep = Boolean(partial.deepScan && partial.ownerVerified);
  const prefix = `Halaman sitemap ${pageUrl.pathname} · `;
  const checks: AssetCheck[] = [];
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1]
    ?? html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i)?.[1];
  if (generator && /^WordPress\b/i.test(generator.trim())) {
    const v = generator.match(/\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?/)?.[0];
    if (v) partial.wpEvidence.push({ version: v, source: "meta generator halaman sitemap" });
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
      if (!partial.wpEvidence.some((e) => e.source === "query versi aset inti halaman sitemap")) {
        partial.wpEvidence.push({ version: verClean, source: "query versi aset inti halaman sitemap" });
      }
      upsertComponent(partial.components, {
        name: "WordPress", kind: "cms", version: verClean, versionConfidence: "sedang",
        evidence: `${prefix}query versi aset inti: ${path} (versi ${verClean})`,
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
        versionConfidence: version ? "sedang" : "tidak diketahui",
        evidence: `${prefix}${isCss ? "stylesheet" : "script"} dimuat: ${asset.toString()}`,
        npmPackage: lib.npm,
        note: version ? "Versi dari nama/path file; dikuatkan dari banner file bila terbaca." : NO_VERSION_NOTE,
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
      versionConfidence: version ? "kuat" : "tidak diketahui",
      evidence: version ? `${prefix}${marker.evidence}: ${m[0]}` : `${prefix}${marker.evidence}`,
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
      versionConfidence: ver ? "sedang" : "tidak diketahui",
      evidence: ver ? `${prefix}aset /wp-content/plugins/${slug}/ dengan query versi ${ver}` : `${prefix}aset /wp-content/plugins/${slug}/ tanpa versi terbaca`,
      npmPackage: null,
      note: ver ? null : "Versi plugin tidak terbaca; CVE tidak diklaim.",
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
      versionConfidence: ver ? "sedang" : "tidak diketahui",
      evidence: ver ? `${prefix}aset /wp-content/themes/${slug}/ dengan query versi ${ver}` : `${prefix}aset /wp-content/themes/${slug}/ tanpa versi terbaca`,
      npmPackage: null,
      note: ver ? null : "Versi theme tidak terbaca; CVE tidak diklaim.",
      checkedCve: false, slug,
    });
    if (isNew) {
      checks.push({ type: "wp-theme-css", url: new URL(`/wp-content/themes/${slug}/style.css`, pageUrl).toString(), componentName: name });
    }
  }
  return checks;
}

// Scan lebih dalam tapi sopan: security.txt + beberapa halaman dari
// sitemap publik. Tanpa brute force, tanpa enumerasi direktori, tanpa
// menebak path admin. Semua lewat safeFetch anti-SSRF yang sama.
async function stageDeeper(partial: PartialScan, resolve: DnsResolver): Promise<void> {
  const deep = Boolean(partial.deepScan && partial.ownerVerified);
  const finalUrl = new URL(partial.finalUrl);
  let extraFetches = 0;

  // security.txt dan sitemap berjalan paralel; keduanya hanya membaca
  // permukaan publik dan menggabung komponen lewat upsert yang sama.
  const securityTask = (async () => {
  if (partial.httpStatus === 429) {
    // Target membatasi laju: hormati, jangan tambah request apa pun.
    partial.securityTxt = null;
    partial.notes.push("security.txt tidak diperiksa karena target membatasi laju (HTTP 429).");
    return;
  }
  // security.txt: lokasi standar RFC 9116, lalu lokasi lama.
  partial.securityTxt = { present: false, url: null, contact: null, expires: null };
  for (const path of ["/.well-known/security.txt", "/security.txt"]) {
    try {
      extraFetches += 1;
      const res = await safeFetch(new URL(path, finalUrl), resolve, { maxBytes: 65_536, timeoutMs: 8_000, maxRedirects: 3 });
      if (res.status >= 400) continue;
      // SPA fallback bisa membalas HTML 200; security.txt asli berisi field.
      const contact = res.body.match(/^Contact:\s*(.+)$/im)?.[1]?.trim().slice(0, 200) ?? null;
      const expires = res.body.match(/^Expires:\s*(.+)$/im)?.[1]?.trim().slice(0, 60) ?? null;
      if (!contact && !expires) continue;
      partial.securityTxt = { present: true, url: res.url, contact, expires };
      break;
    } catch { /* coba lokasi berikutnya */ }
  }

  })();
  const sitemapTask = (async () => {
  if (partial.partialReport && !deep) {
    // Laporan parsial publik tidak mengikuti sitemap: halaman utama saja
    // ditolak, CELAH tidak mencari jalan lain masuk. security.txt tetap
    // dibaca karena memang diterbitkan untuk publik. Scan dalam pemilik
    // terverifikasi berbeda: pemiliknya sendiri yang mengizinkan, jadi
    // sitemap publiknya tetap dibaca dengan UA jujur yang sama.
    partial.sitemap = null;
    return;
  }
  // Sitemap: /sitemap.xml, atau yang diumumkan robots.txt.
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
        // Sitemap index: ikuti sitemap anak se-host (2 publik, 6 pemilik).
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
          } catch { /* sitemap anak gagal: lanjut dengan yang ada */ }
        }));
      }
    } else {
      sitemapUrl = null;
    }
  } catch {
    sitemapUrl = null;
  }
  if (!sitemapUrl) {
    // robots.txt boleh mengumumkan lokasi sitemap; itu undangan publik.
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
    } catch { /* tanpa sitemap bukan kesalahan */ }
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
    // Maksimal 4 halaman publik (20 scan dalam pemilik), tersebar dari
    // daftar agar tidak hanya satu rubrik.
    const maxPages = deep ? 30 : 8;
    const picks: URL[] = [];
    if (candidates.length > 0) {
      const step = Math.max(1, Math.floor(candidates.length / maxPages));
      for (let i = 0; i < candidates.length && picks.length < maxPages; i += step) picks.push(candidates[i]!);
    }
    extraFetches += picks.length;
    // Per batch agar scan dalam 20 halaman tetap sopan ke server pemilik.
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
      } catch { /* halaman sitemap gagal: lewati */ }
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
    // robots.txt standar: dibaca apa adanya (sitemap yang diumumkan,
    // hitungan aturan), bukan dipakai menebak path terlarang.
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
    // Manifest: yang dirujuk halaman, atau lokasi standar
    // /manifest.webmanifest bila halaman tidak merujuknya.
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
      } catch { /* manifest tidak terbaca: jujur kosong di bawah */ }
    }
    surface.manifest ??= {
      present: false, url: partial.manifestUrl ?? null, name: null,
      shortName: null, display: null, iconCount: 0, themeColor: null,
    };
    // Service worker hanya yang dirujuk halaman sendiri.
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
          mergeApiReferences(partial, extractApiReferences(res.body, res.url, "service worker yang dirujuk"));
        }
      } catch {
        surface.serviceWorker = { present: false, url: partial.serviceWorkerUrl };
      }
    }
  })();
  await Promise.all([securityTask, sitemapTask, publicFilesTask]);
  partial.assetChecksCount = (partial.assetChecksCount ?? 0) + extraFetches;
}

// Cek CORS sopan: satu request halaman utama dengan Origin asing yang
// jelas milik scanner. Tanpa payload, tanpa preflight. Hanya dilaporkan
// sebagai masalah bila origin asing dipantulkan, atau wildcard * dipakai
// bersama credentials.
async function checkCors(partial: PartialScan, resolve: DnsResolver): Promise<void> {
  if (partial.httpStatus === 429) {
    partial.cors = { checked: false, problem: false, allowOrigin: null, allowCredentials: false, note: "Tidak diperiksa: target membatasi laju (HTTP 429)." };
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
        ? `Access-Control-Allow-Origin memantulkan origin asing (${foreignOrigin})${allowCredentials ? " bersama Allow-Credentials: true" : ""}. Situs lain bisa membaca respons halaman ini atas nama pengunjung.`
        : wildcardWithCredentials
          ? "Access-Control-Allow-Origin: * bersama Allow-Credentials: true — kombinasi yang tidak aman."
          : "Origin asing tidak dipantulkan; tidak ada masalah CORS teramati di halaman utama.",
    };
  } catch {
    partial.cors = { checked: false, problem: false, allowOrigin: null, allowCredentials: false, note: "Cek CORS tidak bisa dilakukan saat scan ini." };
  }
}

export async function stageCheckAssets(partial: PartialScan, resolve: DnsResolver): Promise<PartialScan> {
  const started = Date.now();
  partial.wpEvidence = partial.wpEvidence ?? [];
  // Analisis bundle jalan sesudah bukti banner/readme: berkasnya besar
  // dan tidak boleh berebut egress sampai banner versi (penentu vonis
  // Terkonfirmasi) gagal diambil.
  const bundleChecks = partial.assetChecks.filter((a) => a.type === "js-bundle");
  const otherChecks = partial.assetChecks.filter((a) => a.type !== "js-bundle");
  await Promise.all([
    (async () => {
      await runAssetChecks(partial, otherChecks, resolve);
      partial.assetChecks = [];
      await stageDeeper(partial, resolve);
    })(),
    checkCors(partial, resolve),
  ]);
  if (bundleChecks.length > 0) {
    await runAssetChecks(partial, bundleChecks, resolve);
  }
  // Dua sumber bukti publik berbeda yang menyebut versi WordPress sama
  // menguatkan keyakinan versi core menjadi kuat.
  const wp = partial.components.find((c) => c.name === "WordPress" && c.kind === "cms");
  if (wp?.version && wp.versionConfidence === "sedang") {
    const sources = [...new Set(partial.wpEvidence.filter((e) => e.version === wp.version).map((e) => e.source))];
    if (sources.length >= 2) {
      wp.versionConfidence = "kuat";
      wp.evidence = `${wp.evidence}; versi sama dari ${sources.join(" + ")}`;
    }
  }
  partial.elapsedMs = (partial.elapsedMs ?? 0) + (Date.now() - started);
  return partial;
}

// Permukaan DNS & email dibaca lewat DNS-over-HTTPS resolver publik
// Cloudflare: resolver lokal runtime memberi IP placeholder proxy
// (198.18.x) dan tidak menjawab MX/TXT, jadi record-nya tidak jujur
// untuk ditampilkan. DoH memberi record asli + flag AD untuk DNSSEC.
// A/AAAA/CNAME dari host persis; MX/SPF/DMARC/CAA/DS dari domain
// registrable-nya (email dan DNSSEC hidup di sana, bukan subdomain).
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

// Parse murni SPF/DMARC dari record TXT (tanpa jaringan, bisa diuji).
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

// Deteksi murni CDN/WAF dari header respons + CNAME DNS (tanpa jaringan).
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
      out.push({ name: hit.name, evidence: `CNAME DNS mengarah ke ${name}` });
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
        ? "Record DS ada dan rantai DNSSEC tervalidasi (AD) oleh resolver Cloudflare."
        : ad
          ? "Rantai DNSSEC tervalidasi (AD) oleh resolver Cloudflare."
          : hasDs
            ? "Record DS ada tetapi validasi DNSSEC (AD) tidak terbukti."
            : dsRes
              ? "Tidak ada record DS; DNSSEC tidak aktif untuk domain ini."
              : null,
  };
}

// ---------- Bukti kepemilikan domain (mode pemilik terverifikasi) ----------
// Tiga cara bukti, salah satu cukup: DNS TXT _celah-verify.<domain>
// berisi celah-verify=<token>, file /.well-known/celah-verify.txt berisi
// token, atau meta tag celah-verify di halaman utama. Pemeriksaan hanya
// membaca path persis itu lewat safeFetch anti-SSRF / DoH; tidak ada
// enumerasi, tidak ada tebakan path lain.

export function parseOwnerDomain(input: string): string {
  const url = parseTarget(input);
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (ipv4Parts(host) !== null || host.includes(":")) {
    throw new ScanError("Mode pemilik hanya untuk domain, bukan alamat IP. Masukkan domain yang kamu miliki.");
  }
  if (url.port) {
    throw new ScanError("Mode pemilik memverifikasi domain tanpa port. Masukkan domainnya saja, misalnya example.com.");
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
  detail: string;
}

export async function checkOwnerProof(
  domain: string,
  token: string,
  resolve: DnsResolver,
): Promise<OwnerProofCheck[]> {
  const dnsTask = (async (): Promise<OwnerProofCheck> => {
    const name = `_celah-verify.${domain}`;
    const res = await dohQuery(name, "TXT");
    if (!res) return { method: "dns-txt", found: false, detail: `Record TXT ${name} tidak bisa dibaca saat ini.` };
    const records = (res.Answer ?? [])
      .filter((x) => x.type === 16 && x.data)
      .map((x) => x.data!.replace(/"\s+"/g, "").replace(/^"|"$/g, ""));
    return txtProofMatches(records, token)
      ? { method: "dns-txt", found: true, detail: `Record TXT ${name} memuat token verifikasi ini.` }
      : {
          method: "dns-txt",
          found: false,
          detail: records.length
            ? `Record TXT ${name} terbaca (${records.length}) tetapi belum memuat celah-verify=<token ini>. DNS bisa butuh waktu menyebar.`
            : `Belum ada record TXT di ${name}. DNS bisa butuh waktu menyebar setelah dipasang.`,
        };
  })();
  const fileTask = (async (): Promise<OwnerProofCheck> => {
    const url = new URL(`https://${domain}/.well-known/celah-verify.txt`);
    try {
      const res = await safeFetch(url, resolve, { maxBytes: 16_384, timeoutMs: 8_000, maxRedirects: 3 });
      const finalHost = new URL(res.url).hostname.toLowerCase();
      if (res.status >= 400) {
        return { method: "well-known", found: false, detail: `File /.well-known/celah-verify.txt membalas HTTP ${res.status}.` };
      }
      if (finalHost !== domain) {
        return { method: "well-known", found: false, detail: `File verifikasi dialihkan ke host lain (${finalHost}); bukti harus tinggal di ${domain} sendiri.` };
      }
      return fileProofMatches(res.body, token)
        ? { method: "well-known", found: true, detail: "File /.well-known/celah-verify.txt berisi token verifikasi ini." }
        : { method: "well-known", found: false, detail: "File /.well-known/celah-verify.txt terbaca tetapi isinya bukan token ini." };
    } catch (e) {
      return {
        method: "well-known",
        found: false,
        detail: e instanceof ScanError ? e.message : "File verifikasi tidak bisa diambil saat ini.",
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
          detail: `Halaman utama membalas HTTP ${res.status}, meta tag tidak terbaca. Pakai bukti DNS TXT atau file well-known, atau putihkan user agent CELAH di WAF-mu dulu.`,
        };
      }
      if (finalHost !== domain) {
        return { method: "meta-tag", found: false, detail: `Halaman utama dialihkan ke host lain (${finalHost}); verifikasi host itu sendiri atau pakai bukti DNS TXT.` };
      }
      return metaProofMatches(res.body, token)
        ? { method: "meta-tag", found: true, detail: "Meta tag celah-verify di halaman utama memuat token ini." }
        : { method: "meta-tag", found: false, detail: "Meta tag celah-verify belum ditemukan di halaman utama." };
    } catch (e) {
      return {
        method: "meta-tag",
        found: false,
        detail: e instanceof ScanError ? e.message : "Halaman utama tidak bisa diambil saat ini.",
      };
    }
  })();
  return Promise.all([dnsTask, fileTask, metaTask]);
}

// Skor permukaan: ringkasan header/TLS/DNS/cookie/CORS/mixed/SRI/security.txt.
// Terpisah total dari vonis CVE — skor bagus tidak membuat CVE hilang,
// skor jelek tidak mengarang CVE. Item tak terbaca tidak ikut dihitung.
export function computeSurfaceScore(partial: PartialScan): SurfaceScore {
  const items: SurfaceScore["items"] = [];
  const push = (key: string, label: string, status: SurfaceScore["items"][number]["status"], detail: string) =>
    items.push({ key, label, status, detail });

  const headers = partial.securityHeaders ?? [];
  if (headers.length > 0) {
    const present = headers.filter((h) => h.present).length;
    push("header", "Header keamanan",
      present >= 6 ? "baik" : present >= 3 ? "perhatian" : "buruk",
      `${present}/${headers.length} header keamanan terpasang${partial.partialReport ? " (dari respons penolakan)" : ""}`);
  } else push("header", "Header keamanan", "tidak diketahui", "header tidak terbaca");

  const isHttps = partial.finalUrl.startsWith("https:");
  if (!isHttps) push("tls", "TLS", "buruk", "halaman dilayani lewat HTTP");
  else if (!partial.tls) push("tls", "TLS", "tidak diketahui", "sertifikat tidak bisa diambil");
  else if (partial.tls.daysLeft !== null && partial.tls.daysLeft < 0)
    push("tls", "TLS", "buruk", `sertifikat kedaluwarsa ${-partial.tls.daysLeft} hari lalu`);
  else if (!partial.tls.authorized) push("tls", "TLS", "buruk", "rantai sertifikat tidak terverifikasi");
  else if (partial.tls.daysLeft !== null && partial.tls.daysLeft < 30)
    push("tls", "TLS", "perhatian", `sertifikat sisa ${partial.tls.daysLeft} hari`);
  else push("tls", "TLS", "baik", `${partial.tls.protocol ?? "TLS"} · sisa ${partial.tls.daysLeft ?? "?"} hari`);

  const dns = partial.dns;
  if (!dns) push("dns", "DNS & email", "tidak diketahui", "record DNS tidak terbaca");
  else {
    const dmarcStrong = dns.dmarcPolicy === "reject" || dns.dmarcPolicy === "quarantine";
    const spfStrong = dns.spfAll === "-" || dns.spfAll === "~";
    if (dmarcStrong && spfStrong) push("dns", "DNS & email", "baik", `SPF ${dns.spfAll}all · DMARC p=${dns.dmarcPolicy}${dns.dnssec ? " · DNSSEC aktif" : ""}`);
    else if (dns.spf || dns.dmarc)
      push("dns", "DNS & email", "perhatian",
        `${dns.spf ? `SPF ${dns.spfAll ?? "?"}all` : "tanpa SPF"} · ${dns.dmarc ? `DMARC p=${dns.dmarcPolicy ?? "?"}` : "tanpa DMARC"}`);
    else push("dns", "DNS & email", "buruk", "tanpa SPF dan tanpa DMARC — domain mudah dipalsukan untuk email");
  }

  const cookies = partial.cookies ?? [];
  if (cookies.length === 0) push("cookie", "Cookie", "tidak diketahui", "tidak ada cookie teramati");
  else {
    const noSecure = isHttps ? cookies.filter((c) => !c.secure).length : 0;
    const noHttpOnly = cookies.filter((c) => !c.httpOnly).length;
    const noSameSite = cookies.filter((c) => !c.sameSite).length;
    if (noSecure > 0) push("cookie", "Cookie", "perhatian", `${noSecure}/${cookies.length} cookie tanpa flag Secure`);
    else if (noHttpOnly > 0 || noSameSite > 0)
      push("cookie", "Cookie", "perhatian", `${cookies.length} cookie · ${noHttpOnly} tanpa HttpOnly · ${noSameSite} tanpa SameSite`);
    else push("cookie", "Cookie", "baik", `${cookies.length} cookie berflag Secure/HttpOnly/SameSite`);
  }

  if (!partial.cors?.checked) push("cors", "CORS", "tidak diketahui", partial.cors?.note ?? "tidak diperiksa");
  else if (partial.cors.problem) push("cors", "CORS", "buruk", partial.cors.note);
  else push("cors", "CORS", "baik", "origin asing tidak dipantulkan");

  const mixed = partial.mixedContent;
  const thirdParty = partial.thirdPartyScripts ?? [];
  const sriTotal = thirdParty.reduce((n, t) => n + t.count, 0);
  const sriOk = thirdParty.reduce((n, t) => n + t.sriCount, 0);
  if (partial.partialReport) push("aset", "Mixed content & SRI", "tidak diketahui", "halaman utama tidak terbaca");
  else if (mixed && mixed.count > 0) push("aset", "Mixed content & SRI", "buruk", `${mixed.count} aset http:// di halaman https`);
  else if (sriTotal > 0 && sriOk < sriTotal) push("aset", "Mixed content & SRI", "perhatian", `SRI ${sriOk}/${sriTotal} script pihak ketiga`);
  else push("aset", "Mixed content & SRI", "baik", sriTotal > 0 ? `SRI lengkap ${sriOk}/${sriTotal}, tanpa mixed content` : "tanpa mixed content");

  if (partial.securityTxt?.present) push("securitytxt", "security.txt", "baik", "kontak keamanan diterbitkan");
  else if (partial.securityTxt) push("securitytxt", "security.txt", "perhatian", "tidak ditemukan");
  else push("securitytxt", "security.txt", "tidak diketahui", "tidak diperiksa");

  const weights: Record<string, number> = { header: 25, tls: 25, dns: 20, cookie: 10, cors: 10, aset: 5, securitytxt: 5 };
  const points: Record<string, number> = { baik: 1, perhatian: 0.5, buruk: 0 };
  let earned = 0;
  let total = 0;
  for (const item of items) {
    if (item.status === "tidak diketahui") continue;
    const w = weights[item.key] ?? 0;
    total += w;
    earned += w * (points[item.status] ?? 0);
  }
  const score = total > 0 ? Math.round((earned / total) * 100) : 0;
  const label = score >= 85 ? "Kuat" : score >= 65 ? "Cukup" : score >= 40 ? "Perlu perhatian" : "Lemah";
  return { score, label, items };
}

// ---------- Tahap 3: pencocokan CVE (OSV) + KEV + EPSS ----------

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

function severityWord(score: number | null, label: string | undefined): string | null {
  if (score !== null) {
    if (score >= 9) return "Critical";
    if (score >= 7) return "High";
    if (score >= 4) return "Medium";
    if (score > 0) return "Low";
    return "None";
  }
  if (!label) return null;
  const map: Record<string, string> = { CRITICAL: "Critical", HIGH: "High", MODERATE: "Medium", MEDIUM: "Medium", LOW: "Low" };
  return map[label.toUpperCase()] ?? label;
}

async function queryOsv(npmPackage: string, version: string): Promise<OsvVuln[]> {
  const res = await fetch("https://api.osv.dev/v1/query", {
    method: "POST",
    headers: { "content-type": "application/json", "user-agent": UA },
    body: JSON.stringify({ package: { name: npmPackage, ecosystem: "npm" }, version }),
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) throw new Error(`OSV membalas HTTP ${res.status}`);
  const data = (await res.json()) as { vulns?: OsvVuln[] };
  return data.vulns ?? [];
}

export async function fetchKev(): Promise<Map<string, string | null>> {
  const res = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {
    headers: { "user-agent": UA },
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`KEV membalas HTTP ${res.status}`);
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
  if (!res.ok) throw new Error(`EPSS membalas HTTP ${res.status}`);
  const data = (await res.json()) as { data?: { cve?: string; epss?: string; percentile?: string }[] };
  for (const row of data.data ?? []) {
    if (row.cve && row.epss) {
      out.set(row.cve, { epss: Number(row.epss), percentile: row.percentile ? Number(row.percentile) : null });
    }
  }
  return out;
}

// ---------- Pencocokan advisory WordPress/PHP/server (WPVulnerability) ----------
// Sumber: API publik gratis tanpa kunci https://www.wpvulnerability.net/
// (core per versi persis, plugin/theme per slug dengan rentang operator,
// PHP/Apache/nginx per cabang). OSV tidak menutupi ekosistem ini (query
// nyata mengembalikan kosong) dan NVD CPE terlalu longgar (94 hasil untuk
// WordPress versi terkini), jadi keduanya tidak dipakai di sini.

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
  if (!res.ok) throw new Error(`HTTP ${res.status} dari ${new URL(url).hostname}`);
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

function operatorRangeText(op: WpvOperator | null | undefined): string | null {
  if (!op) return null;
  const parts: string[] = [];
  if (op.min_version) parts.push(`${op.min_operator === "gt" ? ">" : ">="} ${op.min_version}`);
  if (op.max_version) parts.push(`${op.max_operator === "lt" ? "<" : "<="} ${op.max_version}`);
  if (String(op.unfixed) === "1") parts.push("belum ada perbaikan");
  return parts.length ? parts.join(", ") : null;
}

function wpvFindings(
  comp: Component,
  vulns: WpvVuln[],
  confidence: Finding["confidence"],
  kev: Map<string, string | null> | null,
): Finding[] {
  // Satu advisory bisa muncul beberapa kali (per sumber); gabung per uuid.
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
    const cveId = cveSource?.id ?? euvdSource?.id ?? "Advisory (tanpa CVE)";
    const described = [...vuln.source]
      .filter((s) => s.description)
      .sort((a, b) => (b.description?.length ?? 0) - (a.description?.length ?? 0))[0];
    const rawSummary = (cveSource?.description ?? described?.description ?? vuln.name ?? "Detail dampak tidak disediakan sumber data.")
      .replace(/^\[en\]\s*/, "")
      .replace(/\s+/g, " ")
      .trim();
    const summary = rawSummary.length > 340 ? `${rawSummary.slice(0, 337)}…` : rawSummary;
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
        (nameRange ? `${nameRange[1]} ${nameRange[2]}` : `terdampak pada versi ${comp.version} (advisory WPVulnerability)`),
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
    comp.note = `Versi ${version} adalah prerelease; advisory rilis stabil tidak diterapkan, belum terverifikasi.`;
    return;
  }
  // Status resmi WordPress.org per versi: latest/outdated/insecure.
  let stableStatus: string | null = null;
  try {
    const stable = (await fetchJsonCapped("https://api.wordpress.org/core/stable-check/1.0/", 262_144)) as Record<string, string>;
    stableStatus = stable[version] ?? null;
  } catch { /* status resmi tidak wajib untuk pencocokan advisory */ }
  const eolParts: string[] = [];
  if (stableStatus === "insecure") {
    eolParts.push(`WordPress.org menandai ${version} insecure — ada kerentanan yang belum tertambal di versi ini.`);
  } else if (stableStatus === "outdated") {
    eolParts.push(`WordPress.org menandai ${version} outdated — ada rilis lebih baru.`);
  }
  try {
    const cycle = version.split(".").slice(0, 2).join(".");
    const found = (await fetchEolCycles("wordpress")).find((c) => c.cycle === cycle);
    if (found && typeof found.support === "string" && found.support < todayIso()) {
      eolParts.push(`Siklus ${cycle} selesai dukungan fitur ${found.support} (endoflife.date); keamanan cabang bergantung backport.`);
    }
  } catch { /* endoflife opsional */ }
  if (eolParts.length) comp.eol = eolParts.join(" ");

  const data = await fetchWpv(`core/${encodeURIComponent(version)}/`);
  if (!data) throw new Error("WPVulnerability core tidak merespons");
  if (Array.isArray(data.vulnerability) && data.vulnerability.length > 0) {
    comp.checkedCve = true;
    findings.push(
      ...wpvFindings(comp, data.vulnerability, comp.versionConfidence === "kuat" ? "terkonfirmasi" : "kemungkinan", kev),
    );
  } else if (stableStatus === "latest" || stableStatus === "outdated") {
    comp.checkedCve = true;
  } else if (stableStatus === "insecure") {
    comp.note = "WordPress.org menandai versi ini insecure, tetapi daftar advisory-nya tidak tersedia; belum terverifikasi.";
  } else {
    comp.note = `Versi WordPress ${version} tidak dikenal sumber advisory; belum terverifikasi, bukan aman.`;
  }
}

async function matchWpPluginTheme(
  comp: Component,
  kev: Map<string, string | null> | null,
  findings: Finding[],
): Promise<void> {
  const kindPath = comp.kind === "plugin" ? "plugin" : "theme";
  const data = await fetchWpv(`${kindPath}/${encodeURIComponent(comp.slug!)}/`);
  if (!data) throw new Error("WPVulnerability plugin/theme tidak merespons");
  if (!data.name) {
    comp.note = `Slug ${comp.slug} tidak ada di database WPVulnerability (mungkin custom/premium); belum terverifikasi, bukan aman.`;
    return;
  }
  comp.checkedCve = true;
  if (String(data.closed) === "1") {
    comp.eol = `${comp.kind === "plugin" ? "Plugin" : "Theme"} ini ditutup di WordPress.org${data.closed_reason ? `: ${data.closed_reason}` : ""}.`;
  }
  const matching = (data.vulnerability ?? []).filter((v) => operatorMatches(comp.version!, v.operator));
  findings.push(
    ...wpvFindings(comp, matching, comp.versionConfidence === "kuat" ? "terkonfirmasi" : "kemungkinan", kev),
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
    comp.note = `Versi patch ${comp.name} tidak terekspos (${version}); rentang CVE tidak bisa dicocokkan persis, belum terverifikasi.`;
    return;
  }
  const data = await fetchWpv(`${endpoint}/${encodeURIComponent(version)}/`);
  if (!data) {
    comp.note = `Cabang ${comp.name} ${version} tidak dikenal sumber advisory; belum terverifikasi, bukan aman.`;
    return;
  }
  comp.checkedCve = true;
  const branch = version.split(".").slice(0, 2).join(".");
  if (endpoint === "php") {
    try {
      const found = (await fetchEolCycles("php")).find((c) => c.cycle === branch);
      if (found && typeof found.eol === "string" && found.eol < todayIso()) {
        comp.eol = `PHP ${branch} end-of-life sejak ${found.eol} (endoflife.date) — tidak ada patch keamanan resmi lagi.`;
      } else if (found && typeof found.support === "string" && found.support < todayIso() && typeof found.eol === "string") {
        comp.eol = `PHP ${branch} hanya menerima patch keamanan sampai ${found.eol} (endoflife.date).`;
      }
    } catch { /* endoflife opsional */ }
  }
  if (!comp.eol && data.date_end && data.date_end < todayIso()) {
    comp.eol = `${comp.name} ${branch} end-of-life sejak ${data.date_end} (WPVulnerability).`;
  }
  const matching = (data.vulnerability ?? []).filter((v) => operatorMatches(version, v.operator));
  // Banner/header saja tidak pernah Terkonfirmasi: backport distro.
  findings.push(...wpvFindings(comp, matching, "kemungkinan", kev));
}


// ---------- Pencocokan NVD (peta CPE terkurasi) ----------
// Komponen non-ekosistem yang tidak ditutupi OSV/WPVulnerability
// dicocokkan ke NVD API 2.0 lewat peta CPE yang dikurasi tangan:
// hanya produk yang pemetaan vendor:product-nya pasti. Query memakai
// virtualMatchString agar rentang versi konfigurasi NVD yang menilai,
// lalu tiap cpeMatch divalidasi ulang di sini (vendor/product sama,
// vulnerable, versi di dalam rentang). Banner tetap maksimal
// Kemungkinan; WordPress core mengikuti keyakinan buktinya.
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
    } catch { /* cache opsional */ }
  }
  // Rate limit sopan NVD: 5 request/30 detik tanpa key, 50/30 detik
  // dengan key. Burst sampai batas jendela diizinkan; lewat itu tunggu
  // request tertua keluar jendela. Query diserialkan pemanggil.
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
  if (!res.ok) throw new Error(`NVD membalas HTTP ${res.status}`);
  const { body } = await readCapped(res, 8_000_000);
  nvdMemoryCache.set(key, { at: Date.now(), body });
  if (cache) {
    try { await cache.set(key, body); } catch { /* cache opsional */ }
  }
  return (JSON.parse(body) as { vulnerabilities?: NvdVuln[] }).vulnerabilities ?? [];
}

function nvdMatchForVersion(
  vuln: NvdVuln, mapping: CpeMapping, version: string,
): { range: string | null; fixed: string | null } | null {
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
      range: rangeParts.length ? rangeParts.join(", ") : `versi ${version} (konfigurasi CPE NVD)`,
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
    const summaryRaw = vuln.cve?.descriptions?.find((d) => d.lang === "en")?.value ??
      "Detail dampak tidak disediakan sumber data.";
    const summary = summaryRaw.replace(/\s+/g, " ").trim();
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
      summary: summary.length > 340 ? `${summary.slice(0, 337)}…` : summary,
      fixedVersion: hit.fixed,
      affectedRange: hit.range,
      references,
      kev: kev ? kev.has(cveId) : false,
      kevDateAdded: kev?.get(cveId) ?? null,
      epss: null,
      epssPercentile: null,
      // Banner server/runtime tidak pernah Terkonfirmasi (backport).
      confidence: mapping.bannerOnly || comp.versionConfidence !== "kuat" ? "kemungkinan" : "terkonfirmasi",
      evidence: comp.evidence,
      sources: ["NVD"],
    });
  }
  return out;
}

// Gabung temuan komponen+CVE yang sama dari OSV/GHSA/WPVulnerability/NVD:
// sumber, alias, dan referensi digabungkan; keyakinan tertinggi yang
// didukung bukti dipertahankan; field kosong dilengkapi dari sumber lain.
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
    if (f.confidence === "terkonfirmasi") existing.confidence = "terkonfirmasi";
    existing.cvss = existing.cvss ?? f.cvss;
    existing.cvssVector = existing.cvssVector ?? f.cvssVector;
    existing.severityLabel = existing.severityLabel ?? f.severityLabel;
    existing.fixedVersion = existing.fixedVersion ?? f.fixedVersion;
    existing.affectedRange = existing.affectedRange ?? f.affectedRange;
    if ((f.summary?.length ?? 0) > (existing.summary?.length ?? 0)) existing.summary = f.summary;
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
  // Jaring pengaman versi Three.js: revisi polos (160) bukan versi npm.
  for (const c of partial.components) {
    if (c.name === "Three.js" && c.version && /^\d+$/.test(c.version)) {
      c.version = `0.${c.version}.0`;
    }
  }
  const checkable = partial.components.filter(
    (c) =>
      c.npmPackage &&
      c.version &&
      // Paket npm ckeditor4 hanya sah untuk CKEditor 4; v5+ tidak diklaim.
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
          // OSV mengagregasi GitHub Advisory Database: alias GHSA
          // ditampilkan eksplisit dan sumber dilabeli apa adanya.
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
              rangeParts.push(aff.versions.length <= 6 ? aff.versions.join(", ") : `${aff.versions.slice(0, 6).join(", ")} … (${aff.versions.length} versi)`);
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
            summary: vuln.summary ?? "Detail dampak tidak disediakan sumber data.",
            fixedVersion: fixed,
            affectedRange: rangeParts.length ? [...new Set(rangeParts)].join("; ") : null,
            references,
            kev: kev ? kev.has(cveId) : false,
            kevDateAdded: kev?.get(cveId) ?? null,
            epss: null,
            epssPercentile: null,
            confidence: comp.versionConfidence === "kuat" ? "terkonfirmasi" : "kemungkinan",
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
  if (osvFailed) notes.push("Sebagian pencocokan CVE ke OSV gagal; hasil bisa belum lengkap. Coba scan ulang.");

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
    notes.push("Sebagian pencocokan advisory WordPress/PHP/server ke WPVulnerability gagal; hasil bisa belum lengkap. Coba scan ulang.");
  }

  // NVD untuk komponen non-ekosistem berpeta CPE (serial, rate limit
  // sopan, cache 24 jam). Kegagalan NVD tidak menghapus hasil sumber lain.
  let nvdFailed = false;
  const nvdComponents = partial.components.filter((c) => cpeForComponent(c)).slice(0, 6);
  for (const comp of nvdComponents) {
    const mapping = cpeForComponent(comp)!;
    try {
      const vulns = await queryNvd(mapping.cpe, opts?.nvdCache);
      findings.push(...nvdFindings(comp, vulns, kev));
      comp.checkedCve = true;
      if (mapping.bannerOnly && comp.note?.includes("belum tersedia")) {
        comp.note = "Versi dari banner saja; dicocokkan ke NVD, maksimal Kemungkinan karena patch backport distro bisa membuat CVE tidak berlaku.";
      }
    } catch {
      nvdFailed = true;
    }
  }
  if (nvdFailed) {
    notes.push("Sebagian pencocokan CVE ke NVD gagal (rate limit/jaringan); hasil bisa belum lengkap. Coba scan ulang.");
  }

  // Dedupe per komponen+CVE lintas sumber (OSV/GHSA/WPVulnerability/NVD)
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
    notes.push("Data EPSS tidak bisa diambil saat scan ini; temuan tampil tanpa skor EPSS.");
  }
  if (kev === null) {
    notes.push("Katalog CISA KEV tidak bisa diambil saat scan ini; status eksploitasi aktif tidak ditampilkan.");
  }

  deduped.sort((x, y) => {
    if (x.kev !== y.kev) return x.kev ? -1 : 1;
    if ((y.cvss ?? -1) !== (x.cvss ?? -1)) return (y.cvss ?? -1) - (x.cvss ?? -1);
    return (y.epss ?? -1) - (x.epss ?? -1);
  });

  // Urutan stack: framework, CMS, plugin/theme, library, build tool,
  // runtime, server, script pihak ketiga; nama sebagai penentu seri.
  const kindRank: Record<Component["kind"], number> = {
    framework: 0, cms: 1, plugin: 2, theme: 3, library: 4, build: 5, runtime: 6, server: 7, script: 8,
  };
  partial.components.sort(
    (a, b) => kindRank[a.kind] - kindRank[b.kind] || a.name.localeCompare(b.name),
  );

  // Aman hanya bila semua komponen inti berhasil dicocokkan CVE-nya.
  // Script pihak ketiga dan build tool tidak punya vonis CVE sendiri;
  // server di balik CDN, theme tanpa versi, dsb. menahan vonis di Belum.
  const coreKinds: Component["kind"][] = ["server", "runtime", "cms", "plugin", "theme", "framework", "library"];
  const uncheckedCore = partial.components.some((c) => coreKinds.includes(c.kind) && !c.checkedCve);
  const anyChecked = partial.components.some((c) => c.checkedCve);
  // Laporan parsial tidak pernah divonis selain Belum terverifikasi:
  // halaman utama tidak terbaca, temuan banner (bila ada) tetap
  // Kemungkinan dan tidak mengangkat vonis.
  const verdict = partial.partialReport
    ? "belum"
    : deduped.some((f) => f.confidence === "terkonfirmasi")
    ? "bahaya"
    : deduped.length > 0
      ? "kemungkinan"
      : uncheckedCore || !anyChecked
        ? "belum"
        : "aman";

  if (partial.deepScan && partial.ownerVerified) {
    notes.push(
      `Scan dalam mode pemilik terverifikasi (${partial.ownerVerified.domain}, bukti ${partial.ownerVerified.method}): inventaris aset lebih besar dan sampai 30 halaman sitemap diperiksa atas izin pemilik domain. User agent tetap jujur "${UA}", tanpa menyamar, tanpa bypass WAF, tanpa brute force, dan versi plugin/theme hanya dari slug yang sudah terdeteksi di HTML.`,
    );
  }
  if (partial.render?.rendered) {
    notes.push(
      `Halaman utama dirender sungguhan dengan Chromium headless (user agent jujur "${UA}", ${partial.render.requests} request diintersep dan divalidasi anti-SSRF, ${partial.render.blockedRequests} diblokir, ${partial.render.runtimeAssets} aset runtime terbaca). Marker framework dan versi hanya diklaim dari DOM/global hasil render yang terbaca.`,
    );
  } else if (partial.render?.note) {
    notes.push(partial.render.note);
  }
  if (partial.bundleAnalysis && (partial.bundleAnalysis.bundlesChecked > 0 || partial.bundleAnalysis.inlineChecked > 0)) {
    notes.push(
      partial.render?.rendered
        ? `Analisis bundle JS melengkapi render (${partial.bundleAnalysis.bundlesChecked} bundle, ${partial.bundleAnalysis.inlineChecked} script inline, ${partial.bundleAnalysis.sourceMapsChecked} source map publik). Versi hanya diklaim bila terbaca dari pola khas di bundle atau DOM hasil render.`
        : `Framework/library SPA dideteksi lewat analisis bundle JS (${partial.bundleAnalysis.bundlesChecked} bundle, ${partial.bundleAnalysis.inlineChecked} script inline, ${partial.bundleAnalysis.sourceMapsChecked} source map publik), bukan render browser: JavaScript target tidak dijalankan pada scan ini. Versi hanya diklaim bila terbaca dari pola khas di bundle; library di bundle tanpa versi terbaca tetap belum terverifikasi.`,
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

// ---------- Pantauan: cocokkan ulang stack tersimpan & webhook alert ----------

// Pemeriksaan pantauan tidak menyentuh target sama sekali: komponen
// berversi dari baseline dicocokkan ulang ke OSV/WPVulnerability/KEV/EPSS.
// checkedCve direset agar kegagalan sumber tidak mewarisi status lama.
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
    publicSurface: baseline.publicSurface ?? null,
    render: baseline.render ?? null,
    components: baseline.components.map((c) => ({ ...c, checkedCve: false })),
    assetChecks: [],
    wpEvidence: [],
    notes: [
      ...baseline.notes.filter((n) => !n.startsWith("Pemeriksaan pantauan")),
      `Pemeriksaan pantauan ${new Date().toISOString().slice(0, 10)}: CVE dicocokkan ulang untuk stack tersimpan dari scan terakhir, tanpa scan ulang ke target. Perubahan stack di situs perlu scan manual.`,
    ],
  };
  const result = await stageMatchCves(partial, kev, opts);
  result.subdomains = baseline.subdomains ?? null;
  return result;
}

// Webhook alert milik pemilik: wajib HTTPS publik, lolos validasi
// anti-SSRF yang sama dengan target scan. Redirect tidak diikuti agar
// webhook tidak bisa memantulkan POST ke alamat non-publik.
export async function validateWebhookUrl(input: string, resolve: DnsResolver): Promise<URL> {
  const raw = input.trim();
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ScanError("URL webhook tidak valid. Tempel URL webhook HTTPS lengkap dari Telegram/Discord/Slack milikmu.");
  }
  if (url.protocol !== "https:") {
    throw new ScanError("Webhook harus HTTPS. URL http ditolak.");
  }
  if (url.username || url.password) {
    throw new ScanError("URL webhook dengan kredensial tidak diterima.");
  }
  const host = url.hostname.toLowerCase();
  const blockedSuffix = [".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".intranet"];
  if (!host || host === "localhost" || blockedSuffix.some((s) => host.endsWith(s))) {
    throw new ScanError("Host webhook adalah target non-publik, ditolak.");
  }
  const isIpLiteral = ipv4Parts(host) !== null || host.includes(":");
  if (isIpLiteral) {
    if (isPrivateIp(host, false)) {
      throw new ScanError("Alamat webhook non-publik, ditolak demi keamanan.");
    }
  } else if (!host.includes(".")) {
    throw new ScanError("Host webhook bukan domain publik (tidak ada titik).");
  }
  await assertPublicHost(url, resolve);
  return url;
}

export async function sendWebhookAlert(
  webhookUrl: string,
  payload: Record<string, unknown>,
  resolve: DnsResolver,
): Promise<{ ok: boolean; status: number | null; error: string | null }> {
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
    // Resolusi ulang setelah kirim: deteksi rebinding seperti safeFetch.
    await assertPublicHost(url, resolve);
    if (res.status >= 200 && res.status < 300) return { ok: true, status: res.status, error: null };
    return {
      ok: false,
      status: res.status,
      error:
        res.status >= 300 && res.status < 400
          ? "Webhook menjawab redirect; redirect tidak diikuti demi keamanan."
          : `Webhook menjawab HTTP ${res.status}.`,
    };
  } catch (e) {
    return {
      ok: false,
      status: null,
      error: e instanceof ScanError ? e.message : "Webhook tidak bisa dihubungi (timeout atau koneksi ditolak).",
    };
  }
}

// ---------- Permukaan subdomain dari CT log (crt.sh) ----------
// Nama subdomain hanya dari sertifikat yang pernah terbit di
// Certificate Transparency log publik. Tanpa tebakan nama, tanpa
// enumerasi DNS, tanpa port scan. crt.sh dikenal lambat dan kadang
// membalas 502: satu retry hanya untuk kegagalan cepat, timeout
// 40 detik per percobaan (crt.sh teramati 37-41 detik saat sukses),
// hasil sukses di-cache pemanggil 24 jam.
// Kegagalan dilaporkan jujur dan tidak menggagalkan scan utama.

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

// Parse murni entri CT log crt.sh (tanpa jaringan, bisa diuji):
// dedupe, wildcard dan alamat email dibuang, hanya subdomain sah dari
// domain target yang dipertahankan (domain itu sendiri bukan subdomain).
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
  let lastError = "crt.sh tidak bisa dihubungi saat ini.";
  for (let attempt = 0; attempt < 2; attempt++) {
    const started = Date.now();
    try {
      const res = await fetch(url, {
        headers: { "user-agent": UA, accept: "application/json" },
        signal: AbortSignal.timeout(40_000),
      });
      if (!res.ok) {
        lastError = `crt.sh membalas HTTP ${res.status}.`;
        await res.body?.cancel().catch(() => undefined);
        // Retry hanya kegagalan cepat (502 sesaat); yang lambat tidak
        // ditambah beban.
        if (attempt === 0 && Date.now() - started < 10_000) {
          await new Promise((r) => setTimeout(r, 2_000));
          continue;
        }
        break;
      }
      const { body, truncated } = await readCapped(res, 4_000_000);
      if (truncated) {
        throw new ScanError(`Data CT log ${domain} terlalu besar untuk dibaca utuh saat ini.`);
      }
      const rows = JSON.parse(body) as { name_value?: string; common_name?: string }[];
      if (!Array.isArray(rows)) throw new ScanError("Respons crt.sh tidak terbaca sebagai daftar sertifikat.");
      const sorted = parseCtEntries(rows, domain);
      return { names: sorted, totalFound: sorted.length };
    } catch (e) {
      if (e instanceof ScanError) throw e;
      lastError =
        e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError")
          ? "crt.sh tidak merespons dalam 40 detik (layanan CT log sedang lambat)."
          : "crt.sh tidak bisa dihubungi saat ini.";
      break;
    }
  }
  throw new ScanError(lastError);
}

// Pemeriksaan permukaan ringan satu subdomain: satu GET halaman utama
// lewat safeFetch anti-SSRF yang sama. Stack ringkas hanya dari
// header/HTML awal; tidak ada klaim CVE di sini.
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
          ? "Menolak diambil (HTTP 403) — kemungkinan WAF/proteksi bot; stack belum terverifikasi."
          : page.status === 401
            ? "Meminta autentikasi (HTTP 401)."
            : `Membalas HTTP ${page.status}.`;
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
      e instanceof ScanError && e.message.includes("tidak bisa di-resolve")
        ? "Tidak resolve di DNS — subdomain mungkin sudah mati, sertifikatnya saja yang tercatat di CT log."
        : e instanceof ScanError
          ? e.message
          : "Tidak bisa dihubungi saat pemeriksaan ini.";
    return entry;
  }
}

export async function checkSubdomainSurface(
  names: string[],
  resolve: DnsResolver,
): Promise<SubdomainEntry[]> {
  const entries: SubdomainEntry[] = [];
  // Per batch 8 agar sopan ke infrastruktur pemilik domain.
  for (let start = 0; start < names.length; start += 8) {
    entries.push(...(await Promise.all(names.slice(start, start + 8).map((n) => checkOneSubdomain(n, resolve)))));
  }
  for (const entry of entries) {
    const interest = rankSubdomainInterest(entry);
    entry.interesting = interest.interesting;
    entry.interestReasons = interest.reasons;
  }
  // Yang menarik tampil dulu, urutan CT dipertahankan di dalam kelompok.
  return entries.sort((a, b) => Number(b.interesting ?? false) - Number(a.interesting ?? false));
}
