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
}

export interface Finding {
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
}

export interface ThirdPartyScript {
  host: string;
  count: number;
  sriCount: number;
  example: string;
}

export interface ScanResult {
  target: string;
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
  verdict: "bahaya" | "kemungkinan" | "aman" | "belum";
  findings: Finding[];
  components: Component[];
  notes: string[];
  kevChecked: boolean;
  epssChecked: boolean;
}

export interface PartialScan {
  target: string;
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
  components: Component[];
  assetChecks: AssetCheck[];
  notes: string[];
}

export interface AssetCheck {
  type: "js-banner" | "css-banner" | "wp-readme" | "wp-theme-css" | "wp-json";
  url: string;
  componentName: string;
}

export class ScanError extends Error {}

const UA = "CELAH prototype";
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
  // 198.18.0.0/15: placeholder DNS proxy egress di lingkungan runtime;
  // bukan target privat nyata, tapi IP literal di rentang ini tetap ditolak.
  if (a === 198 && (b === 18 || b === 19)) return !allowProxyPlaceholder;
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
  opts: { maxBytes: number; timeoutMs: number; maxRedirects?: number },
): Promise<FetchResult> {
  let url = startUrl;
  const redirectChain: { url: string; status: number }[] = [];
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
        headers: { "user-agent": UA, accept: "text/html,application/xhtml+xml,text/css,text/javascript,application/json,*/*;q=0.5" },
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
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get("location");
      if (!location) {
        const { body, bytes, truncated } = await readCapped(res, opts.maxBytes);
        return { url: url.toString(), status: res.status, headers: res.headers, body, bytes, truncated, redirectChain };
      }
      if (hop === maxRedirects) throw new ScanError("Terlalu banyak redirect dari target.");
      url = new URL(location, url);
      continue;
    }
    const { body, bytes, truncated } = await readCapped(res, opts.maxBytes);
    return { url: url.toString(), status: res.status, headers: res.headers, body, bytes, truncated, redirectChain };
  }
  throw new ScanError("Terlalu banyak redirect dari target.");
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

const NO_CVE_NOTE = (name: string) => `Pencocokan CVE ${name} belum tersedia di prototype ini.`;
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
    Object.assign(existing, comp, { npmPackage });
  } else if (!existing.npmPackage && comp.npmPackage) {
    existing.npmPackage = comp.npmPackage;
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
] as const;

export async function stageFetchHomepage(targetInput: string, resolve: DnsResolver): Promise<PartialScan> {
  const startedAtMs = Date.now();
  const target = parseTarget(targetInput);
  const page = await safeFetch(target, resolve, { maxBytes: 1_500_000, timeoutMs: 12_000 });
  if (page.status >= 400) {
    throw new ScanError(`${target.hostname} membalas HTTP ${page.status}. Halaman utama tidak bisa diambil untuk di-scan.`);
  }
  const finalUrl = new URL(page.url);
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
        }
      }
    } catch { faviconData = null; }
  }
  const securityHeaders: SecurityHeader[] = SECURITY_HEADERS.map((name) => {
    const value = page.headers.get(name);
    return { name, present: value !== null, value: value ? value.slice(0, 220) : null };
  });
  const components: Component[] = [];
  const assetChecks: AssetCheck[] = [];
  const notes: string[] = [];

  // Header server / runtime
  const server = page.headers.get("server");
  if (server && !/^cloudflare$/i.test(server.trim())) {
    const m = server.match(/^([A-Za-z][\w.-]*?)(?:\/(\d+\.\d+(?:\.\d+)?))?(?:\s|$)/);
    const name = m?.[1] ?? server;
    const version = m?.[2] ?? null;
    upsertComponent(components, {
      name: prettySlug(name.toLowerCase()),
      kind: "server",
      version,
      versionConfidence: version ? "sedang" : "tidak diketahui",
      evidence: `Header Server: ${server}`,
      npmPackage: null,
      note: version
        ? "Versi dari banner server saja; patch backport distro bisa membuat CVE tidak berlaku, jadi tidak diklaim terkonfirmasi."
        : "Banner tidak menyebut versi.",
      checkedCve: false,
    });
  }
  if (page.headers.get("cf-ray")) {
    upsertComponent(components, {
      name: "Cloudflare",
      kind: "server",
      version: null,
      versionConfidence: "tidak diketahui",
      evidence: "Header CF-Ray hadir; origin di belakang Cloudflare",
      npmPackage: null,
      note: "Server origin tersembunyi di balik CDN, lapisannya belum terverifikasi.",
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
        note: "Versi dari header saja; pencocokan CVE PHP belum tersedia di prototype ini.",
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
        name: poweredBy.split("/")[0] ?? poweredBy,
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
  const setCookie = page.headers.get("set-cookie") ?? "";
  const cookieSignals: { rx: RegExp; name: string; kind: Component["kind"]; evidence: string }[] = [
    { rx: /laravel_session/i, name: "Laravel", kind: "framework", evidence: "Cookie laravel_session" },
    { rx: /(?:^|[,;]\s*)ci_session=/i, name: "CodeIgniter", kind: "framework", evidence: "Cookie ci_session" },
    { rx: /(?:^|[,;]\s*)csrftoken=/i, name: "Django", kind: "framework", evidence: "Cookie csrftoken" },
    { rx: /ASP\.NET_SessionId/i, name: "ASP.NET", kind: "framework", evidence: "Cookie ASP.NET_SessionId" },
    { rx: /(?:^|[,;]\s*)_shopify_[ys]=/i, name: "Shopify", kind: "cms", evidence: "Cookie _shopify_y/_shopify_s" },
    { rx: /mage-cache-sessid/i, name: "Magento", kind: "cms", evidence: "Cookie mage-cache-sessid" },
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

  // Meta generator
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1]
    ?? html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i)?.[1];
  let wordpressSeen = false;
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
    ];
    const known = knownGen.find((k) => k.rx.test(generator.trim()));
    const genVersion = generator.match(/\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?/)?.[0] ?? null;
    if (known) {
      if (known.name === "WordPress") wordpressSeen = true;
      upsertComponent(components, {
        name: known.name,
        kind: known.kind,
        version: genVersion,
        versionConfidence: genVersion ? "sedang" : "tidak diketahui",
        evidence: `Meta generator: ${generator}`,
        npmPackage: known.npm,
        note: genVersion && !known.npm ? NO_CVE_NOTE(known.name) : genVersion ? null : NO_VERSION_NOTE,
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
  const assetUrls: { url: URL; tag: string; integrity: boolean; rel: string }[] = [];
  const tagRx = /<(script|link)\b[^>]*>/gi;
  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = tagRx.exec(html)) !== null && assetUrls.length < 300) {
    const tag = tagMatch[0];
    const ref = tag.match(/\b(?:src|href)=["']([^"']+)["']/i)?.[1];
    if (!ref || ref.startsWith("data:") || ref.startsWith("blob:")) continue;
    try {
      assetUrls.push({
        url: new URL(ref, finalUrl),
        tag: tagMatch[1]!.toLowerCase(),
        integrity: /\bintegrity=/i.test(tag),
        rel: (tag.match(/\brel=["']([^"']+)["']/i)?.[1] ?? "").toLowerCase(),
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
    const ver = asset.url.searchParams.get("ver");
    const verClean = ver && /^\d+\.\d+(\.\d+)?$/.test(ver) ? ver : null;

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
        upsertComponent(components, {
          name: "WordPress",
          kind: "cms",
          version: verClean,
          versionConfidence: "sedang",
          evidence: `Query versi aset inti: ${path}?ver=${verClean}`,
          npmPackage: null,
          note: "Pencocokan CVE WordPress belum tersedia di prototype ini.",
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
    if (isCss && cssCandidates.length < 6 && !cssCandidates.includes(asset.url.toString())) {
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
        if (!queued && lib.bannerRx && assetChecks.filter((a) => a.type === "js-banner").length < 14) {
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

  // Marker khas di HTML: atribut/global yang hanya ditulis framework itu.
  // Substring pendek/nama vendor polos tidak dipakai; semua pola di bawah
  // adalah string khas yang panjang.
  const htmlMarkers: {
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
  ];
  for (const marker of htmlMarkers) {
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
  for (const url of cssCandidates.slice(0, 3)) {
    assetChecks.push({ type: "css-banner", url, componentName: "" });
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
    assetChecks.push({ type: "wp-json", url: new URL("/wp-json/", finalUrl).toString(), componentName: "WordPress" });
  }

  for (const [slug, ver] of [...wpPlugins.entries()].slice(0, 12)) {
    upsertComponent(components, {
      name: `Plugin ${prettySlug(slug)}`,
      kind: "plugin",
      version: ver,
      versionConfidence: ver ? "sedang" : "tidak diketahui",
      evidence: ver
        ? `Aset /wp-content/plugins/${slug}/ dengan ?ver=${ver}`
        : `Aset /wp-content/plugins/${slug}/ tanpa versi terbaca`,
      npmPackage: null,
      note: "Pencocokan CVE plugin WordPress belum tersedia di prototype ini.",
      checkedCve: false,
    });
    assetChecks.push({
      type: "wp-readme",
      url: new URL(`/wp-content/plugins/${slug}/readme.txt`, finalUrl).toString(),
      componentName: `Plugin ${prettySlug(slug)}`,
    });
  }
  for (const [slug, ver] of [...wpThemes.entries()].slice(0, 4)) {
    upsertComponent(components, {
      name: `Theme ${prettySlug(slug)}`,
      kind: "theme",
      version: ver,
      versionConfidence: ver ? "sedang" : "tidak diketahui",
      evidence: ver
        ? `Aset /wp-content/themes/${slug}/ dengan ?ver=${ver}`
        : `Aset /wp-content/themes/${slug}/ tanpa versi terbaca`,
      npmPackage: null,
      note: "Pencocokan CVE theme WordPress belum tersedia di prototype ini.",
      checkedCve: false,
    });
    assetChecks.push({
      type: "wp-theme-css",
      url: new URL(`/wp-content/themes/${slug}/style.css`, finalUrl).toString(),
      componentName: `Theme ${prettySlug(slug)}`,
    });
  }

  for (const [host, info] of [...thirdParty.entries()].slice(0, 10)) {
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
    a.type === "js-banner" ? 0 : a.type === "css-banner" ? 1 : a.type === "wp-json" ? 3 : 2;
  const trimmedChecks = [...assetChecks].sort((a, b) => checkRank(a) - checkRank(b)).slice(0, 24);
  return {
    target: target.hostname,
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
    components,
    assetChecks: trimmedChecks,
    notes,
  };
}

// ---------- Fingerprint tahap 2: bukti versi dari aset ----------

export async function stageCheckAssets(partial: PartialScan, resolve: DnsResolver): Promise<PartialScan> {
  const started = Date.now();
  const checks = partial.assetChecks;
  await Promise.all(
    checks.map(async (check) => {
      const comp = partial.components.find((c) => c.name === check.componentName);
      if (!comp && check.type !== "css-banner") return;
      try {
        const url = new URL(check.url);
        const res = await safeFetch(url, resolve, { maxBytes: 262_144, timeoutMs: 8_000, maxRedirects: 3 });
        if (res.status >= 400) return;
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
          }
        } else if (check.type === "wp-theme-css" && comp) {
          const m = res.body.slice(0, 8192).match(/^\s*Version:\s*(\d+\.\d+(?:\.\d+)?)/im);
          if (m?.[1]) {
            comp.version = m[1];
            comp.versionConfidence = "kuat";
            comp.evidence = `Header ${url.pathname} → Version: ${m[1]}`;
          }
        } else if (check.type === "wp-json" && comp) {
          if (res.body.includes('"namespaces"')) {
            comp.evidence = "Endpoint publik /wp-json/ merespons; versi core tidak diumumkan di sana";
          }
        }
      } catch {
        // Aset gagal diambil: bukti tahap 1 tetap dipakai apa adanya.
      }
    }),
  );
  partial.assetChecks = [];
  partial.elapsedMs = (partial.elapsedMs ?? 0) + (Date.now() - started);
  return partial;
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

export async function stageMatchCves(
  partial: PartialScan,
  kev: Map<string, string | null> | null,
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
          });
        }
      } catch {
        osvFailed = true;
      }
    }),
  );
  if (osvFailed) notes.push("Sebagian pencocokan CVE ke OSV gagal; hasil bisa belum lengkap. Coba scan ulang.");

  // Dedupe per komponen+CVE (alias bisa dobel dari beberapa advisory)
  const deduped = [...new Map(findings.map((f) => [`${f.component}|${f.cveId}`, f])).values()];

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

  const uncheckedVersioned = partial.components.some((c) => c.version && !c.checkedCve);
  const anyChecked = partial.components.some((c) => c.checkedCve);
  const verdict = deduped.some((f) => f.confidence === "terkonfirmasi")
    ? "bahaya"
    : deduped.length > 0
      ? "kemungkinan"
      : uncheckedVersioned || !anyChecked
        ? "belum"
        : "aman";

  return {
    target: partial.target,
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
    verdict,
    findings: deduped,
    components: partial.components,
    notes,
    kevChecked: kev !== null,
    epssChecked,
  };
}
