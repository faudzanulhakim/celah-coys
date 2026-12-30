// Mesin scan CELAH: ambil permukaan publik domain, fingerprint stack,
// cocokkan CVE. Tanpa brute force, tanpa payload, tanpa enumerasi direktori.


export type VersionConfidence = "kuat" | "sedang" | "tidak diketahui";

export interface Component {
  name: string;
  kind: "server" | "runtime" | "cms" | "plugin" | "theme" | "library" | "script" | "framework";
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
  type: "js-banner" | "wp-readme" | "wp-theme-css" | "wp-json";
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

const LIBRARIES: { name: string; npm: string; fileRx: RegExp; bannerRx: RegExp }[] = [
  { name: "jQuery", npm: "jquery", fileRx: /jquery[-./@]?(\d+\.\d+(?:\.\d+)?)?/i, bannerRx: /jQuery v(\d+\.\d+(?:\.\d+)?)/ },
  { name: "React", npm: "react", fileRx: /react(?:-dom)?[-./@]?(\d+\.\d+(?:\.\d+)?)?/i, bannerRx: /React v(\d+\.\d+(?:\.\d+)?)/ },
  { name: "Vue", npm: "vue", fileRx: /vue[-./@]?(\d+\.\d+(?:\.\d+)?)?/i, bannerRx: /Vue\.js v(\d+\.\d+(?:\.\d+)?)/ },
  { name: "AngularJS", npm: "angular", fileRx: /angular[-./@]?(\d+\.\d+(?:\.\d+)?)?/i, bannerRx: /AngularJS v(\d+\.\d+(?:\.\d+)?)/ },
  { name: "Lodash", npm: "lodash", fileRx: /lodash[-./@]?(\d+\.\d+(?:\.\d+)?)?/i, bannerRx: /lodash[^\n]{0,40}?(\d+\.\d+\.\d+)/i },
  { name: "Bootstrap", npm: "bootstrap", fileRx: /bootstrap[-./@]?(\d+\.\d+(?:\.\d+)?)?/i, bannerRx: /Bootstrap v(\d+\.\d+(?:\.\d+)?)/ },
];

function upsertComponent(list: Component[], comp: Component): void {
  const existing = list.find((c) => c.name === comp.name && c.kind === comp.kind);
  if (!existing) {
    list.push(comp);
    return;
  }
  const rank = (c: Component) => (c.versionConfidence === "kuat" ? 3 : c.versionConfidence === "sedang" ? 2 : c.version ? 1 : 0);
  if (rank(comp) > rank(existing)) Object.assign(existing, comp);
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
  const setCookie = page.headers.get("set-cookie") ?? "";
  if (/laravel_session/i.test(setCookie)) {
    upsertComponent(components, {
      name: "Laravel",
      kind: "framework",
      version: null,
      versionConfidence: "tidak diketahui",
      evidence: "Cookie laravel_session",
      npmPackage: null,
      note: "Versi tidak terekspos; CVE tidak diklaim.",
      checkedCve: false,
    });
  }

  // Meta generator
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1]
    ?? html.match(/<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i)?.[1];
  let wordpressSeen = false;
  if (generator) {
    const wp = generator.match(/WordPress\s+(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)/i);
    if (wp?.[1]) {
      wordpressSeen = true;
      upsertComponent(components, {
        name: "WordPress",
        kind: "cms",
        version: wp[1],
        versionConfidence: "sedang",
        evidence: `Meta generator: ${generator}`,
        npmPackage: null,
        note: "Pencocokan CVE WordPress belum tersedia di prototype ini.",
        checkedCve: false,
      });
    } else {
      const name = generator.replace(/\s*\d+\.\d+.*$/, "").trim() || generator;
      upsertComponent(components, {
        name,
        kind: "cms",
        version: generator.match(VERSION_RX)?.[0] ?? null,
        versionConfidence: "sedang",
        evidence: `Meta generator: ${generator}`,
        npmPackage: null,
        note: null,
        checkedCve: false,
      });
    }
  }

  // Aset yang dirujuk halaman
  const assetUrls: { url: URL; tag: string; integrity: boolean }[] = [];
  const tagRx = /<(script|link)\b[^>]*>/gi;
  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = tagRx.exec(html)) !== null && assetUrls.length < 300) {
    const tag = tagMatch[0];
    const ref = tag.match(/\b(?:src|href)=["']([^"']+)["']/i)?.[1];
    if (!ref || ref.startsWith("data:") || ref.startsWith("blob:")) continue;
    try {
      assetUrls.push({ url: new URL(ref, finalUrl), tag: tagMatch[1]!.toLowerCase(), integrity: /\bintegrity=/i.test(tag) });
    } catch {
      // abaikan URL aset rusak
    }
  }

  const thirdParty = new Map<string, { count: number; sri: number; example: string }>();
  const wpPlugins = new Map<string, string | null>();
  const wpThemes = new Map<string, string | null>();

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
    if (path.includes("/_next/static/")) {
      upsertComponent(components, {
        name: "Next.js",
        kind: "framework",
        version: null,
        versionConfidence: "tidak diketahui",
        evidence: `Aset ${path}`,
        npmPackage: null,
        note: "Versi tidak terekspos dari aset publik; CVE tidak diklaim.",
        checkedCve: false,
      });
      continue;
    }
    if (path.includes("/_nuxt/")) {
      upsertComponent(components, {
        name: "Nuxt",
        kind: "framework",
        version: null,
        versionConfidence: "tidak diketahui",
        evidence: `Aset ${path}`,
        npmPackage: null,
        note: "Versi tidak terekspos dari aset publik; CVE tidak diklaim.",
        checkedCve: false,
      });
      continue;
    }

    if (asset.tag === "script") {
      const filename = path.split("/").pop() ?? path;
      let matchedLib = false;
      for (const lib of LIBRARIES) {
        const m = `${path}`.match(lib.fileRx);
        // Hindari cocok longgar: nama library harus muncul sebagai segmen/nama file.
        if (m && new RegExp(`(^|[/._-])${lib.npm}([/._@-]|$)`, "i").test(path)) {
          matchedLib = true;
          const version = m[1] && /^\d+\.\d+/.test(m[1]) ? m[1] : null;
          upsertComponent(components, {
            name: lib.name,
            kind: "library",
            version,
            versionConfidence: version ? "sedang" : "tidak diketahui",
            evidence: `Script dimuat: ${asset.url.toString()}`,
            npmPackage: lib.npm,
            note: version ? "Versi dari nama/path file; dikuatkan dari banner file bila terbaca." : null,
            checkedCve: false,
          });
          if (assetChecks.filter((a) => a.type === "js-banner").length < 8) {
            assetChecks.push({ type: "js-banner", url: asset.url.toString(), componentName: lib.name });
          }
          break;
        }
      }
      if (!matchedLib && asset.url.hostname !== finalUrl.hostname) {
        const host = asset.url.hostname;
        const entry = thirdParty.get(host) ?? { count: 0, sri: 0, example: filename };
        entry.count += 1;
        if (asset.integrity) entry.sri += 1;
        thirdParty.set(host, entry);
      }
    }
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

  const trimmedChecks = assetChecks.slice(0, 16);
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
      if (!comp) return;
      try {
        const url = new URL(check.url);
        const res = await safeFetch(url, resolve, { maxBytes: 262_144, timeoutMs: 8_000, maxRedirects: 3 });
        if (res.status >= 400) return;
        if (check.type === "js-banner") {
          const lib = LIBRARIES.find((l) => l.name === check.componentName);
          const m = lib ? res.body.slice(0, 65_536).match(lib.bannerRx) : null;
          if (m?.[1]) {
            comp.version = m[1];
            comp.versionConfidence = "kuat";
            comp.evidence = `Banner versi di file ${url.pathname}: "${m[0]}"`;
            comp.note = null;
          }
        } else if (check.type === "wp-readme") {
          const m = res.body.match(/Stable tag:\s*(\d+\.\d+(?:\.\d+)?)/i);
          if (m?.[1]) {
            comp.version = m[1];
            comp.versionConfidence = "kuat";
            comp.evidence = `${url.pathname} → Stable tag: ${m[1]}`;
          }
        } else if (check.type === "wp-theme-css") {
          const m = res.body.slice(0, 8192).match(/^\s*Version:\s*(\d+\.\d+(?:\.\d+)?)/im);
          if (m?.[1]) {
            comp.version = m[1];
            comp.versionConfidence = "kuat";
            comp.evidence = `Header ${url.pathname} → Version: ${m[1]}`;
          }
        } else if (check.type === "wp-json") {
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
  const checkable = partial.components.filter((c) => c.npmPackage && c.version);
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
