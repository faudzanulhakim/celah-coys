/* CELAH report export: a static SVG badge and a real-text PDF built in
   the browser from actual report data. window.print does not work in
   the Muse iframe, so the PDF is assembled directly as a PDF file.
   Server text arrives as LocalizedText (legacy stored reports may hold
   plain strings and legacy enum codes) and is resolved with pickText /
   the normalize* helpers for the given language, so an English badge
   or PDF carries no Indonesian. The id/en tables below are this
   module's own dictionaries: it cannot import i18n.ts, whose React
   chain must stay out of the standalone badge import path. */

import {
  localeFor, normalizeConfidence, normalizeSurfaceStatus, normalizeVerdict,
  pickText, surfaceScoreLabelText,
  type Lang, type LocalizedText, type VerdictCode,
} from "./lang";
import {
  buildStackInventory, inventoryConfidenceText, inventoryStatusText,
} from "./stackInventory";

export interface ExportFinding {
  component: string;
  version: string;
  cveId: string;
  severityLabel: LocalizedText | string | null;
  cvss: number | null;
  cvssVector: string | null;
  summary: LocalizedText | string;
  fixedVersion: string | null;
  affectedRange: LocalizedText | string | null;
  references: { type: string; url: string }[];
  kev: boolean;
  kevDateAdded: string | null;
  epss: number | null;
  epssPercentile: number | null;
  confidence: string;
  evidence: LocalizedText | string;
  sources?: string[];
  aliases?: string[];
}

export interface ExportComponent {
  name: string;
  kind: string;
  version: string | null;
  versionConfidence: string;
  evidence: LocalizedText | string;
  note: LocalizedText | string | null;
  checkedCve: boolean;
  eol?: LocalizedText | string | null;
}

export interface ExportResult {
  target: string;
  ownerVerified?: {
    domain: string;
    method: "dns-txt" | "well-known" | "meta-tag";
    verifiedAt: string;
    expiresAt: string;
  } | null;
  deepScan?: boolean;
  finalUrl: string;
  httpStatus: number;
  scannedAt: string;
  durationMs: number | null;
  pageTitle: string | null;
  serverHeader: string | null;
  assetCount: number;
  assetChecksCount: number;
  redirectChain: { url: string; status: number }[];
  securityHeaders: { name: string; present: boolean; value: string | null }[];
  tls: {
    issuer: string | null;
    subject: string | null;
    validFrom: string | null;
    validTo: string | null;
    daysLeft: number | null;
    protocol: string | null;
    authorized: boolean;
    san?: string[];
    cipher?: string | null;
  } | null;
  partialReport?: boolean;
  partialReason?: LocalizedText | string | null;
  dns?: {
    host: string; domain: string; a: string[]; aaaa: string[]; cname: string[];
    mx: { exchange: string; priority: number }[];
    spf: string | null; spfAll: string | null;
    dmarc: string | null; dmarcPolicy: string | null; dmarcPct: number | null;
    caa: string[]; txtCount: number; dnssec: boolean | null; dnssecNote: LocalizedText | string | null;
  } | null;
  cookies?: { name: string; secure: boolean; httpOnly: boolean; sameSite: string | null }[];
  cors?: { checked: boolean; problem: boolean; allowOrigin: string | null; allowCredentials: boolean; note: LocalizedText | string } | null;
  mixedContent?: { count: number; examples: string[] } | null;
  cdnWaf?: { name: string; evidence: LocalizedText | string }[];
  surfaceScore?: {
    score: number; label: LocalizedText | string;
    items: { key: string; label: LocalizedText | string; status: string; detail: LocalizedText | string }[];
  } | null;
  bundleAnalysis?: {
    method: string; bundlesChecked: number; inlineChecked: number; sourceMapsChecked: number;
  } | null;
  render?: {
    method: string; rendered: boolean;
    requests: number; blockedRequests: number; runtimeAssets: number; note: LocalizedText | string | null;
  } | null;
  subdomains?: {
    domain: string; source: "crt.sh"; fetchedAt: string; fromCache: boolean;
    totalFound: number; checkedCount: number;
    entries: {
      name: string; checked: boolean; status: number | null; title: string | null;
      server: string | null; cdnWaf: string[]; stack: string[]; note: LocalizedText | string | null;
      interesting?: boolean; interestReasons?: (LocalizedText | string)[];
    }[];
    error: LocalizedText | string | null;
  } | null;
  publicSurface?: {
    robots: { present: boolean; url: string | null; sitemaps: string[]; disallowCount: number; allowCount: number; crawlDelay: string | null } | null;
    manifest: { present: boolean; url: string | null; name: string | null; shortName: string | null; display: string | null; iconCount: number; themeColor: string | null } | null;
    serviceWorker: { present: boolean; url: string | null } | null;
    faviconHash: { algorithm: "sha256"; hash: string; bytes: number; contentType: string } | null;
    sourceMaps: { count: number; examples: string[] };
    apiReferences: { kind: string; method: string | null; url: string; source: LocalizedText | string }[];
  } | null;
  thirdPartyScripts: { host: string; count: number; sriCount: number; example: string }[];
  securityTxt: { present: boolean; url: string | null; contact: string | null; expires: string | null } | null;
  sitemap: { present: boolean; url: string | null; pagesChecked: string[] } | null;
  deepCheck?: {
    findings: {
      id: string; category: string; severity: string; confidence: string;
      title: LocalizedText | string; evidence: LocalizedText | string;
      remediation: LocalizedText | string;
      cwe: string | null; owasp: string | null; ownerOnly: boolean;
    }[];
    priorityQueue: {
      rank: number; kind: string;
      title: LocalizedText | string; reason: LocalizedText | string;
      severity: string; refId: string;
    }[];
    counts: Record<string, number>;
  } | null;
  verdict: string;
  findings: ExportFinding[];
  components: ExportComponent[];
  notes: (LocalizedText | string)[];
}

const VERDICT_WORD: Record<Lang, Record<VerdictCode, string>> = {
  id: {
    danger: "Bahaya",
    possible: "Kemungkinan",
    safe: "Aman",
    unverified: "Belum terverifikasi",
  },
  en: {
    danger: "Danger",
    possible: "Likely affected",
    safe: "Safe",
    unverified: "Unverified",
  },
};

/* Export labels (badge/PDF) follow the UI language; server evidence
   and notes are resolved with pickText for that same language. */
const EXPORT_STRINGS = {
  id: {
    tagline: "Temukan celah CVE di domain publikmu, lengkap dengan buktinya.",
    ownerVerifiedLine: (method: string, expires: string) =>
      `Pemilik terverifikasi — scan dalam atas izin pemilik domain (bukti ${method}, berlaku s.d. ${expires}).`,
    summaryUnverified:
      "Tidak ada CVE cocok dari yang berhasil diperiksa, tetapi ada komponen yang belum bisa dicocokkan ke data CVE, jadi belum bisa dinyatakan aman.",
    summaryNone: "Tidak ada CVE yang cocok dengan komponen berversi yang berhasil diperiksa.",
    summaryCounts: (c: number, p: number, k: number) =>
      `${c} CVE terkonfirmasi, ${p} kemungkinan terdampak${k ? `, ${k} di antaranya dieksploitasi aktif (CISA KEV)` : ""}.`,
    scanSummary: "Ringkasan scan",
    finalUrl: "URL final", httpStatus: "Status HTTP", scanTime: "Waktu scan",
    duration: "Durasi", notRecorded: "tidak tercatat",
    seconds: (n: string) => `${n} detik`,
    server: "Server", notAnnounced: "tidak diumumkan",
    assets: "Aset dirujuk", assetsCount: (n: number) => `${n} aset`,
    assetEvidence: "Bukti aset diperiksa", filesCount: (n: number) => `${n} berkas`,
    none: "tidak ada",
    components: "Komponen terdeteksi", componentsCount: (n: number) => `${n} komponen`,
    reportLink: "Link laporan",
    findings: (n: number) => `Temuan CVE (${n})`,
    noFindings: "Tidak ada temuan CVE pada laporan ini.",
    confidence: { confirmed: "terkonfirmasi", possible: "kemungkinan" },
    kevActive: "KEV dieksploitasi aktif",
    evidence: "Bukti versi", affectedRange: "Rentang terdampak", sources: "Sumber advisory",
    notProvided: "tidak disediakan sumber data",
    scoreUnavailable: "skor tidak tersedia",
    epss: (v: string, pct: string | null) =>
      `${v} probabilitas eksploitasi 30 hari${pct !== null ? ` · persentil ${pct}` : ""}`,
    notAvailable: "tidak tersedia",
    kevListed: (date: string | null) => `terdaftar, dieksploitasi aktif${date ? ` sejak ${date}` : ""}`,
    kevNotListed: "tidak terdaftar",
    fix: "Perbaikan",
    fixText: (c: string, v: string | null) =>
      v ? `update ${c} ke ${v} atau lebih baru, lalu scan ulang` : `update ${c} ke versi terbaru yang tersedia, lalu scan ulang`,
    reference: "Referensi",
    stack: "Inventaris stack",
    stackEmpty: "Tidak ada teknologi yang bisa diidentifikasi dari permukaan publik halaman ini.",
    inventoryIntro: (total: number, versioned: number, unverified: number) =>
      `${total} komponen terdeteksi · ${versioned} berversi terbukti · ${unverified} belum terverifikasi. Versi hanya ditulis bila buktinya terbaca; software yang tidak terekspos ke publik tidak terbaca dari luar.`,
    versionNotExposed: "(versi tidak terekspos)",
    surface: "Permukaan publik",
    tls: "Sertifikat TLS",
    tlsNone: "tidak ada — halaman dilayani lewat HTTP",
    issuerUnreadable: "issuer tidak terbaca",
    expires: (d: string) => `kedaluwarsa ${d}`,
    daysLeft: (n: number) => `sisa ${n} hari`,
    chainUnverified: "rantai sertifikat tidak terverifikasi",
    tlsUnavailable: "tidak bisa diambil saat scan ini",
    secHeaders: (a: number, b: number) => `Header keamanan (${a}/${b})`,
    present: "ada", absent: "tidak ada",
    notRecordedReport: "tidak tercatat di laporan ini",
    contact: "kontak", expiresWord: "kedaluwarsa",
    securityTxtNotFound: "tidak ditemukan di /.well-known/security.txt maupun /security.txt",
    sitemapPages: (n: number) => `${n} halaman publik diperiksa`,
    sitemapNotFound: "tidak ditemukan sitemap publik",
    redirects: "Redirect", noRedirect: "tidak ada redirect",
    thirdParty: "Script pihak ketiga", noneDetected: "tidak ada yang terdeteksi",
    partialFallback: (status: number) => `Target membalas HTTP ${status}; halaman utama tidak terbaca.`,
    surfaceScore: "Skor permukaan (terpisah dari vonis CVE)",
    surfaceStatus: { good: "baik", attention: "perhatian", bad: "buruk", unknown: "tidak diketahui" },
    faviconHash: "Hash favicon", manifestLabel: "Manifest PWA",
    cdnOrigin: "origin tersembunyi, belum terverifikasi",
    emailAuth: "Email (MX/SPF/DMARC)", noneWord: "tidak ada",
    dnssecUnreadable: "tidak bisa dibaca", dnssecActive: "aktif tervalidasi", dnssecInactive: "tidak aktif",
    yes: "ya", no: "tidak",
    mixedNone: "tidak ada aset http:// di halaman https",
    mixedCount: (n: number) => `${n} aset http://`,
    tlsCipher: "Cipher TLS", certSan: "SAN sertifikat",
    scriptsCount: (n: number) => `${n} script`,
    bundleLabel: "Analisis bundle JS",
    bundleLine: (bundles: number, inline: number, maps: number) =>
      `${bundles} bundle, ${inline} script inline, ${maps} source map publik dibaca untuk pola khas framework/library SPA. Ini analisis bundle, bukan render browser: JavaScript target tidak dijalankan.`,
    renderLabel: "Render headless",
    renderLine: (requests: number, blocked: number, assets: number) =>
      `Halaman dirender Chromium headless dengan user agent jujur CELAH: ${requests} request diintersep anti-SSRF, ${blocked} diblokir, ${assets} aset runtime terbaca dari DOM hasil render.`,
    publicSurfaceHeading: "Permukaan API & file publik",
    robotsPresent: (sitemaps: number, disallow: number, allow: number) =>
      `hadir · ${sitemaps} sitemap diumumkan · ${disallow} Disallow · ${allow} Allow`,
    manifestPresent: (name: string, icons: number) => `hadir · ${name} · ${icons} ikon`,
    serviceWorkerPresent: "dirujuk halaman dan terbaca",
    apiRefsNone: "tidak ada referensi API/GraphQL/WebSocket yang dirujuk halaman/bundle",
    apiRefsNote: "Referensi API dicatat dari situs sendiri; endpoint tidak dipanggil CELAH.",
    interesting: "menarik",
    subdomainsHeading: "Permukaan subdomain (CT log crt.sh)",
    ctUnreadable: (error: string) => `CT log belum terbaca: ${error}`,
    subdomainsNone: (domain: string) => `Tidak ada subdomain ${domain} tercatat di CT log crt.sh.`,
    subdomainsIntro: (domain: string, total: number, checked: number) =>
      `${total} subdomain tercatat di sertifikat publik ${domain}; ${checked} teratas dicek permukaan ringannya. CVE subdomain hanya terbukti lewat scan penuh per subdomain.`,
    notConnected: "tidak terhubung",
    ctRecordedUnchecked: "tercatat di CT log, belum dicek ringan",
    deepCheckHeading: "Cek mendalam — awal pentest",
    priorityHeading: "Antrean prioritas — uji ini dulu",
    postureHeading: "Temuan postur",
    severityWord: { critical: "Kritis", high: "Tinggi", medium: "Sedang", low: "Rendah", info: "Info" } as Record<string, string>,
    postureConfidence: { confirmed: "terkonfirmasi", possible: "kemungkinan", candidate: "kandidat" } as Record<string, string>,
    remediation: "Perbaikan",
    ownerOnlyWord: "mode pemilik terverifikasi",
    deepCheckEmpty: "Tidak ada temuan postur dari permukaan yang terbaca scan ini.",
    footerNote:
      "Sumber data: OSV/GHSA, WPVulnerability, NVD, CISA KEV, FIRST EPSS, crt.sh (CT log). Versi hanya dinyatakan dari bukti yang bisa diperiksa; banner server tidak pernah jadi CVE terkonfirmasi.",
    pageFooter: (target: string, page: number, total: number) =>
      `CELAH — laporan ${target} · halaman ${page} dari ${total}`,
  },
  en: {
    tagline: "Find the CVE cracks in your public domain, evidence included.",
    ownerVerifiedLine: (method: string, expires: string) =>
      `Verified owner — deep scan with the domain owner's permission (proof: ${method}, valid until ${expires}).`,
    summaryUnverified:
      "No matching CVE among what could be checked, but some components could not be matched against CVE data, so this cannot be called safe yet.",
    summaryNone: "No CVE matches the versioned components that could be checked.",
    summaryCounts: (c: number, p: number, k: number) =>
      `${c} confirmed CVE${c === 1 ? "" : "s"}, ${p} likely affected${k ? `, ${k} of them actively exploited (CISA KEV)` : ""}.`,
    scanSummary: "Scan summary",
    finalUrl: "Final URL", httpStatus: "HTTP status", scanTime: "Scan time",
    duration: "Duration", notRecorded: "not recorded",
    seconds: (n: string) => `${n} s`,
    server: "Server", notAnnounced: "not announced",
    assets: "Referenced assets", assetsCount: (n: number) => `${n} asset${n === 1 ? "" : "s"}`,
    assetEvidence: "Asset evidence checked", filesCount: (n: number) => `${n} file${n === 1 ? "" : "s"}`,
    none: "none",
    components: "Components detected", componentsCount: (n: number) => `${n} component${n === 1 ? "" : "s"}`,
    reportLink: "Report link",
    findings: (n: number) => `CVE findings (${n})`,
    noFindings: "No CVE findings in this report.",
    confidence: { confirmed: "confirmed", possible: "likely" },
    kevActive: "KEV actively exploited",
    evidence: "Version evidence", affectedRange: "Affected range", sources: "Advisory sources",
    notProvided: "not provided by the data source",
    scoreUnavailable: "score unavailable",
    epss: (v: string, pct: string | null) =>
      `${v} 30-day exploitation probability${pct !== null ? ` · percentile ${pct}` : ""}`,
    notAvailable: "unavailable",
    kevListed: (date: string | null) => `listed, actively exploited${date ? ` since ${date}` : ""}`,
    kevNotListed: "not listed",
    fix: "Fix",
    fixText: (c: string, v: string | null) =>
      v ? `update ${c} to ${v} or newer, then rescan` : `update ${c} to the newest available version, then rescan`,
    reference: "Reference",
    stack: "Stack inventory",
    stackEmpty: "No technology could be identified from this page's public surface.",
    inventoryIntro: (total: number, versioned: number, unverified: number) =>
      `${total} component${total === 1 ? "" : "s"} detected · ${versioned} with proven version${versioned === 1 ? "" : "s"} · ${unverified} unverified. A version is only written when its evidence is readable; software not exposed to the public cannot be read from outside.`,
    versionNotExposed: "(version not exposed)",
    surface: "Public surface",
    tls: "TLS certificate",
    tlsNone: "none — the page is served over HTTP",
    issuerUnreadable: "issuer unreadable",
    expires: (d: string) => `expires ${d}`,
    daysLeft: (n: number) => `${n} day${n === 1 ? "" : "s"} left`,
    chainUnverified: "certificate chain not verified",
    tlsUnavailable: "could not be fetched during this scan",
    secHeaders: (a: number, b: number) => `Security headers (${a}/${b})`,
    present: "present", absent: "missing",
    notRecordedReport: "not recorded in this report",
    contact: "contact", expiresWord: "expires",
    securityTxtNotFound: "not found at /.well-known/security.txt or /security.txt",
    sitemapPages: (n: number) => `${n} public page${n === 1 ? "" : "s"} checked`,
    sitemapNotFound: "no public sitemap found",
    redirects: "Redirects", noRedirect: "no redirects",
    thirdParty: "Third-party scripts", noneDetected: "none detected",
    partialFallback: (status: number) => `The target replied HTTP ${status}; the homepage could not be read.`,
    surfaceScore: "Surface score (separate from the CVE verdict)",
    surfaceStatus: { good: "good", attention: "attention", bad: "poor", unknown: "unknown" },
    faviconHash: "Favicon hash", manifestLabel: "PWA manifest",
    cdnOrigin: "origin hidden, unverified",
    emailAuth: "Email (MX/SPF/DMARC)", noneWord: "none",
    dnssecUnreadable: "could not be read", dnssecActive: "active and validated", dnssecInactive: "not active",
    yes: "yes", no: "no",
    mixedNone: "no http:// assets on the https page",
    mixedCount: (n: number) => `${n} http:// asset${n === 1 ? "" : "s"}`,
    tlsCipher: "TLS cipher", certSan: "Certificate SAN",
    scriptsCount: (n: number) => `${n} script${n === 1 ? "" : "s"}`,
    bundleLabel: "JS bundle analysis",
    bundleLine: (bundles: number, inline: number, maps: number) =>
      `${bundles} bundle${bundles === 1 ? "" : "s"}, ${inline} inline script${inline === 1 ? "" : "s"}, ${maps} public source map${maps === 1 ? "" : "s"} read for distinctive SPA framework/library patterns. This is bundle analysis, not a browser render: the target's JavaScript is never executed.`,
    renderLabel: "Headless render",
    renderLine: (requests: number, blocked: number, assets: number) =>
      `The page was rendered by headless Chromium with CELAH's honest user agent: ${requests} requests intercepted anti-SSRF, ${blocked} blocked, ${assets} runtime assets read from the rendered DOM.`,
    publicSurfaceHeading: "API & public file surface",
    robotsPresent: (sitemaps: number, disallow: number, allow: number) =>
      `present · ${sitemaps} sitemaps announced · ${disallow} Disallow · ${allow} Allow`,
    manifestPresent: (name: string, icons: number) => `present · ${name} · ${icons} icons`,
    serviceWorkerPresent: "referenced by the page and readable",
    apiRefsNone: "no API/GraphQL/WebSocket reference in the page/bundles",
    apiRefsNote: "API references recorded from the site itself; CELAH never calls these endpoints.",
    interesting: "interesting",
    subdomainsHeading: "Subdomain surface (crt.sh CT log)",
    ctUnreadable: (error: string) => `CT log not read yet: ${error}`,
    subdomainsNone: (domain: string) => `No ${domain} subdomain is recorded in the crt.sh CT log.`,
    subdomainsIntro: (domain: string, total: number, checked: number) =>
      `${total} subdomain${total === 1 ? "" : "s"} recorded in public ${domain} certificates; the top ${checked} got a light surface check. Subdomain CVEs are only proven by a full scan per subdomain.`,
    notConnected: "not connected",
    ctRecordedUnchecked: "recorded in CT log, not lightly checked yet",
    deepCheckHeading: "Deep check — pentest starter",
    priorityHeading: "Priority queue — test these first",
    postureHeading: "Posture findings",
    severityWord: { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" } as Record<string, string>,
    postureConfidence: { confirmed: "confirmed", possible: "possible", candidate: "candidate" } as Record<string, string>,
    remediation: "Remediation",
    ownerOnlyWord: "verified-owner mode",
    deepCheckEmpty: "No posture findings from the surface this scan could read.",
    footerNote:
      "Data sources: OSV/GHSA, WPVulnerability, NVD, CISA KEV, FIRST EPSS, crt.sh (CT log). Versions are only stated from checkable evidence; a server banner never becomes a confirmed CVE.",
    pageFooter: (target: string, page: number, total: number) =>
      `CELAH — report for ${target} · page ${page} of ${total}`,
  },
} as const;
const VERDICT_HEX: Record<VerdictCode, string> = {
  danger: "#d92d20",
  possible: "#b54708",
  safe: "#067647",
  unverified: "#5f666d",
};

export function badgeStatusText(result: ExportResult, lang: Lang = "id"): string {
  const verdict = normalizeVerdict(result.verdict);
  const kev = result.findings.filter((f) => f.kev).length;
  if (verdict === "danger" || verdict === "possible") {
    return `${VERDICT_WORD[lang][verdict]} · ${result.findings.length} CVE${kev ? ` · ${kev} KEV` : ""}`;
  }
  return VERDICT_WORD[lang][verdict];
}

function xmlEscape(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

/* Shields-style badge: "CELAH" on the left, verdict + count on the right. */
export function badgeSvg(result: ExportResult, lang: Lang = "id"): string {
  const left = "CELAH";
  const right = badgeStatusText(result, lang);
  const charW = 6.6;
  const leftW = Math.round(left.length * charW + 18);
  const rightW = Math.round(right.length * charW + 18);
  const w = leftW + rightW;
  const color = VERDICT_HEX[normalizeVerdict(result.verdict)];
  const label = `CELAH ${result.target}: ${right}`;
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="24" role="img" aria-label="${xmlEscape(label)}">`,
    `<title>${xmlEscape(label)}</title>`,
    `<clipPath id="r"><rect width="${w}" height="24" rx="6"/></clipPath>`,
    `<g clip-path="url(#r)">`,
    `<rect width="${leftW}" height="24" fill="#16191d"/>`,
    `<rect x="${leftW}" width="${rightW}" height="24" fill="${color}"/>`,
    `</g>`,
    `<g fill="#ffffff" font-family="Verdana, Geneva, sans-serif" font-size="11" text-anchor="middle">`,
    `<text x="${leftW / 2}" y="16" font-weight="bold">${xmlEscape(left)}</text>`,
    `<text x="${leftW + rightW / 2}" y="16">${xmlEscape(right)}</text>`,
    `</g></svg>`,
  ].join("");
}

export function badgeMarkdown(result: ExportResult, shareUrl: string | null, lang: Lang = "id"): string {
  const alt = `CELAH — ${result.target}: ${badgeStatusText(result, lang)}`;
  const img = `![${alt}](celah-badge.svg)`;
  return shareUrl ? `[${img}](${shareUrl})` : img;
}

/* ---------- Pentest starter brief (Markdown) ---------- */
// A handoff brief for authorized manual testing: scope, inventory, CVE
// and posture findings, interesting subdomains, API references, and a
// manual checklist CELAH explicitly does not perform.
export function buildPentestBrief(result: ExportResult, lang: Lang = "en"): string {
  const id = lang === "id";
  const L = {
    title: id ? "Brief awal pentest" : "Pentest starter brief",
    scope: id ? "Ruang lingkup" : "Scope",
    target: "Target",
    finalUrl: id ? "URL final" : "Final URL",
    scannedAt: id ? "Waktu scan" : "Scanned at",
    owner: id ? "Mode pemilik terverifikasi" : "Verified-owner mode",
    publicMode: id
      ? "Mode publik: hanya permukaan publik/dirujuk situs, tanpa payload, brute force, bypass WAF, atau enumerasi direktori."
      : "Public mode: public/site-referenced surface only, no payloads, brute force, WAF bypass, or directory enumeration.",
    inventory: id ? "Inventaris stack" : "Stack inventory",
    cves: id ? "Temuan CVE" : "CVE findings",
    posture: id ? "Temuan postur (cek mendalam)" : "Posture findings (deep check)",
    priority: id ? "Antrean prioritas — uji ini dulu" : "Priority queue — test these first",
    subdomains: id ? "Subdomain menarik" : "Interesting subdomains",
    api: id ? "Referensi API (tidak dipanggil CELAH)" : "API references (never called by CELAH)",
    checklist: id ? "Checklist manual berizin — langkah berikutnya" : "Authorized manual checklist — next steps",
    none: id ? "Tidak ada." : "None.",
    evidence: id ? "Bukti" : "Evidence",
    fix: id ? "Perbaikan" : "Remediation",
    checklistItems: id
      ? [
          "Autentikasi: lockout/rate limit login, MFA, reset password, masa berlaku sesi, logout invalidation.",
          "Otorisasi/IDOR: akses objek milik pengguna lain di setiap endpoint API terujuk, termasuk metode tulis.",
          "Upload file: tipe/ekstensi, penyimpanan di luar web root, nama file, dan eksekusi hasil upload.",
          "Logika bisnis: harga/kuantitas negatif, kupon/diskon bertumpuk, melewati langkah flow multi-step.",
          "Input: XSS/SQLi/SSRF pada parameter yang terpetakan — hanya dengan izin tertulis dan di luar jam sibuk.",
          "API: rate limit, mass assignment, field sensitif di respons, dan versi API lama yang masih hidup.",
        ]
      : [
          "Authentication: login lockout/rate limiting, MFA, password reset, session lifetime, logout invalidation.",
          "Authorization/IDOR: other users' objects on every referenced API endpoint, including write methods.",
          "File upload: type/extension checks, storage outside the web root, file naming, and execution of uploads.",
          "Business logic: negative price/quantity, stacked coupons/discounts, skipping multi-step flow stages.",
          "Input handling: XSS/SQLi/SSRF on mapped parameters — only with written authorization and off peak hours.",
          "API: rate limits, mass assignment, sensitive fields in responses, and old API versions still alive.",
        ],
    checklistNote: id
      ? "CELAH tidak menjalankan pengujian di atas. Jalankan hanya pada target yang kamu miliki atau punya izin tertulis untuk diuji."
      : "CELAH does not perform the testing above. Run it only against targets you own or have written authorization to test.",
  };
  const lines: string[] = [];
  lines.push(`# CELAH — ${L.title}: ${result.target}`, "");
  lines.push(`## ${L.scope}`, "");
  lines.push(`- ${L.target}: ${result.target}`);
  lines.push(`- ${L.finalUrl}: ${result.finalUrl} (HTTP ${result.httpStatus})`);
  lines.push(`- ${L.scannedAt}: ${result.scannedAt}`);
  if (result.ownerVerified) {
    lines.push(`- ${L.owner}: ${result.ownerVerified.domain} (${result.ownerVerified.method})`);
  }
  lines.push(`- ${L.publicMode}`, "");
  const inventory = buildStackInventory(result, lang);
  lines.push(`## ${L.inventory}`, "");
  if (inventory.total === 0) lines.push(L.none, "");
  for (const layer of inventory.layers) {
    lines.push(`### ${layer.label}`, "");
    for (const row of layer.rows) {
      lines.push(`- **${row.name}** ${row.version ?? ""} — ${inventoryStatusText(row, lang)}; ${row.evidence}`);
    }
    lines.push("");
  }
  lines.push(`## ${L.cves}`, "");
  if (result.findings.length === 0) lines.push(L.none, "");
  for (const f of result.findings) {
    lines.push(
      `- **${f.component} ${f.version} — ${f.cveId}** [${f.confidence}${f.kev ? " · KEV" : ""}${f.cvss !== null ? ` · CVSS ${f.cvss.toFixed(1)}` : ""}${f.epss !== null ? ` · EPSS ${f.epss.toFixed(2)}` : ""}] ${pickText(f.summary, lang)}`,
      `  - ${L.evidence}: ${pickText(f.evidence, lang)}`,
      `  - ${L.fix}: ${f.fixedVersion ? `${f.component} ${f.fixedVersion}+` : id ? "update ke versi terbaru" : "update to the newest version"}`,
    );
  }
  if (result.findings.length > 0) lines.push("");
  const dc = result.deepCheck;
  lines.push(`## ${L.priority}`, "");
  if (!dc || dc.priorityQueue.length === 0) lines.push(L.none, "");
  for (const item of dc?.priorityQueue ?? []) {
    lines.push(`${item.rank}. **[${item.severity}] ${pickText(item.title, lang)}** — ${pickText(item.reason, lang)}`);
  }
  if (dc && dc.priorityQueue.length > 0) lines.push("");
  lines.push(`## ${L.posture}`, "");
  if (!dc || dc.findings.length === 0) lines.push(L.none, "");
  for (const f of dc?.findings ?? []) {
    const mapping = [f.cwe, f.owasp].filter(Boolean).join(" · ");
    lines.push(
      `- **[${f.severity} · ${f.confidence}] ${pickText(f.title, lang)}**${mapping ? ` (${mapping})` : ""}`,
      `  - ${L.evidence}: ${pickText(f.evidence, lang)}`,
      `  - ${L.fix}: ${pickText(f.remediation, lang)}`,
    );
  }
  if (dc && dc.findings.length > 0) lines.push("");
  lines.push(`## ${L.subdomains}`, "");
  const interesting = (result.subdomains?.entries ?? []).filter((e) => e.interesting);
  if (interesting.length === 0) lines.push(L.none, "");
  for (const entry of interesting) {
    lines.push(`- **${entry.name}**${entry.status !== null ? ` (HTTP ${entry.status})` : ""}${entry.stack.length ? ` — ${entry.stack.join(" · ")}` : ""}`);
  }
  if (interesting.length > 0) lines.push("");
  lines.push(`## ${L.api}`, "");
  const refs = result.publicSurface?.apiReferences ?? [];
  if (refs.length === 0) lines.push(L.none, "");
  for (const ref of refs) {
    lines.push(`- ${ref.kind.toUpperCase()}${ref.method ? ` ${ref.method}` : ""} ${ref.url}`);
  }
  if (refs.length > 0) lines.push("");
  lines.push(`## ${L.checklist}`, "");
  for (const item of L.checklistItems) lines.push(`- [ ] ${item}`);
  lines.push("", L.checklistNote, "");
  return lines.join("\n");
}

/* ---------- PDF ---------- */

type Rgb = [number, number, number];
interface PdfLine {
  text: string;
  size: number;
  bold?: boolean;
  color?: Rgb;
  gapBefore?: number;
  indent?: number;
}

const INK: Rgb = [0.086, 0.098, 0.114];
const DIM: Rgb = [0.37, 0.4, 0.43];
const VERDICT_RGB: Record<VerdictCode, Rgb> = {
  danger: [0.851, 0.176, 0.125],
  possible: [0.71, 0.278, 0.031],
  safe: [0.024, 0.463, 0.278],
  unverified: [0.37, 0.4, 0.43],
};

/* WinAnsiEncoding: map common characters outside Latin-1, replace the rest with '-'. */
function toWinAnsi(s: string): string {
  const map: Record<string, string> = {
    "—": "\x97", "–": "\x96", "‘": "\x91", "’": "\x92", "“": "\x93", "”": "\x94",
    "…": "\x85", "→": "->", "✓": "v", "▲": "^", "◆": "*", "○": "o",
    "≤": "<=", "≥": ">=", "×": "x", " ": " ",
  };
  let out = "";
  for (const ch of s) {
    if (map[ch] !== undefined) out += map[ch];
    else if (ch.charCodeAt(0) <= 255) out += ch;
    else out += "-";
  }
  return out;
}

function charWidthFactor(ch: string): number {
  if (ch === " ") return 0.28;
  if ("iljtf.,:;|'!()[]".includes(ch)) return 0.32;
  if ("mwMW".includes(ch)) return 0.86;
  if (ch >= "A" && ch <= "Z") return 0.68;
  if (ch >= "0" && ch <= "9") return 0.556;
  return 0.52;
}
function textWidth(s: string, size: number, bold: boolean): number {
  let w = 0;
  for (const ch of s) w += charWidthFactor(ch) * size;
  return bold ? w * 1.04 : w;
}
function wrapText(text: string, maxWidth: number, size: number, bold: boolean): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  if (words.length === 0) return [""];
  const lines: string[] = [];
  let current = "";
  for (const word of words) {
    const candidate = current ? `${current} ${word}` : word;
    if (textWidth(candidate, size, bold) <= maxWidth || !current) {
      // A single word longer than the line width (URL/evidence): hard-wrap it.
      if (!current && textWidth(word, size, bold) > maxWidth) {
        let rest = word;
        while (textWidth(rest, size, bold) > maxWidth) {
          let cut = rest.length;
          while (cut > 1 && textWidth(rest.slice(0, cut), size, bold) > maxWidth) cut -= 1;
          lines.push(rest.slice(0, cut));
          rest = rest.slice(cut);
        }
        current = rest;
      } else {
        current = candidate;
      }
    } else {
      lines.push(current);
      current = word;
    }
  }
  if (current) lines.push(current);
  return lines;
}

const PAGE_W = 595;
const PAGE_H = 842;
const MARGIN = 48;
const CONTENT_W = PAGE_W - MARGIN * 2;

function buildLines(result: ExportResult, shareUrl: string | null, lang: Lang): PdfLine[] {
  const x = EXPORT_STRINGS[lang];
  const lines: PdfLine[] = [];
  const push = (text: string, size: number, opts: Partial<PdfLine> = {}) => {
    const indent = opts.indent ?? 0;
    const parts = wrapText(text, CONTENT_W - indent, size, opts.bold ?? false);
    parts.forEach((part, i) => {
      lines.push({
        text: part, size, bold: opts.bold, color: opts.color ?? INK,
        gapBefore: i === 0 ? (opts.gapBefore ?? 0) : 0, indent,
      });
    });
  };
  const kv = (label: string, value: string) =>
    push(`${label}: ${value}`, 10, { indent: 0 });

  const verdict = normalizeVerdict(result.verdict);
  const confirmed = result.findings.filter(
    (f) => normalizeConfidence(f.confidence) === "confirmed",
  ).length;
  const possible = result.findings.length - confirmed;
  const kevCount = result.findings.filter((f) => f.kev).length;
  const scanned = new Intl.DateTimeFormat(localeFor(lang), {
    day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit",
  }).format(new Date(result.scannedAt));

  push("CELAH.", 26, { bold: true });
  push(x.tagline, 10, { color: DIM, gapBefore: 2 });
  push(`${VERDICT_WORD[lang][verdict]} — ${result.target}`, 20, {
    bold: true, color: VERDICT_RGB[verdict], gapBefore: 18,
  });
  if (result.pageTitle) push(result.pageTitle, 11, { color: DIM, gapBefore: 2 });
  if (result.ownerVerified) {
    push(
      x.ownerVerifiedLine(result.ownerVerified.method, result.ownerVerified.expiresAt.slice(0, 10)),
      11, { bold: true, gapBefore: 4 },
    );
  }
  const summary = result.partialReport
    ? (pickText(result.partialReason, lang) || x.partialFallback(result.httpStatus))
    : verdict === "unverified"
      ? x.summaryUnverified
      : result.findings.length === 0
        ? x.summaryNone
        : x.summaryCounts(confirmed, possible, kevCount);
  push(summary, 11, { gapBefore: 8 });

  push(x.scanSummary, 14, { bold: true, gapBefore: 20 });
  kv(x.finalUrl, result.finalUrl);
  kv(x.httpStatus, String(result.httpStatus));
  kv(x.scanTime, scanned);
  kv(x.duration, result.durationMs === null ? x.notRecorded : x.seconds((result.durationMs / 1000).toFixed(1).replace(".", lang === "id" ? "," : ".")));
  kv(x.server, result.serverHeader ?? x.notAnnounced);
  kv(x.assets, result.assetCount ? x.assetsCount(result.assetCount) : x.notRecorded);
  kv(x.assetEvidence, result.assetChecksCount ? x.filesCount(result.assetChecksCount) : x.none);
  kv(x.components, x.componentsCount(buildStackInventory(result, lang).total));
  if (shareUrl) kv(x.reportLink, shareUrl);

  push(x.findings(result.findings.length), 14, { bold: true, gapBefore: 20 });
  if (result.findings.length === 0) {
    push(x.noFindings, 10.5, { color: DIM });
  }
  result.findings.forEach((f, i) => {
    push(
      `${i + 1}. ${f.component} ${f.version} — ${f.cveId} [${x.confidence[normalizeConfidence(f.confidence)]}]${f.kev ? ` [${x.kevActive}]` : ""}`,
      11.5, { bold: true, gapBefore: 14 },
    );
    push(pickText(f.summary, lang), 10.5, { gapBefore: 3 });
    const detail = (label: string, value: string) =>
      push(`${label}: ${value}`, 9.5, { color: DIM, indent: 14, gapBefore: 2 });
    detail(x.evidence, pickText(f.evidence, lang));
    detail(x.sources, `${(f.sources && f.sources.length > 0 ? f.sources.join(" · ") : "-")}${f.aliases && f.aliases.length > 0 ? ` · ${f.aliases.join(", ")}` : ""}`);
    detail("CVSS", f.cvss !== null
      ? `${f.cvss.toFixed(1)}${pickText(f.severityLabel, lang) ? ` (${pickText(f.severityLabel, lang)})` : ""}${f.cvssVector ? ` · ${f.cvssVector}` : ""}`
      : x.scoreUnavailable);
    detail(x.affectedRange, pickText(f.affectedRange, lang) || x.notProvided);
    detail("EPSS", f.epss !== null
      ? x.epss(f.epss.toFixed(3), f.epssPercentile !== null ? (f.epssPercentile * 100).toFixed(1).replace(".", lang === "id" ? "," : ".") : null)
      : x.notAvailable);
    detail("CISA KEV", f.kev ? x.kevListed(f.kevDateAdded) : x.kevNotListed);
    detail(x.fix, x.fixText(f.component, f.fixedVersion));
    for (const r of f.references) detail(x.reference, `${r.type.toLowerCase()} · ${r.url}`);
  });

  if (result.deepCheck) {
    const dc = result.deepCheck;
    push(x.deepCheckHeading, 14, { bold: true, gapBefore: 20 });
    if (dc.priorityQueue.length > 0) {
      push(x.priorityHeading, 12, { bold: true, gapBefore: 10 });
      for (const item of dc.priorityQueue) {
        push(
          `${item.rank}. [${x.severityWord[item.severity] ?? item.severity}] ${pickText(item.title, lang)}`,
          10.5, { bold: true, gapBefore: 8 },
        );
        push(pickText(item.reason, lang), 9.5, { color: DIM, indent: 14 });
      }
    }
    push(x.postureHeading, 12, { bold: true, gapBefore: 14 });
    if (dc.findings.length === 0) push(x.deepCheckEmpty, 10.5, { color: DIM });
    for (const f of dc.findings) {
      push(
        `[${x.severityWord[f.severity] ?? f.severity} · ${x.postureConfidence[f.confidence] ?? f.confidence}] ${pickText(f.title, lang)}${f.ownerOnly ? ` (${x.ownerOnlyWord})` : ""}`,
        10.5, { bold: true, gapBefore: 8 },
      );
      push(`${x.evidence}: ${pickText(f.evidence, lang)}`, 9.5, { color: DIM, indent: 14 });
      push(`${x.remediation}: ${pickText(f.remediation, lang)}`, 9.5, { color: DIM, indent: 14 });
      const mapping = [f.cwe, f.owasp].filter(Boolean).join(" · ");
      if (mapping) push(mapping, 9.5, { color: DIM, indent: 14 });
    }
  }

  const inventory = buildStackInventory(result, lang);
  push(x.stack, 14, { bold: true, gapBefore: 20 });
  if (inventory.total === 0) {
    push(x.stackEmpty, 10.5, { color: DIM });
  } else {
    push(x.inventoryIntro(inventory.total, inventory.versioned, inventory.unverified), 9.5, { color: DIM });
    for (const layer of inventory.layers) {
      push(`${layer.label} (${layer.rows.length})`, 12, { bold: true, gapBefore: 14 });
      for (const row of layer.rows) {
        push(
          `${row.name} ${row.version ?? x.versionNotExposed} — ${inventoryStatusText(row, lang)}${row.version ? ` (${inventoryConfidenceText(row, lang)})` : ""}`,
          10.5, { bold: true, gapBefore: 8 },
        );
        push(row.evidence, 9.5, { color: DIM, indent: 14 });
        if (row.note) push(row.note, 9.5, { color: DIM, indent: 14 });
        if (row.eol) push(row.eol, 9.5, { color: VERDICT_RGB.possible, indent: 14 });
      }
    }
  }

  push(x.surface, 14, { bold: true, gapBefore: 20 });
  const isHttps = result.finalUrl.startsWith("https:");
  kv(x.tls, !isHttps
    ? x.tlsNone
    : result.tls
      ? `${result.tls.issuer ?? x.issuerUnreadable}${result.tls.protocol ? ` · ${result.tls.protocol}` : ""}${result.tls.validTo ? ` · ${x.expires(result.tls.validTo.slice(0, 10))}` : ""}${result.tls.daysLeft !== null ? ` (${x.daysLeft(result.tls.daysLeft)})` : ""}${result.tls.authorized ? "" : ` · ${x.chainUnverified}`}`
      : x.tlsUnavailable);
  if (result.securityHeaders.length > 0) {
    const present = result.securityHeaders.filter((h) => h.present).length;
    kv(x.secHeaders(present, result.securityHeaders.length),
      result.securityHeaders.map((h) => `${h.present ? x.present : x.absent}: ${h.name}`).join("; "));
  }
  kv("security.txt", result.securityTxt === null
    ? x.notRecordedReport
    : result.securityTxt.present
      ? `${x.present}${result.securityTxt.contact ? ` · ${x.contact} ${result.securityTxt.contact}` : ""}${result.securityTxt.expires ? ` · ${x.expiresWord} ${result.securityTxt.expires}` : ""}`
      : x.securityTxtNotFound);
  kv("Sitemap", result.sitemap === null
    ? x.notRecordedReport
    : result.sitemap.present
      ? `${result.sitemap.url ?? ""} · ${x.sitemapPages(result.sitemap.pagesChecked.length)}`
      : x.sitemapNotFound);
  kv(x.redirects, result.redirectChain.length <= 1
    ? x.noRedirect
    : result.redirectChain.map((h) => `${h.status} ${h.url}`).join(" -> "));
  kv(x.thirdParty, result.thirdPartyScripts.length === 0
    ? x.noneDetected
    : result.thirdPartyScripts.map((s) => `${s.host} (${x.scriptsCount(s.count)}, SRI ${s.sriCount}/${s.count})`).join("; "));
  if (result.surfaceScore) {
    kv(x.surfaceScore,
      `${result.surfaceScore.score}/100 ${surfaceScoreLabelText(result.surfaceScore.label, lang)} — ` +
      result.surfaceScore.items.map((i) =>
        `${pickText(i.label, lang)}: ${x.surfaceStatus[normalizeSurfaceStatus(i.status)]} (${pickText(i.detail, lang)})`,
      ).join("; "));
  }
  if (result.cdnWaf && result.cdnWaf.length > 0) {
    kv("CDN/WAF", result.cdnWaf.map((c) => `${c.name} (${pickText(c.evidence, lang)})`).join("; ") +
      ` — ${x.cdnOrigin}`);
  }
  if (result.dns) {
    const d = result.dns;
    kv("DNS", `${d.host}${d.a.length ? ` A ${d.a.join(", ")}` : ""}${d.aaaa.length ? ` AAAA ${d.aaaa.join(", ")}` : ""}${d.cname.length ? ` CNAME ${d.cname.join(", ")}` : ""}`);
    kv(x.emailAuth,
      `MX ${d.mx.length ? d.mx.map((m) => `${m.priority} ${m.exchange}`).join(", ") : x.noneWord}; ` +
      `SPF ${d.spf ? `${d.spfAll ?? "?"}all` : x.noneWord}; ` +
      `DMARC ${d.dmarc ? `p=${d.dmarcPolicy ?? "?"}${d.dmarcPct !== null ? ` pct=${d.dmarcPct}` : ""}` : x.noneWord}`);
    kv("CAA / DNSSEC",
      `CAA ${d.caa.length ? d.caa.join("; ") : x.noneWord}; DNSSEC ${d.dnssec === null ? x.dnssecUnreadable : d.dnssec ? x.dnssecActive : x.dnssecInactive}${pickText(d.dnssecNote, lang) ? ` — ${pickText(d.dnssecNote, lang)}` : ""}`);
  }
  if (result.cookies && result.cookies.length > 0) {
    kv("Cookie", result.cookies.map((c) =>
      `${c.name} (Secure ${c.secure ? x.yes : x.no}, HttpOnly ${c.httpOnly ? x.yes : x.no}, SameSite ${c.sameSite ?? "-"})`).join("; "));
  }
  if (result.cors) kv("CORS", pickText(result.cors.note, lang));
  if (result.mixedContent) {
    kv("Mixed content", result.mixedContent.count === 0
      ? x.mixedNone
      : `${x.mixedCount(result.mixedContent.count)}: ${result.mixedContent.examples.join(", ")}`);
  }
  if (result.tls?.cipher) kv(x.tlsCipher, result.tls.cipher);
  if (result.tls?.san && result.tls.san.length > 0) kv(x.certSan, result.tls.san.join(", "));
  if (result.render?.rendered) {
    kv(x.renderLabel, x.renderLine(
      result.render.requests, result.render.blockedRequests, result.render.runtimeAssets,
    ));
  }
  if (result.bundleAnalysis) {
    kv(x.bundleLabel, x.bundleLine(
      result.bundleAnalysis.bundlesChecked,
      result.bundleAnalysis.inlineChecked,
      result.bundleAnalysis.sourceMapsChecked,
    ));
  }
  if (result.publicSurface) {
    const ps = result.publicSurface;
    push(x.publicSurfaceHeading, 14, { bold: true, gapBefore: 20 });
    kv("robots.txt", ps.robots?.present
      ? x.robotsPresent(ps.robots.sitemaps.length, ps.robots.disallowCount, ps.robots.allowCount)
      : x.absent);
    kv(x.manifestLabel, ps.manifest?.present
      ? x.manifestPresent(ps.manifest.name ?? ps.manifest.shortName ?? "—", ps.manifest.iconCount)
      : x.absent);
    kv("Service worker", ps.serviceWorker?.present
      ? `${x.serviceWorkerPresent}: ${ps.serviceWorker.url ?? ""}` : x.absent);
    if (ps.faviconHash) kv(x.faviconHash, `sha256:${ps.faviconHash.hash} · ${ps.faviconHash.bytes} B`);
    kv("Source map", `${ps.sourceMaps.count}${ps.sourceMaps.examples.length ? ` · ${ps.sourceMaps.examples.join(", ")}` : ""}`);
    if (ps.apiReferences.length === 0) {
      kv("API", x.apiRefsNone);
    } else {
      for (const ref of ps.apiReferences) {
        kv(`API ${ref.kind.toUpperCase()}${ref.method ? ` ${ref.method}` : ""}`, `${ref.url} · ${pickText(ref.source, lang)}`);
      }
      push(x.apiRefsNote, 9.5, { color: DIM });
    }
  }
  if (result.subdomains) {
    const subs = result.subdomains;
    push(x.subdomainsHeading, 14, { bold: true, gapBefore: 20 });
    if (subs.error) {
      push(x.ctUnreadable(pickText(subs.error, lang)), 9.5, { color: DIM });
    } else if (subs.entries.length === 0) {
      push(x.subdomainsNone(subs.domain), 9.5, { color: DIM });
    } else {
      push(x.subdomainsIntro(subs.domain, subs.totalFound, subs.checkedCount), 9.5, { color: DIM });
      for (const entry of subs.entries) {
        const status = entry.checked
          ? entry.status === null ? x.notConnected : `HTTP ${entry.status}`
          : x.ctRecordedUnchecked;
        push(`${entry.name} — ${status}${entry.interesting ? ` · ${x.interesting}` : ""}${entry.title ? ` · ${entry.title}` : ""}`, 10.5, { bold: true, gapBefore: 8 });
        const detail = [
          entry.stack.length ? entry.stack.join(" · ") : null,
          [entry.server, ...entry.cdnWaf].filter(Boolean).join(" · ") || null,
          entry.interestReasons?.map((r) => pickText(r, lang)).join(" · "),
          pickText(entry.note, lang) || null,
        ].filter(Boolean).join(" — ");
        if (detail) push(detail, 9.5, { color: DIM, indent: 14 });
      }
    }
  }

  for (const note of result.notes) push(pickText(note, lang), 9.5, { color: DIM, gapBefore: 10 });
  push(x.footerNote, 9, { color: DIM, gapBefore: 16 });
  return lines;
}

function escapePdfText(s: string): string {
  return toWinAnsi(s).replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

export function buildReportPdf(result: ExportResult, shareUrl: string | null, lang: Lang = "id"): Uint8Array {
  const lines = buildLines(result, shareUrl, lang);
  // Pagination: one list of text operations per page.
  const pages: string[][] = [];
  let ops: string[] = [];
  let y = PAGE_H - MARGIN;
  const newPage = () => { pages.push(ops); ops = []; y = PAGE_H - MARGIN; };
  for (const line of lines) {
    const lineHeight = line.size * 1.45;
    const needed = (line.gapBefore ?? 0) + lineHeight;
    if (y - needed < MARGIN + 24 && ops.length > 0) newPage();
    y -= (line.gapBefore ?? 0) + line.size;
    const [r, g, b] = line.color ?? INK;
    ops.push(
      `BT /${line.bold ? "F2" : "F1"} ${line.size} Tf ${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg ${MARGIN + (line.indent ?? 0)} ${y.toFixed(1)} Td (${escapePdfText(line.text)}) Tj ET`,
    );
    y -= lineHeight - line.size;
  }
  pages.push(ops);

  const objects: string[] = [];
  const addObject = (body: string): number => { objects.push(body); return objects.length; };
  // 1 catalog, 2 pages, 3 regular font, 4 bold font; pages follow.
  addObject("<< /Type /Catalog /Pages 2 0 R >>");
  addObject(""); // filled in once the pages are known
  addObject("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
  addObject("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>");
  const pageIds: number[] = [];
  pages.forEach((pageOps, i) => {
    const footer = `BT /F1 8.5 Tf 0.37 0.40 0.43 rg ${MARGIN} ${MARGIN - 18} Td (${escapePdfText(EXPORT_STRINGS[lang].pageFooter(result.target, i + 1, pages.length))}) Tj ET`;
    const stream = [...pageOps, footer].join("\n");
    const contentId = addObject(`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
    const pageId = addObject(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W} ${PAGE_H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentId} 0 R >>`,
    );
    pageIds.push(pageId);
  });
  objects[1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pageIds.length} >>`;

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [];
  objects.forEach((body, i) => {
    offsets.push(pdf.length);
    pdf += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xrefAt = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (const off of offsets) pdf += `${String(off).padStart(10, "0")} 00000 n \n`;
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`;

  const bytes = new Uint8Array(pdf.length);
  for (let i = 0; i < pdf.length; i++) bytes[i] = pdf.charCodeAt(i) & 0xff;
  return bytes;
}
