// Lapisan layanan CELAH: transport-agnostic. Server mandiri
// (standalone/server.ts) menyuntikkan database SQLite, resolver DNS, dan
// probe TLS; handler di sini tidak tahu apa-apa soal HTTP atau runtime host.
import { z } from "zod";
import { and, asc, desc, eq } from "drizzle-orm";
import type { BunSQLiteDatabase } from "drizzle-orm/bun-sqlite";
import * as schema from "./schema";
import {
  CELAH_USER_AGENT,
  ScanError,
  applyRenderProbe,
  checkOwnerProof,
  checkSubdomainSurface,
  fetchCtSubdomains,
  fetchDnsSurface,
  fetchKev,
  mergeCdnWafFromDns,
  parseOwnerDomain,
  parseTarget,
  registrableDomain,
  rematchStoredStack,
  sendWebhookAlert,
  stageCheckAssets,
  stageFetchHomepage,
  stageMatchCves,
  validateWebhookUrl,
  type DnsResolver,
  type Finding,
  type NvdCache,
  type OwnerVerifiedInfo,
  type PartialScan,
  type RenderProbe,
  type ScanResult,
  type SubdomainSurface,
  type TlsInfo,
} from "./scanner";

export interface ServiceDeps {
  db: BunSQLiteDatabase<typeof schema>;
  resolveDns: (hostname: string) => Promise<string[]>;
  // address: IP publik hasil DoH untuk memin probe bila resolver lokal
  // hanya memberi placeholder proxy; divalidasi ulang di standalone/net.ts.
  tlsProbe: (hostname: string, address?: string | null) => Promise<TlsInfo | null>;
  // Render headless opsional (standalone CELAH_RENDER=1). Bila tidak
  // disuntikkan, scan memakai analisis bundle dan melabelinya apa adanya.
  renderPage?: (
    url: string,
    resolve: DnsResolver,
  ) => Promise<{ probe: RenderProbe; requests: number; blockedRequests: number }>;
  // Cache respons NVD 24 jam (SQLite standalone).
  nvdCache?: NvdCache;
}
type Deps = ServiceDeps;

const componentSchema = z.object({
  name: z.string(),
  kind: z.enum(["server", "runtime", "cms", "plugin", "theme", "library", "script", "framework", "build"]),
  version: z.string().nullable(),
  versionConfidence: z.enum(["kuat", "sedang", "tidak diketahui"]),
  evidence: z.string(),
  npmPackage: z.string().nullable(),
  note: z.string().nullable(),
  checkedCve: z.boolean(),
  slug: z.string().nullable().optional(),
  eol: z.string().nullable().optional(),
});

const findingSchema = z.object({
  id: z.string(),
  component: z.string(),
  version: z.string(),
  cveId: z.string(),
  severityLabel: z.string().nullable(),
  cvss: z.number().nullable(),
  cvssVector: z.string().nullable(),
  summary: z.string(),
  fixedVersion: z.string().nullable(),
  affectedRange: z.string().nullable(),
  references: z.array(z.object({ type: z.string(), url: z.string() })),
  kev: z.boolean(),
  kevDateAdded: z.string().nullable(),
  epss: z.number().nullable(),
  epssPercentile: z.number().nullable(),
  confidence: z.enum(["terkonfirmasi", "kemungkinan"]),
  evidence: z.string(),
  sources: z.array(z.string()),
  aliases: z.array(z.string()).optional(),
});

const ownerVerifiedSchema = z
  .object({
    domain: z.string(),
    method: z.enum(["dns-txt", "well-known", "meta-tag"]),
    verifiedAt: z.string(),
    expiresAt: z.string(),
  })
  .nullable();

const resultSchema = z.object({
  target: z.string(),
  ownerVerified: ownerVerifiedSchema,
  deepScan: z.boolean(),
  finalUrl: z.string(),
  httpStatus: z.number(),
  scannedAt: z.string(),
  durationMs: z.number().nullable(),
  pageTitle: z.string().nullable(),
  faviconUrl: z.string().nullable(),
  serverHeader: z.string().nullable(),
  assetCount: z.number(),
  assetChecksCount: z.number(),
  redirectChain: z.array(z.object({ url: z.string(), status: z.number() })),
  securityHeaders: z.array(
    z.object({ name: z.string(), present: z.boolean(), value: z.string().nullable() }),
  ),
  tls: z
    .object({
      issuer: z.string().nullable(),
      subject: z.string().nullable(),
      validFrom: z.string().nullable(),
      validTo: z.string().nullable(),
      daysLeft: z.number().nullable(),
      protocol: z.string().nullable(),
      authorized: z.boolean(),
      san: z.array(z.string()).optional(),
      cipher: z.string().nullable().optional(),
    })
    .nullable(),
  thirdPartyScripts: z.array(
    z.object({ host: z.string(), count: z.number(), sriCount: z.number(), example: z.string() }),
  ),
  securityTxt: z
    .object({
      present: z.boolean(),
      url: z.string().nullable(),
      contact: z.string().nullable(),
      expires: z.string().nullable(),
    })
    .nullable(),
  sitemap: z
    .object({ present: z.boolean(), url: z.string().nullable(), pagesChecked: z.array(z.string()) })
    .nullable(),
  partialReport: z.boolean(),
  partialReason: z.string().nullable(),
  dns: z
    .object({
      host: z.string(),
      domain: z.string(),
      a: z.array(z.string()),
      aaaa: z.array(z.string()),
      cname: z.array(z.string()),
      mx: z.array(z.object({ exchange: z.string(), priority: z.number() })),
      spf: z.string().nullable(),
      spfAll: z.string().nullable(),
      dmarc: z.string().nullable(),
      dmarcPolicy: z.string().nullable(),
      dmarcPct: z.number().nullable(),
      caa: z.array(z.string()),
      txtCount: z.number(),
      dnssec: z.boolean().nullable(),
      dnssecNote: z.string().nullable(),
    })
    .nullable(),
  cookies: z.array(
    z.object({ name: z.string(), secure: z.boolean(), httpOnly: z.boolean(), sameSite: z.string().nullable() }),
  ),
  cors: z
    .object({
      checked: z.boolean(),
      problem: z.boolean(),
      allowOrigin: z.string().nullable(),
      allowCredentials: z.boolean(),
      note: z.string(),
    })
    .nullable(),
  mixedContent: z.object({ count: z.number(), examples: z.array(z.string()) }).nullable(),
  cdnWaf: z.array(z.object({ name: z.string(), evidence: z.string() })),
  surfaceScore: z
    .object({
      score: z.number(),
      label: z.string(),
      items: z.array(
        z.object({
          key: z.string(),
          label: z.string(),
          status: z.enum(["baik", "perhatian", "buruk", "tidak diketahui"]),
          detail: z.string(),
        }),
      ),
    })
    .nullable(),
  bundleAnalysis: z
    .object({
      method: z.literal("analisis-bundle"),
      bundlesChecked: z.number(),
      inlineChecked: z.number(),
      sourceMapsChecked: z.number(),
    })
    .nullable(),
  publicSurface: z
    .object({
      robots: z.object({
        present: z.boolean(), url: z.string().nullable(),
        sitemaps: z.array(z.string()), disallowCount: z.number(),
        allowCount: z.number(), crawlDelay: z.string().nullable(),
      }).nullable(),
      manifest: z.object({
        present: z.boolean(), url: z.string().nullable(),
        name: z.string().nullable(), shortName: z.string().nullable(),
        display: z.string().nullable(), iconCount: z.number(),
        themeColor: z.string().nullable(),
      }).nullable(),
      serviceWorker: z.object({ present: z.boolean(), url: z.string().nullable() }).nullable(),
      faviconHash: z.object({
        algorithm: z.literal("sha256"), hash: z.string(),
        bytes: z.number(), contentType: z.string(),
      }).nullable(),
      sourceMaps: z.object({ count: z.number(), examples: z.array(z.string()) }),
      apiReferences: z.array(z.object({
        kind: z.enum(["rest", "graphql", "websocket"]),
        method: z.string().nullable(), url: z.string(), source: z.string(),
      })),
    })
    .nullable(),
  render: z
    .object({
      method: z.enum(["render-headless", "analisis-bundle"]),
      rendered: z.boolean(),
      requests: z.number(),
      blockedRequests: z.number(),
      runtimeAssets: z.number(),
      note: z.string().nullable(),
    })
    .nullable(),
  subdomains: z
    .object({
      domain: z.string(),
      source: z.literal("crt.sh"),
      fetchedAt: z.string(),
      fromCache: z.boolean(),
      totalFound: z.number(),
      checkedCount: z.number(),
      entries: z.array(
        z.object({
          name: z.string(),
          checked: z.boolean(),
          status: z.number().nullable(),
          title: z.string().nullable(),
          server: z.string().nullable(),
          cdnWaf: z.array(z.string()),
          stack: z.array(z.string()),
          note: z.string().nullable(),
          interesting: z.boolean().optional(),
          interestReasons: z.array(z.string()).optional(),
        }),
      ),
      error: z.string().nullable(),
    })
    .nullable(),
  verdict: z.enum(["bahaya", "kemungkinan", "aman", "belum"]),
  findings: z.array(findingSchema),
  components: z.array(componentSchema),
  notes: z.array(z.string()),
  kevChecked: z.boolean(),
  epssChecked: z.boolean(),
});


// Token link laporan: 32 byte acak kriptografis (64 hex). Laporan hanya
// bisa dibuka lewat token ini atau dari riwayat lokal; tidak ada daftar publik.
function newShareToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function ensureShareToken(deps: Deps, row: typeof schema.scans.$inferSelect): Promise<string> {
  if (row.shareToken) return row.shareToken;
  const token = newShareToken();
  const db = deps.db;
  await db.update(schema.scans).set({ shareToken: token }).where(eq(schema.scans.id, row.id));
  return token;
}

function errorMessage(e: unknown): string {
  if (e instanceof ScanError) return e.message;
  return "Scan gagal karena kesalahan tak terduga. Coba lagi.";
}

async function loadPartial(deps: Deps, scanId: number): Promise<{ row: typeof schema.scans.$inferSelect; partial: PartialScan }> {
  const db = deps.db;
  const [row] = await db.select().from(schema.scans).where(eq(schema.scans.id, scanId));
  if (!row || !row.partialJson) throw new ScanError("Sesi scan tidak ditemukan. Mulai scan baru.");
  return { row, partial: JSON.parse(row.partialJson) as PartialScan };
}

function parseKevCache(json: string): Map<string, string | null> {
  const parsed = JSON.parse(json) as unknown;
  if (Array.isArray(parsed)) return new Map(parsed.map((id) => [String(id), null]));
  return new Map(Object.entries(parsed as Record<string, string | null>));
}

async function kevCached(deps: Deps): Promise<Map<string, string | null> | null> {
  const db = deps.db;
  const [cached] = await db.select().from(schema.kevCache).where(eq(schema.kevCache.id, 1));
  const fresh = cached && Date.now() - cached.fetchedAt.getTime() < 24 * 60 * 60 * 1000;
  // Cache format lama (array ID tanpa tanggal) diperbarui agar tanggal KEV terisi.
  const oldFormat = cached ? cached.cveIdsJson.trimStart().startsWith("[") : false;
  if (cached && fresh && !oldFormat) return parseKevCache(cached.cveIdsJson);
  try {
    const kev = await fetchKev();
    const values = { id: 1, cveIdsJson: JSON.stringify(Object.fromEntries(kev)), fetchedAt: new Date() };
    if (cached) {
      await db.update(schema.kevCache).set(values).where(eq(schema.kevCache.id, 1));
    } else {
      await db.insert(schema.kevCache).values(values);
    }
    return kev;
  } catch {
    // Cache lama lebih baik daripada tidak ada, tapi jangan karang status KEV.
    return cached ? parseKevCache(cached.cveIdsJson) : null;
  }
}

// Laporan lama (sebelum detail diperluas) dilengkapi nilai kosong yang jujur.
export function normalizeResult(raw: Partial<ScanResult> & Pick<ScanResult, "target" | "finalUrl" | "httpStatus" | "scannedAt" | "verdict" | "findings" | "components" | "notes" | "kevChecked" | "epssChecked">): ScanResult {
  return {
    ownerVerified: null,
    deepScan: false,
    durationMs: null,
    pageTitle: null,
    serverHeader: null,
    assetCount: 0,
    assetChecksCount: 0,
    redirectChain: [],
    securityHeaders: [],
    thirdPartyScripts: [],
    securityTxt: null,
    sitemap: null,
    partialReport: false,
    partialReason: null,
    dns: null,
    cookies: [],
    cors: null,
    mixedContent: null,
    cdnWaf: [],
    surfaceScore: null,
    bundleAnalysis: null,
    publicSurface: null,
    render: null,
    subdomains: null,
    ...raw,
    tls: raw.tls ? { san: [], cipher: null, ...raw.tls } : null,
    components: raw.components.map((c) => ({ ...c, slug: c.slug ?? null, eol: c.eol ?? null })),
    // Favicon laporan lama berupa URL remote tidak dirender lagi.
    faviconUrl: raw.faviconUrl && !/^https?:\/\//i.test(raw.faviconUrl) ? raw.faviconUrl : null,
    findings: raw.findings.map((f) => {
      const partial = f as Partial<typeof f> & typeof f;
      return {
        ...partial,
        id: partial.id ?? `${partial.component}|${partial.cveId}`,
        cvssVector: partial.cvssVector ?? null,
        affectedRange: partial.affectedRange ?? null,
        references: partial.references ?? [],
        kevDateAdded: partial.kevDateAdded ?? null,
        epssPercentile: partial.epssPercentile ?? null,
        sources: partial.sources ?? [],
        aliases: partial.aliases ?? [],
      };
    }),
  };
}

// ---------- Pantauan domain tanpa login ----------

const tokenSchema = z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/);
const webhookSchema = z.string().trim().max(600).nullable().optional();
const MAX_MONITORS_PER_OWNER = 10;
const MANUAL_CHECK_COOLDOWN_MS = 15 * 60 * 1000;
const REFRESH_MIN_AGE_MS = 12 * 60 * 60 * 1000;

interface MonitorBaseline {
  result: ScanResult;
  findingIds: string[];
  kevIds: string[];
}
interface AlertFinding {
  cveId: string;
  component: string;
  version: string;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  confidence: string;
  fixedVersion: string | null;
  reason: "baru" | "baru-kev";
}
interface MonitorAlert {
  at: string;
  findings: AlertFinding[];
  reportShareToken: string | null;
  webhookStatus: "terkirim" | "gagal" | "tanpa-webhook";
  webhookError: string | null;
  webhookRetries: number;
  payload: Record<string, unknown>;
}

const alertFindingSchema = z.object({
  cveId: z.string(),
  component: z.string(),
  version: z.string(),
  cvss: z.number().nullable(),
  epss: z.number().nullable(),
  kev: z.boolean(),
  confidence: z.string(),
  fixedVersion: z.string().nullable(),
  reason: z.enum(["baru", "baru-kev"]),
});
const monitorSummarySchema = z.object({
  id: z.number(),
  target: z.string(),
  verdict: z.enum(["bahaya", "kemungkinan", "aman", "belum"]).nullable(),
  baselineFindingCount: z.number(),
  componentCount: z.number(),
  versionedCount: z.number(),
  totalNewCount: z.number(),
  webhookHost: z.string().nullable(),
  createdAt: z.string(),
  lastCheckedAt: z.string().nullable(),
  lastAlert: z
    .object({
      at: z.string(),
      findings: z.array(alertFindingSchema),
      reportShareToken: z.string().nullable(),
      webhookStatus: z.enum(["terkirim", "gagal", "tanpa-webhook"]),
      webhookError: z.string().nullable(),
    })
    .nullable(),
});
type MonitorSummary = z.infer<typeof monitorSummarySchema>;
type MonitorRow = typeof schema.monitors.$inferSelect;

function parseBaseline(row: MonitorRow): MonitorBaseline {
  return JSON.parse(row.baselineJson) as MonitorBaseline;
}
function parseAlert(row: MonitorRow): MonitorAlert | null {
  if (!row.lastAlertJson) return null;
  try {
    return JSON.parse(row.lastAlertJson) as MonitorAlert;
  } catch {
    return null;
  }
}
function monitorSummary(row: MonitorRow): MonitorSummary {
  const baseline = parseBaseline(row);
  const alert = parseAlert(row);
  let webhookHost: string | null = null;
  if (row.webhookUrl) {
    try {
      webhookHost = new URL(row.webhookUrl).hostname;
    } catch {
      webhookHost = "tersimpan";
    }
  }
  return {
    id: row.id,
    target: row.target,
    verdict: row.lastVerdict,
    baselineFindingCount: baseline.findingIds.length,
    componentCount: baseline.result.components.length,
    versionedCount: baseline.result.components.filter((c) => c.version).length,
    totalNewCount: row.totalNewCount,
    webhookHost,
    createdAt: row.createdAt.toISOString(),
    lastCheckedAt: row.lastCheckedAt ? row.lastCheckedAt.toISOString() : null,
    lastAlert: alert
      ? {
          at: alert.at,
          findings: alert.findings,
          reportShareToken: alert.reportShareToken,
          webhookStatus: alert.webhookStatus,
          webhookError: alert.webhookError,
        }
      : null,
  };
}

function alertPayload(target: string, findings: AlertFinding[], reportShareToken: string | null): Record<string, unknown> {
  // Token pemilik tidak pernah masuk payload. Yang dikirim hanya token
  // laporan read-only agar penerima bisa membuka laporan alert-nya.
  return {
    event: "celah.cve_baru",
    domain: target,
    checked_at: new Date().toISOString(),
    new_cve_count: findings.length,
    new_findings: findings.map((f) => ({
      cve: f.cveId,
      component: f.component,
      version: f.version,
      cvss: f.cvss,
      epss: f.epss,
      kev: f.kev,
      confidence: f.confidence,
      fixed_version: f.fixedVersion,
      reason: f.reason === "baru-kev" ? "baru masuk CISA KEV" : "CVE baru cocok dengan stack tersimpan",
    })),
    report_token: reportShareToken,
    report_path: reportShareToken ? `?laporan=${reportShareToken}` : null,
  };
}

interface CheckOutcome {
  newFindings: AlertFinding[];
  webhookStatus: "terkirim" | "gagal" | "tanpa-webhook" | "tidak-ada-baru";
  webhookError: string | null;
  incomplete: boolean;
  reportShareToken: string | null;
  checkedAt: string;
}

// Satu pemeriksaan pantauan: cocokkan ulang stack tersimpan ke sumber
// advisory (tanpa menyentuh target), bandingkan dengan baseline, alert
// hanya bila ada CVE baru atau CVE lama baru masuk KEV. Diam bila tidak
// ada yang baru — tidak ada spam webhook.
async function performMonitorCheck(deps: Deps, row: MonitorRow, manual: boolean): Promise<CheckOutcome> {
  const db = deps.db;
  const baseline = parseBaseline(row);
  const kev = await kevCached(deps);
  const rematched = await rematchStoredStack(baseline.result, kev, { nvdCache: deps.nvdCache });
  const incomplete =
    kev === null || rematched.notes.some((n) => n.includes("hasil bisa belum lengkap"));
  const knownIds = new Set(baseline.findingIds);
  const knownKev = new Set(baseline.kevIds);
  const newFindings: AlertFinding[] = rematched.findings
    .filter((f: Finding) => !knownIds.has(f.id) || (f.kev && !knownKev.has(f.id)))
    .map((f: Finding) => ({
      cveId: f.cveId,
      component: f.component,
      version: f.version,
      cvss: f.cvss,
      epss: f.epss,
      kev: f.kev,
      confidence: f.confidence,
      fixedVersion: f.fixedVersion,
      reason: knownIds.has(f.id) ? ("baru-kev" as const) : ("baru" as const),
    }));
  const now = new Date();
  const checkedAt = now.toISOString();
  let alert = parseAlert(row);
  let webhookStatus: CheckOutcome["webhookStatus"] = "tidak-ada-baru";
  let webhookError: string | null = null;
  let reportShareToken: string | null = null;
  let totalNewCount = row.totalNewCount;

  if (newFindings.length > 0) {
    // Laporan alert baru dengan token link read-only sendiri.
    reportShareToken = newShareToken();
    await db.insert(schema.scans).values({
      target: rematched.target,
      finalUrl: rematched.finalUrl,
      status: "done",
      stage: "selesai",
      verdict: rematched.verdict,
      dangerCount: rematched.findings.filter((f) => f.confidence === "terkonfirmasi").length,
      possibleCount: rematched.findings.filter((f) => f.confidence === "kemungkinan").length,
      shareToken: reportShareToken,
      ownerToken: newShareToken(),
      resultJson: JSON.stringify(rematched),
      finishedAt: now,
    });
    const payload = alertPayload(row.target, newFindings, reportShareToken);
    if (row.webhookUrl) {
      const sent = await sendWebhookAlert(row.webhookUrl, payload, deps.resolveDns);
      webhookStatus = sent.ok ? "terkirim" : "gagal";
      webhookError = sent.error;
    } else {
      webhookStatus = "tanpa-webhook";
    }
    alert = {
      at: checkedAt,
      findings: newFindings,
      reportShareToken,
      webhookStatus,
      webhookError,
      webhookRetries: 0,
      payload,
    };
    totalNewCount += newFindings.length;
  } else if (
    alert &&
    alert.webhookStatus === "gagal" &&
    alert.webhookRetries < 5 &&
    row.webhookUrl
  ) {
    // Kiriman webhook alert sebelumnya gagal: coba lagi sekali per
    // pemeriksaan, payload yang sama, tanpa mengarang alert baru.
    const sent = await sendWebhookAlert(row.webhookUrl, alert.payload, deps.resolveDns);
    alert = {
      ...alert,
      webhookStatus: sent.ok ? "terkirim" : "gagal",
      webhookError: sent.error,
      webhookRetries: alert.webhookRetries + 1,
    };
    webhookStatus = sent.ok ? "terkirim" : "gagal";
    webhookError = sent.error;
  }

  // Baseline hanya maju bila pemeriksaan lengkap atau ada temuan baru
  // nyata; kegagalan sumber tidak boleh menghapus temuan yang dikenal.
  const nextBaseline: MonitorBaseline =
    !incomplete || newFindings.length > 0
      ? {
          result: rematched,
          findingIds: [...new Set([...baseline.findingIds, ...rematched.findings.map((f) => f.id)])],
          kevIds: [
            ...new Set([
              ...baseline.kevIds,
              ...rematched.findings.filter((f) => f.kev).map((f) => f.id),
            ]),
          ],
        }
      : baseline;

  await db
    .update(schema.monitors)
    .set({
      baselineJson: JSON.stringify(nextBaseline),
      lastVerdict: rematched.verdict,
      totalNewCount,
      lastAlertJson: alert ? JSON.stringify(alert) : null,
      lastCheckedAt: now,
      lastManualCheckAt: manual ? now : row.lastManualCheckAt,
      updatedAt: now,
    })
    .where(eq(schema.monitors.id, row.id));
  
  return { newFindings, webhookStatus, webhookError, incomplete, reportShareToken, checkedAt };
}

async function loadOwnedMonitor(deps: Deps, ownerToken: string, monitorId: number): Promise<MonitorRow> {
  const db = deps.db;
  const [row] = await db
    .select()
    .from(schema.monitors)
    .where(and(eq(schema.monitors.id, monitorId), eq(schema.monitors.ownerToken, ownerToken)));
  if (!row) throw new ScanError("Pantauan tidak ditemukan untuk token pemilik itu. Token salah atau pantauan sudah berhenti.");
  return row;
}


// ---------- Mode pemilik terverifikasi tanpa login ----------
// Token pemilik rahasia terpisah hidup di browser; server hanya menyimpan
// hash SHA-256-nya. Token bukti sekali pakai juga hanya hash-nya yang
// disimpan dan terikat ke token pemilik pembuat tantangannya, jadi token
// yang bocor tidak bisa dipakai orang lain mengklaim domain yang sama.

const CHALLENGE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const VERIFIED_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const VERIFY_CHECK_COOLDOWN_MS = 15 * 1000;
const VERIFY_MAX_ATTEMPTS = 50;
const CHALLENGE_MAX_PER_DOMAIN_HOUR = 20;
const MAX_VERIFIED_PER_OWNER = 20;
const DEEP_SCAN_COOLDOWN_MS = 60 * 1000;

async function hashToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

const verifiedDomainSchema = z.object({
  id: z.number(),
  domain: z.string(),
  method: z.enum(["dns-txt", "well-known", "meta-tag"]),
  verifiedAt: z.string(),
  expiresAt: z.string(),
  expired: z.boolean(),
});
type VerifiedDomainSummary = z.infer<typeof verifiedDomainSchema>;
type VerifiedRow = typeof schema.verifiedDomains.$inferSelect;

function verifiedSummary(row: VerifiedRow): VerifiedDomainSummary {
  return {
    id: row.id,
    domain: row.domain,
    method: row.method,
    verifiedAt: row.verifiedAt.toISOString(),
    expiresAt: row.expiresAt.toISOString(),
    expired: row.expiresAt.getTime() <= Date.now(),
  };
}

async function loadVerifiedForHost(
  deps: Deps,
  ownerToken: string,
  host: string,
): Promise<{ row: VerifiedRow; info: OwnerVerifiedInfo } | null> {
  const db = deps.db;
  const ownerTokenHash = await hashToken(ownerToken);
  const [row] = await db
    .select()
    .from(schema.verifiedDomains)
    .where(
      and(
        eq(schema.verifiedDomains.ownerTokenHash, ownerTokenHash),
        eq(schema.verifiedDomains.domain, host),
      ),
    );
  if (!row || row.expiresAt.getTime() <= Date.now()) return null;
  return {
    row,
    info: {
      domain: row.domain,
      method: row.method,
      verifiedAt: row.verifiedAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
    },
  };
}


// Helper tipe: request zod menentukan tipe args handler, response zod
// menentukan tipe hasil, tanpa runtime host apa pun.
function defineAction<Req, Res>(def: {
  description: string;
  request: z.ZodType<Req>;
  response: z.ZodType<Res>;
  handler: (args: Req) => Promise<Res>;
}) {
  return def;
}

export function createActions(deps: ServiceDeps) {
  return {
  scanStart: defineAction({
    description: "Tahap 1 scan CELAH: validasi target publik, ambil halaman utama (atau laporan parsial bila target menolak), fingerprint header/CDN-WAF/cookie, DNS & email, dan TLS; scan dalam hanya untuk domain terverifikasi milik token pemilik.",
    request: z.object({
      target: z.string().trim().min(1, "Isi domain atau URL dulu.").max(300),
      verifiedOwnerToken: tokenSchema.nullable().optional(),
      requireOwnerVerified: z.boolean().optional(),
    }),
    response: z.object({
      ok: z.boolean(),
      scanId: z.number().nullable(),
      ownerToken: z.string().nullable(),
      error: z.string().nullable(),
      finalUrl: z.string().nullable(),
      componentCount: z.number(),
    }),
    async handler(args) {
      const db = deps.db;
      try {
        // Scan dalam digerbangi verifikasi kepemilikan: host target harus
        // persis domain yang terverifikasi untuk token pemilik ini dan
        // belum kedaluwarsa. Token salah / domain orang lain ditolak.
        let ownerVerified: OwnerVerifiedInfo | null = null;
        if (args.verifiedOwnerToken || args.requireOwnerVerified) {
          const host = parseTarget(args.target).hostname.toLowerCase().replace(/\.$/, "");
          const verified = args.verifiedOwnerToken
            ? await loadVerifiedForHost(deps, args.verifiedOwnerToken, host)
            : null;
          if (!verified) {
            if (args.requireOwnerVerified) {
              throw new ScanError(
                `${host} belum terverifikasi untuk token pemilik ini (atau verifikasinya kedaluwarsa), jadi scan dalam ditolak. Buktikan kepemilikan di Panel Mode pemilik, atau scan publik biasa tanpa mode pemilik.`,
              );
            }
          } else {
            if (
              verified.row.lastDeepScanAt &&
              Date.now() - verified.row.lastDeepScanAt.getTime() < DEEP_SCAN_COOLDOWN_MS
            ) {
              const waitSec = Math.ceil(
                (DEEP_SCAN_COOLDOWN_MS - (Date.now() - verified.row.lastDeepScanAt.getTime())) / 1000,
              );
              throw new ScanError(`Scan dalam ${host} baru saja jalan. Tunggu ±${waitSec} detik agar servermu tidak dibebani.`);
            }
            await db
              .update(schema.verifiedDomains)
              .set({ lastDeepScanAt: new Date() })
              .where(eq(schema.verifiedDomains.id, verified.row.id));
            ownerVerified = verified.info;
          }
        }
        const partial = await stageFetchHomepage(args.target, deps.resolveDns, {
          deep: Boolean(ownerVerified),
          ownerVerified,
        });
        if (partial.faviconData) {
          // Favicon disimpan inline sebagai data URL di laporan; tidak ada
          // penyimpanan blob eksternal di versi mandiri.
          partial.faviconUrl = `data:${partial.faviconData.contentType};base64,${partial.faviconData.base64}`;
          partial.faviconData = null;
        }
        const final = new URL(partial.finalUrl);
        // DNS/email dibaca dulu (DoH memberi IP asli), lalu probe TLS
        // dipin ke IP itu; keduanya tetap tersedia walau halaman utama
        // ditolak target.
        try {
          partial.dns = await fetchDnsSurface(final.hostname);
          if (partial.dns) mergeCdnWafFromDns(partial);
          else partial.notes.push("Record DNS tidak bisa dibaca saat scan ini.");
        } catch {
          partial.notes.push("Record DNS tidak bisa dibaca saat scan ini.");
        }
        if (final.protocol === "https:") {
          try {
            partial.tls = await deps.tlsProbe(final.hostname, partial.dns?.a[0] ?? null);
            if (!partial.tls) partial.notes.push("Sertifikat TLS tidak bisa diambil saat scan ini.");
          } catch {
            partial.notes.push("Sertifikat TLS tidak bisa diambil saat scan ini.");
          }
        }
        const ownerToken = newShareToken();
        const [row] = await db
          .insert(schema.scans)
          .values({
            target: partial.target,
            finalUrl: partial.finalUrl,
            status: "running",
            stage: "aset",
            shareToken: newShareToken(),
            ownerToken,
            partialJson: JSON.stringify(partial),
          })
          .returning();
        if (!row) throw new Error("insert scan gagal");
        return { ok: true, scanId: row.id, ownerToken, error: null, finalUrl: partial.finalUrl, componentCount: partial.components.length };
      } catch (e) {
        return { ok: false, scanId: null, ownerToken: null, error: errorMessage(e), finalUrl: null, componentCount: 0 };
      }
    },
  }),

  scanAssets: defineAction({
    description: "Tahap 2 scan CELAH: kuatkan bukti versi dari banner file JS, analisis bundle JS dan source map publik, render headless opsional (CELAH_RENDER=1) dengan intersep anti-SSRF, readme plugin/theme/core WordPress, security.txt, halaman sitemap publik, dan satu cek CORS sopan.",
    request: z.object({
      scanId: z.number().int().positive(),
      ownerToken: z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/),
    }),
    response: z.object({ ok: z.boolean(), error: z.string().nullable() }),
    async handler(args) {
      const db = deps.db;
      try {
        const { row, partial } = await loadPartial(deps, args.scanId);
        if (!row.ownerToken || row.ownerToken !== args.ownerToken) {
          throw new ScanError("Sesi scan tidak valid. Mulai scan baru.");
        }
        const updated = await stageCheckAssets(partial, deps.resolveDns);
        // Render headless opsional sesudah analisis bundle: DOM hasil
        // render menguatkan deteksi SPA. Target yang menolak halaman
        // utama (laporan parsial) tidak di-render agar tidak membebani
        // WAF-nya; kegagalan render jatuh ke analisis bundle apa adanya.
        if (deps.renderPage && !updated.partialReport) {
          try {
            const outcome = await deps.renderPage(updated.finalUrl, deps.resolveDns);
            updated.render = {
              method: "render-headless",
              rendered: true,
              requests: outcome.requests,
              blockedRequests: outcome.blockedRequests,
              runtimeAssets: 0,
              note: null,
            };
            applyRenderProbe(updated, outcome.probe);
          } catch (e) {
            updated.render = {
              method: "analisis-bundle",
              rendered: false,
              requests: 0,
              blockedRequests: 0,
              runtimeAssets: 0,
              note: `Render headless tidak berhasil (${e instanceof Error ? e.message : "kesalahan tak terduga"}); deteksi SPA memakai analisis bundle JS, bukan render.`,
            };
          }
        }
        await db
          .update(schema.scans)
          .set({ stage: "cve", partialJson: JSON.stringify(updated) })
          .where(eq(schema.scans.id, args.scanId));
        return { ok: true, error: null };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    },
  }),

  scanFinish: defineAction({
    description: "Tahap 3 scan CELAH: cocokkan komponen berversi ke CVE OSV/GHSA, advisory WPVulnerability (WordPress/PHP/nginx/Apache), dan NVD via peta CPE terkurasi; dedupe lintas sumber; perkaya KEV dan EPSS; simpan laporan.",
    request: z.object({
      scanId: z.number().int().positive(),
      ownerToken: z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/),
    }),
    response: z.object({
      ok: z.boolean(),
      error: z.string().nullable(),
      result: resultSchema.nullable(),
      shareToken: z.string().nullable(),
    }),
    async handler(args) {
      const db = deps.db;
      try {
        const { row, partial } = await loadPartial(deps, args.scanId);
        if (!row.ownerToken || row.ownerToken !== args.ownerToken) {
          throw new ScanError("Sesi scan tidak valid. Mulai scan baru.");
        }
        const kev = await kevCached(deps);
        const result: ScanResult = await stageMatchCves(partial, kev, { nvdCache: deps.nvdCache });
        await db
          .update(schema.scans)
          .set({
            status: "done",
            stage: "selesai",
            verdict: result.verdict,
            dangerCount: result.findings.filter((f) => f.confidence === "terkonfirmasi").length,
            possibleCount: result.findings.filter((f) => f.confidence === "kemungkinan").length,
            resultJson: JSON.stringify(result),
            partialJson: null,
            finishedAt: new Date(),
          })
          .where(eq(schema.scans.id, args.scanId));
        
        const shareToken = await ensureShareToken(deps, row);
        return { ok: true, error: null, result, shareToken };
      } catch (e) {
        return { ok: false, error: errorMessage(e), result: null, shareToken: null };
      }
    },
  }),

  scanSubdomains: defineAction({
    description: "Tahap 4 scan CELAH: baca subdomain publik domain target dari CT log crt.sh (cache 24 jam), periksa permukaan ringan maks 40 teratas, gabungkan ke laporan. Kegagalan crt.sh tidak menggagalkan laporan utama.",
    request: z.object({
      scanId: z.number().int().positive(),
      ownerToken: z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/),
    }),
    response: z.object({
      ok: z.boolean(),
      error: z.string().nullable(),
      result: resultSchema.nullable(),
    }),
    async handler(args) {
      const db = deps.db;
      try {
        const [row] = await db.select().from(schema.scans).where(eq(schema.scans.id, args.scanId));
        if (!row || !row.ownerToken || row.ownerToken !== args.ownerToken || !row.resultJson || row.status !== "done") {
          throw new ScanError("Sesi scan tidak valid. Mulai scan baru.");
        }
        const result = normalizeResult(JSON.parse(row.resultJson) as ScanResult);
        // Permukaan subdomain yang masih segar tidak diminta ulang:
        // crt.sh tidak dibebani dan subdomain tidak dicek berulang.
        const existing = result.subdomains;
        if (
          existing && !existing.error &&
          Date.now() - new Date(existing.fetchedAt).getTime() < 6 * 60 * 60 * 1000
        ) {
          return { ok: true, error: null, result };
        }
        const host = result.target.toLowerCase();
        const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":");
        let surface: SubdomainSurface;
        if (isIp) {
          surface = {
            domain: host, source: "crt.sh", fetchedAt: new Date().toISOString(),
            fromCache: false, totalFound: 0, checkedCount: 0, entries: [],
            error: "Target berupa alamat IP; CT log hanya mencatat nama domain, jadi permukaan subdomain tidak tersedia.",
          };
        } else {
          const domain = registrableDomain(host);
          let names: string[] = [];
          let totalFound = 0;
          let fromCache = false;
          let ctError: string | null = null;
          const [cached] = await db.select().from(schema.ctCache).where(eq(schema.ctCache.domain, domain));
          if (cached && Date.now() - cached.fetchedAt.getTime() < 24 * 60 * 60 * 1000) {
            try {
              names = JSON.parse(cached.namesJson) as string[];
              totalFound = cached.totalFound;
              fromCache = true;
            } catch { names = []; }
          }
          if (!fromCache) {
            try {
              const fetched = await fetchCtSubdomains(domain);
              names = fetched.names;
              totalFound = fetched.totalFound;
              const values = {
                domain,
                namesJson: JSON.stringify(names.slice(0, 500)),
                totalFound,
                fetchedAt: new Date(),
              };
              if (cached) {
                await db.update(schema.ctCache).set(values).where(eq(schema.ctCache.domain, domain));
              } else {
                await db.insert(schema.ctCache).values(values);
              }
            } catch (e) {
              ctError = e instanceof ScanError ? e.message : "crt.sh tidak bisa dihubungi saat ini.";
            }
          }
          if (ctError) {
            surface = {
              domain, source: "crt.sh", fetchedAt: new Date().toISOString(),
              fromCache: false, totalFound: 0, checkedCount: 0, entries: [],
              error: `${ctError} Permukaan subdomain belum terbaca; laporan utama tetap utuh. Scan ulang nanti untuk mencoba lagi.`,
            };
          } else {
            const shown = names.filter((n) => n !== host).slice(0, 50);
            const checked = await checkSubdomainSurface(shown.slice(0, 40), deps.resolveDns);
            const unchecked = shown.slice(40).map((name) => ({
              name, checked: false, status: null, title: null, server: null,
              cdnWaf: [] as string[], stack: [] as string[],
              interesting: /^(admin|login|auth|portal|dashboard|api|dev|staging|test|beta)\./i.test(name),
              interestReasons: /^(admin|login|auth|portal|dashboard|api|dev|staging|test|beta)\./i.test(name)
                ? ["nama subdomain sensitif tercatat di CT log"] : [] as string[],
              note: "Tercatat di CT log; permukaan ringannya belum dicek. Scan penuh untuk detailnya.",
            }));
            surface = {
              domain, source: "crt.sh", fetchedAt: new Date().toISOString(),
              fromCache, totalFound, checkedCount: checked.length,
              entries: [...checked, ...unchecked], error: null,
            };
          }
        }
        result.subdomains = surface;
        await db
          .update(schema.scans)
          .set({ resultJson: JSON.stringify(result) })
          .where(eq(schema.scans.id, args.scanId));
        return { ok: true, error: null, result };
      } catch (e) {
        return { ok: false, error: errorMessage(e), result: null };
      }
    },
  }),


  getScanByToken: defineAction({
    description: "Buka satu laporan CELAH lewat token link berbagi acak, tanpa login. Token salah atau tidak ada mengembalikan null tanpa membocorkan laporan lain.",
    request: z.object({ token: z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/) }),
    response: z.object({
      result: resultSchema.nullable(),
      shareToken: z.string().nullable(),
    }),
    async handler(args) {
      const db = deps.db;
      const [row] = await db
        .select()
        .from(schema.scans)
        .where(eq(schema.scans.shareToken, args.token));
      if (!row?.resultJson || row.status !== "done") {
        return { result: null, shareToken: null };
      }
      return {
        result: normalizeResult(JSON.parse(row.resultJson) as ScanResult),
        shareToken: row.shareToken,
      };
    },
  }),

  deleteScan: defineAction({
    description: "Hapus satu laporan scan CELAH; hanya pemegang token pemilik (bukan token link berbagi) yang bisa menghapusnya.",
    request: z.object({ ownerToken: z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/) }),
    response: z.object({ ok: z.boolean() }),
    async handler(args) {
      const db = deps.db;
      await db.delete(schema.scans).where(eq(schema.scans.ownerToken, args.ownerToken));
      
      return { ok: true };
    },
  }),

  createMonitor: defineAction({
    description: "Mulai pantau domain dari laporan scan ber-token tanpa login: simpan stack dan temuan sebagai baseline, webhook alert opsional, kembalikan token pemilik rahasia.",
    request: z.object({
      shareToken: tokenSchema,
      ownerToken: tokenSchema.nullable().optional(),
      webhookUrl: webhookSchema,
    }),
    response: z.object({
      ok: z.boolean(),
      error: z.string().nullable(),
      existed: z.boolean(),
      ownerToken: z.string().nullable(),
      monitor: monitorSummarySchema.nullable(),
    }),
    async handler(args) {
      const db = deps.db;
      try {
        const [scan] = await db
          .select()
          .from(schema.scans)
          .where(eq(schema.scans.shareToken, args.shareToken));
        if (!scan?.resultJson || scan.status !== "done") {
          throw new ScanError("Laporan scan tidak ditemukan. Scan dulu, lalu pantau dari laporannya.");
        }
        const result = normalizeResult(JSON.parse(scan.resultJson) as ScanResult);
        const webhookUrl = args.webhookUrl?.trim() ? args.webhookUrl.trim() : null;
        if (webhookUrl) await validateWebhookUrl(webhookUrl, deps.resolveDns);
        const ownerToken = args.ownerToken ?? newShareToken();
        const existing = await db
          .select()
          .from(schema.monitors)
          .where(eq(schema.monitors.ownerToken, ownerToken));
        const duplicate = existing.find((m) => m.target === result.target);
        if (duplicate) {
          let row = duplicate;
          if (webhookUrl && webhookUrl !== duplicate.webhookUrl) {
            const [updated] = await db
              .update(schema.monitors)
              .set({ webhookUrl, updatedAt: new Date() })
              .where(eq(schema.monitors.id, duplicate.id))
              .returning();
            if (updated) row = updated;
          }
          return { ok: true, error: null, existed: true, ownerToken, monitor: monitorSummary(row) };
        }
        if (existing.length >= MAX_MONITORS_PER_OWNER) {
          throw new ScanError(`Batas ${MAX_MONITORS_PER_OWNER} domain per token pemilik tercapai. Berhenti memantau salah satu dulu.`);
        }
        const baseline: MonitorBaseline = {
          result,
          findingIds: result.findings.map((f) => f.id),
          kevIds: result.findings.filter((f) => f.kev).map((f) => f.id),
        };
        const now = new Date();
        const [row] = await db
          .insert(schema.monitors)
          .values({
            target: result.target,
            ownerToken,
            webhookUrl,
            baselineJson: JSON.stringify(baseline),
            lastVerdict: result.verdict,
            totalNewCount: 0,
            lastCheckedAt: now,
            createdAt: now,
            updatedAt: now,
          })
          .returning();
        if (!row) throw new Error("insert monitor gagal");
        
        return { ok: true, error: null, existed: false, ownerToken, monitor: monitorSummary(row) };
      } catch (e) {
        return { ok: false, error: errorMessage(e), existed: false, ownerToken: null, monitor: null };
      }
    },
  }),

  listMonitors: defineAction({
    description: "Daftar domain pantauan milik satu token pemilik rahasia, tanpa login; token lain tidak melihat apa pun.",
    request: z.object({ ownerToken: tokenSchema }),
    response: z.object({ monitors: z.array(monitorSummarySchema) }),
    async handler(args) {
      const db = deps.db;
      const rows = await db
        .select()
        .from(schema.monitors)
        .where(eq(schema.monitors.ownerToken, args.ownerToken))
        .orderBy(desc(schema.monitors.createdAt));
      return { monitors: rows.map(monitorSummary) };
    },
  }),

  updateMonitorWebhook: defineAction({
    description: "Ubah atau hapus webhook alert satu pantauan; wajib token pemilik, webhook baru wajib HTTPS publik tervalidasi anti-SSRF.",
    request: z.object({ ownerToken: tokenSchema, monitorId: z.number().int().positive(), webhookUrl: webhookSchema }),
    response: z.object({
      ok: z.boolean(),
      error: z.string().nullable(),
      monitor: monitorSummarySchema.nullable(),
    }),
    async handler(args) {
      const db = deps.db;
      try {
        const row = await loadOwnedMonitor(deps, args.ownerToken, args.monitorId);
        const webhookUrl = args.webhookUrl?.trim() ? args.webhookUrl.trim() : null;
        if (webhookUrl) await validateWebhookUrl(webhookUrl, deps.resolveDns);
        const [updated] = await db
          .update(schema.monitors)
          .set({ webhookUrl, updatedAt: new Date() })
          .where(eq(schema.monitors.id, row.id))
          .returning();
        
        return { ok: true, error: null, monitor: updated ? monitorSummary(updated) : null };
      } catch (e) {
        return { ok: false, error: errorMessage(e), monitor: null };
      }
    },
  }),

  deleteMonitor: defineAction({
    description: "Berhenti memantau satu domain; wajib token pemilik pantauan itu.",
    request: z.object({ ownerToken: tokenSchema, monitorId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean(), error: z.string().nullable() }),
    async handler(args) {
      const db = deps.db;
      try {
        const row = await loadOwnedMonitor(deps, args.ownerToken, args.monitorId);
        await db.delete(schema.monitors).where(eq(schema.monitors.id, row.id));
        
        return { ok: true, error: null };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    },
  }),

  checkMonitorNow: defineAction({
    description: "Periksa satu pantauan sekarang: cocokkan ulang stack tersimpan ke advisory, alert webhook hanya bila ada CVE baru; wajib token pemilik dan dibatasi cooldown.",
    request: z.object({ ownerToken: tokenSchema, monitorId: z.number().int().positive() }),
    response: z.object({
      ok: z.boolean(),
      error: z.string().nullable(),
      newFindings: z.array(alertFindingSchema),
      webhookStatus: z.enum(["terkirim", "gagal", "tanpa-webhook", "tidak-ada-baru"]).nullable(),
      webhookError: z.string().nullable(),
      incomplete: z.boolean(),
      reportShareToken: z.string().nullable(),
      checkedAt: z.string().nullable(),
      monitor: monitorSummarySchema.nullable(),
    }),
    async handler(args) {
      try {
        const row = await loadOwnedMonitor(deps, args.ownerToken, args.monitorId);
        if (row.lastManualCheckAt && Date.now() - row.lastManualCheckAt.getTime() < MANUAL_CHECK_COOLDOWN_MS) {
          const waitMin = Math.ceil((MANUAL_CHECK_COOLDOWN_MS - (Date.now() - row.lastManualCheckAt.getTime())) / 60000);
          throw new ScanError(`Pemeriksaan manual dibatasi. Coba lagi dalam ±${waitMin} menit; pemeriksaan berkala harian tetap jalan.`);
        }
        const outcome = await performMonitorCheck(deps, row, true);
        const fresh = await loadOwnedMonitor(deps, args.ownerToken, args.monitorId);
        return {
          ok: true,
          error: null,
          newFindings: outcome.newFindings,
          webhookStatus: outcome.webhookStatus,
          webhookError: outcome.webhookError,
          incomplete: outcome.incomplete,
          reportShareToken: outcome.reportShareToken,
          checkedAt: outcome.checkedAt,
          monitor: monitorSummary(fresh),
        };
      } catch (e) {
        return {
          ok: false,
          error: errorMessage(e),
          newFindings: [],
          webhookStatus: null,
          webhookError: null,
          incomplete: false,
          reportShareToken: null,
          checkedAt: null,
          monitor: null,
        };
      }
    },
  }),

  testMonitorWebhook: defineAction({
    description: "Kirim satu payload uji ke webhook pantauan milik sendiri agar pemilik bisa membuktikan kanal alert-nya bekerja; wajib token pemilik.",
    request: z.object({ ownerToken: tokenSchema, monitorId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean(), error: z.string().nullable(), status: z.number().nullable() }),
    async handler(args) {
      try {
        const row = await loadOwnedMonitor(deps, args.ownerToken, args.monitorId);
        if (!row.webhookUrl) throw new ScanError("Pantauan ini belum punya webhook. Isi webhook dulu.");
        const sent = await sendWebhookAlert(
          row.webhookUrl,
          {
            event: "celah.webhook_uji",
            domain: row.target,
            checked_at: new Date().toISOString(),
            message: "Uji webhook CELAH: kanal alert pantauan domain ini terhubung. Alert CVE baru akan datang dengan event celah.cve_baru.",
          },
          deps.resolveDns,
        );
        return { ok: sent.ok, error: sent.error, status: sent.status };
      } catch (e) {
        return { ok: false, error: errorMessage(e), status: null };
      }
    },
  }),

  refreshMonitors: defineAction({
    description: "Pemeriksaan berkala harian semua pantauan: cocokkan ulang stack tersimpan ke advisory dan kirim webhook hanya bila ada CVE baru; pantauan yang baru diperiksa dilewati.",
    request: z.object({}),
    response: z.object({
      checked: z.number(),
      skipped: z.number(),
      alerts: z.number(),
      newCveCount: z.number(),
    }),
    async handler() {
      const db = deps.db;
      const rows = await db
        .select()
        .from(schema.monitors)
        .orderBy(asc(schema.monitors.lastCheckedAt))
        .limit(50);
      let checked = 0;
      let skipped = 0;
      let alerts = 0;
      let newCveCount = 0;
      for (const row of rows) {
        if (row.lastCheckedAt && Date.now() - row.lastCheckedAt.getTime() < REFRESH_MIN_AGE_MS) {
          skipped += 1;
          continue;
        }
        try {
          const outcome = await performMonitorCheck(deps, row, false);
          checked += 1;
          if (outcome.newFindings.length > 0) {
            alerts += 1;
            newCveCount += outcome.newFindings.length;
          }
        } catch {
          skipped += 1;
        }
      }
      return { checked, skipped, alerts, newCveCount };
    },
  }),

  createOwnerChallenge: defineAction({
    description: "Buat tantangan bukti kepemilikan domain untuk mode pemilik terverifikasi: token acak sekali pakai terikat token pemilik rahasia browser, dengan instruksi DNS TXT, file well-known, dan meta tag.",
    request: z.object({
      domain: z.string().trim().min(1, "Isi domain milikmu dulu.").max(300),
      ownerToken: tokenSchema.nullable().optional(),
    }),
    response: z.object({
      ok: z.boolean(),
      error: z.string().nullable(),
      ownerToken: z.string().nullable(),
      domain: z.string().nullable(),
      challengeToken: z.string().nullable(),
      expiresAt: z.string().nullable(),
      dnsName: z.string().nullable(),
      dnsValue: z.string().nullable(),
      fileUrl: z.string().nullable(),
      metaTag: z.string().nullable(),
      userAgent: z.string(),
    }),
    async handler(args) {
      const db = deps.db;
      const fail = (error: string) => ({
        ok: false, error, ownerToken: null, domain: null, challengeToken: null,
        expiresAt: null, dnsName: null, dnsValue: null, fileUrl: null, metaTag: null,
        userAgent: CELAH_USER_AGENT,
      });
      try {
        const domain = parseOwnerDomain(args.domain);
        const ownerToken = args.ownerToken ?? newShareToken();
        const ownerTokenHash = await hashToken(ownerToken);
        // Anti-abuse: batasi pembuatan tantangan per domain per jam.
        const hourAgo = new Date(Date.now() - 60 * 60 * 1000);
        const recent = await db
          .select()
          .from(schema.ownerChallenges)
          .where(eq(schema.ownerChallenges.domain, domain));
        if (recent.filter((r) => r.createdAt.getTime() > hourAgo.getTime()).length >= CHALLENGE_MAX_PER_DOMAIN_HOUR) {
          throw new ScanError(`Terlalu banyak tantangan verifikasi dibuat untuk ${domain} dalam sejam terakhir. Coba lagi nanti.`);
        }
        // Tantangan lama pemilik ini untuk domain sama hangus: token bukti
        // yang pernah ditampilkan tidak bisa dipakai lagi.
        await db
          .delete(schema.ownerChallenges)
          .where(
            and(
              eq(schema.ownerChallenges.ownerTokenHash, ownerTokenHash),
              eq(schema.ownerChallenges.domain, domain),
            ),
          );
        const challengeToken = newShareToken();
        const expiresAt = new Date(Date.now() + CHALLENGE_TTL_MS);
        await db.insert(schema.ownerChallenges).values({
          domain,
          ownerTokenHash,
          challengeTokenHash: await hashToken(challengeToken),
          expiresAt,
        });
        return {
          ok: true,
          error: null,
          ownerToken,
          domain,
          challengeToken,
          expiresAt: expiresAt.toISOString(),
          dnsName: `_celah-verify.${domain}`,
          dnsValue: `celah-verify=${challengeToken}`,
          fileUrl: `https://${domain}/.well-known/celah-verify.txt`,
          metaTag: `<meta name="celah-verify" content="${challengeToken}">`,
          userAgent: CELAH_USER_AGENT,
        };
      } catch (e) {
        return fail(errorMessage(e));
      }
    },
  }),

  checkOwnerVerification: defineAction({
    description: "Periksa bukti kepemilikan domain (DNS TXT, file well-known, meta tag) untuk satu tantangan; cocok berarti domain terverifikasi 30 hari untuk token pemilik itu, token bukti hangus sekali pakai.",
    request: z.object({ ownerToken: tokenSchema, challengeToken: tokenSchema }),
    response: z.object({
      ok: z.boolean(),
      error: z.string().nullable(),
      verified: z.boolean(),
      domain: z.string().nullable(),
      method: z.enum(["dns-txt", "well-known", "meta-tag"]).nullable(),
      expiresAt: z.string().nullable(),
      checks: z.array(
        z.object({
          method: z.enum(["dns-txt", "well-known", "meta-tag"]),
          found: z.boolean(),
          detail: z.string(),
        }),
      ),
    }),
    async handler(args) {
      const db = deps.db;
      const fail = (error: string) => ({
        ok: false, error, verified: false, domain: null, method: null,
        expiresAt: null, checks: [],
      });
      try {
        const [challenge] = await db
          .select()
          .from(schema.ownerChallenges)
          .where(eq(schema.ownerChallenges.challengeTokenHash, await hashToken(args.challengeToken)));
        const ownerTokenHash = await hashToken(args.ownerToken);
        if (!challenge || challenge.ownerTokenHash !== ownerTokenHash) {
          throw new ScanError("Token verifikasi tidak dikenal untuk token pemilik ini. Buat tantangan baru dari browser yang sama, lalu pasang buktinya.");
        }
        if (challenge.consumedAt) {
          throw new ScanError("Token verifikasi ini sudah pernah dipakai dan hangus. Buat tantangan baru bila perlu verifikasi ulang.");
        }
        if (challenge.expiresAt.getTime() <= Date.now()) {
          throw new ScanError("Tantangan verifikasi ini sudah kedaluwarsa. Buat tantangan baru, lalu pasang token barunya.");
        }
        if (challenge.attempts >= VERIFY_MAX_ATTEMPTS) {
          throw new ScanError("Tantangan ini sudah terlalu sering diperiksa. Buat tantangan baru dengan token segar.");
        }
        if (
          challenge.lastAttemptAt &&
          Date.now() - challenge.lastAttemptAt.getTime() < VERIFY_CHECK_COOLDOWN_MS
        ) {
          const waitSec = Math.ceil(
            (VERIFY_CHECK_COOLDOWN_MS - (Date.now() - challenge.lastAttemptAt.getTime())) / 1000,
          );
          throw new ScanError(`Pemeriksaan verifikasi dibatasi agar tidak membebani DNS/servermu. Coba lagi dalam ±${waitSec} detik.`);
        }
        await db
          .update(schema.ownerChallenges)
          .set({ attempts: challenge.attempts + 1, lastAttemptAt: new Date() })
          .where(eq(schema.ownerChallenges.id, challenge.id));
        const checks = await checkOwnerProof(challenge.domain, args.challengeToken, deps.resolveDns);
        const hit = checks.find((c) => c.found);
        if (!hit) {
          return {
            ok: true, error: null, verified: false, domain: challenge.domain,
            method: null, expiresAt: null, checks,
          };
        }
        const existing = await db
          .select()
          .from(schema.verifiedDomains)
          .where(eq(schema.verifiedDomains.ownerTokenHash, ownerTokenHash));
        const sameDomain = existing.find((r) => r.domain === challenge.domain);
        if (!sameDomain && existing.length >= MAX_VERIFIED_PER_OWNER) {
          throw new ScanError(`Batas ${MAX_VERIFIED_PER_OWNER} domain terverifikasi per token pemilik tercapai. Cabut salah satu dulu.`);
        }
        const now = new Date();
        const expiresAt = new Date(now.getTime() + VERIFIED_TTL_MS);
        await db
          .update(schema.ownerChallenges)
          .set({ consumedAt: now })
          .where(eq(schema.ownerChallenges.id, challenge.id));
        if (sameDomain) {
          await db
            .update(schema.verifiedDomains)
            .set({ method: hit.method, verifiedAt: now, expiresAt })
            .where(eq(schema.verifiedDomains.id, sameDomain.id));
        } else {
          await db.insert(schema.verifiedDomains).values({
            domain: challenge.domain,
            ownerTokenHash,
            method: hit.method,
            verifiedAt: now,
            expiresAt,
          });
        }
        return {
          ok: true, error: null, verified: true, domain: challenge.domain,
          method: hit.method, expiresAt: expiresAt.toISOString(), checks,
        };
      } catch (e) {
        return fail(errorMessage(e));
      }
    },
  }),

  listVerifiedDomains: defineAction({
    description: "Daftar domain terverifikasi milik satu token pemilik rahasia, tanpa login; token lain tidak melihat apa pun.",
    request: z.object({ ownerToken: tokenSchema }),
    response: z.object({ domains: z.array(verifiedDomainSchema) }),
    async handler(args) {
      const db = deps.db;
      const rows = await db
        .select()
        .from(schema.verifiedDomains)
        .where(eq(schema.verifiedDomains.ownerTokenHash, await hashToken(args.ownerToken)))
        .orderBy(desc(schema.verifiedDomains.verifiedAt));
      return { domains: rows.map(verifiedSummary) };
    },
  }),

  revokeVerifiedDomain: defineAction({
    description: "Cabut verifikasi kepemilikan satu domain; wajib token pemilik yang memverifikasinya, scan dalam domain itu langsung berhenti.",
    request: z.object({ ownerToken: tokenSchema, domainId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean(), error: z.string().nullable() }),
    async handler(args) {
      const db = deps.db;
      try {
        const ownerTokenHash = await hashToken(args.ownerToken);
        const [row] = await db
          .select()
          .from(schema.verifiedDomains)
          .where(
            and(
              eq(schema.verifiedDomains.id, args.domainId),
              eq(schema.verifiedDomains.ownerTokenHash, ownerTokenHash),
            ),
          );
        if (!row) {
          throw new ScanError("Domain terverifikasi tidak ditemukan untuk token pemilik itu. Token salah atau verifikasi sudah dicabut.");
        }
        await db.delete(schema.verifiedDomains).where(eq(schema.verifiedDomains.id, row.id));
        return { ok: true, error: null };
      } catch (e) {
        return { ok: false, error: errorMessage(e) };
      }
    },
  }),
  };
}

export type Actions = ReturnType<typeof createActions>;
export type ActionName = keyof Actions;
