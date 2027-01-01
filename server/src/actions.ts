// CELAH service layer: transport-agnostic. The standalone server
// (standalone/server.ts) injects the SQLite database, DNS resolver, and
// TLS probe; the handlers here know nothing about HTTP or the host runtime.
// Server-produced text is bilingual LocalizedText { id, en } via tx();
// code identifiers and comments are English.
import { z } from "zod";
import { and, asc, desc, eq } from "drizzle-orm";
import type { BunSQLiteDatabase } from "drizzle-orm/bun-sqlite";
import * as schema from "./schema";
import {
  buildPriorityQueue,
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
  tx,
  validateWebhookUrl,
  type DnsResolver,
  type Finding,
  type LocalizedText,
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
  // address: public IP from DoH used to pin the probe when the local
  // resolver only yields a proxy placeholder; revalidated in standalone/net.ts.
  tlsProbe: (hostname: string, address?: string | null) => Promise<TlsInfo | null>;
  // Optional headless rendering (standalone CELAH_RENDER=1). When not
  // injected, scans use bundle analysis and label it as such.
  renderPage?: (
    url: string,
    resolve: DnsResolver,
  ) => Promise<{ probe: RenderProbe; requests: number; blockedRequests: number }>;
  // 24-hour NVD response cache (standalone SQLite).
  nvdCache?: NvdCache;
}
type Deps = ServiceDeps;

const localizedTextSchema = z.object({ id: z.string(), en: z.string() });

const componentSchema = z.object({
  name: z.string(),
  kind: z.enum(["server", "runtime", "cms", "plugin", "theme", "library", "script", "framework", "build"]),
  version: z.string().nullable(),
  versionConfidence: z.enum(["strong", "medium", "unknown"]),
  evidence: localizedTextSchema,
  npmPackage: z.string().nullable(),
  note: localizedTextSchema.nullable(),
  checkedCve: z.boolean(),
  slug: z.string().nullable().optional(),
  eol: localizedTextSchema.nullable().optional(),
});

const findingSchema = z.object({
  id: z.string(),
  component: z.string(),
  version: z.string(),
  cveId: z.string(),
  severityLabel: localizedTextSchema.nullable(),
  cvss: z.number().nullable(),
  cvssVector: z.string().nullable(),
  summary: localizedTextSchema,
  fixedVersion: z.string().nullable(),
  affectedRange: localizedTextSchema.nullable(),
  references: z.array(z.object({ type: z.string(), url: z.string() })),
  kev: z.boolean(),
  kevDateAdded: z.string().nullable(),
  epss: z.number().nullable(),
  epssPercentile: z.number().nullable(),
  confidence: z.enum(["confirmed", "possible"]),
  evidence: localizedTextSchema,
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
  partialReason: localizedTextSchema.nullable(),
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
      dnssecNote: localizedTextSchema.nullable(),
    })
    .nullable(),
  cookies: z.array(
    z.object({
      name: z.string(), secure: z.boolean(), httpOnly: z.boolean(),
      sameSite: z.string().nullable(),
      path: z.string().nullable().optional(),
      domain: z.string().nullable().optional(),
    }),
  ),
  cors: z
    .object({
      checked: z.boolean(),
      problem: z.boolean(),
      allowOrigin: z.string().nullable(),
      allowCredentials: z.boolean(),
      note: localizedTextSchema,
    })
    .nullable(),
  mixedContent: z.object({ count: z.number(), examples: z.array(z.string()) }).nullable(),
  cdnWaf: z.array(z.object({ name: z.string(), evidence: localizedTextSchema })),
  surfaceScore: z
    .object({
      score: z.number(),
      label: localizedTextSchema,
      items: z.array(
        z.object({
          key: z.string(),
          label: localizedTextSchema,
          status: z.enum(["good", "attention", "bad", "unknown"]),
          detail: localizedTextSchema,
        }),
      ),
    })
    .nullable(),
  bundleAnalysis: z
    .object({
      method: z.literal("bundle-analysis"),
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
        method: z.string().nullable(), url: z.string(), source: localizedTextSchema,
      })),
    })
    .nullable(),
  render: z
    .object({
      method: z.enum(["headless-render", "bundle-analysis"]),
      rendered: z.boolean(),
      requests: z.number(),
      blockedRequests: z.number(),
      runtimeAssets: z.number(),
      note: localizedTextSchema.nullable(),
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
          note: localizedTextSchema.nullable(),
          interesting: z.boolean().optional(),
          interestReasons: z.array(localizedTextSchema).optional(),
        }),
      ),
      error: localizedTextSchema.nullable(),
    })
    .nullable(),
  deepCheck: z
    .object({
      findings: z.array(
        z.object({
          id: z.string(),
          category: z.enum([
            "https-tls", "headers", "cookies", "cors", "content", "disclosure",
            "secrets", "dns-email", "api-surface", "owner-exposed", "owner-api",
          ]),
          severity: z.enum(["critical", "high", "medium", "low", "info"]),
          confidence: z.enum(["confirmed", "possible", "candidate"]),
          title: localizedTextSchema,
          evidence: localizedTextSchema,
          remediation: localizedTextSchema,
          cwe: z.string().nullable(),
          owasp: z.string().nullable(),
          ownerOnly: z.boolean(),
        }),
      ),
      priorityQueue: z.array(
        z.object({
          rank: z.number(),
          kind: z.enum(["cve", "posture", "subdomain"]),
          title: localizedTextSchema,
          reason: localizedTextSchema,
          severity: z.enum(["critical", "high", "medium", "low", "info"]),
          refId: z.string(),
        }),
      ),
      counts: z.object({
        critical: z.number(), high: z.number(), medium: z.number(),
        low: z.number(), info: z.number(),
      }),
    })
    .nullable()
    .optional(),
  verdict: z.enum(["danger", "possible", "safe", "unverified"]),
  findings: z.array(findingSchema),
  components: z.array(componentSchema),
  notes: z.array(localizedTextSchema),
  kevChecked: z.boolean(),
  epssChecked: z.boolean(),
});


// Report-link token: 32 cryptographically random bytes (64 hex). A report
// opens only via this token or from local history; there is no public list.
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

// ---------- Localized text + legacy normalization ----------
// Stored reports/monitors from before the bilingual contract carry plain
// strings and Indonesian enum codes. They are normalized on every read so
// clients and the API only ever see LocalizedText + English enums. Plain
// legacy strings are wrapped as tx(text, text): the original wording is
// preserved in both slots rather than inventing a translation. The
// Indonesian literals below are legacy-compat keys, not UI text.

export function isLocalizedText(value: unknown): value is LocalizedText {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as LocalizedText).id === "string" &&
    typeof (value as LocalizedText).en === "string"
  );
}

export function toLocalizedText(value: unknown): LocalizedText | null {
  if (isLocalizedText(value)) return { id: value.id, en: value.en };
  if (typeof value === "string") return tx(value, value);
  return null;
}

function localizedOrEmpty(value: unknown): LocalizedText {
  return toLocalizedText(value) ?? tx("", "");
}

function localizedList(value: unknown): LocalizedText[] {
  if (!Array.isArray(value)) return [];
  return value.map((item) => localizedOrEmpty(item));
}

// Action errors are bilingual. A ScanError is user-facing by construction
// and carries LocalizedText; a plain-string ScanError message is wrapped
// as-is. Any other (internal) Error is never leaked: callers get a generic
// bilingual message instead of internal English detail.
function errorMessage(e: unknown): LocalizedText {
  if (e instanceof ScanError) return e.localized;
  return tx(
    "Permintaan gagal karena kesalahan tak terduga. Coba lagi.",
    "The request failed due to an unexpected error. Please try again.",
  );
}

const LEGACY_VERDICTS: Record<string, ScanResult["verdict"]> = {
  bahaya: "danger",
  kemungkinan: "possible",
  aman: "safe",
  belum: "unverified",
};
export function normalizeVerdict(value: unknown): ScanResult["verdict"] {
  if (typeof value === "string") {
    if (value in LEGACY_VERDICTS) return LEGACY_VERDICTS[value]!;
    if (["danger", "possible", "safe", "unverified"].includes(value)) {
      return value as ScanResult["verdict"];
    }
  }
  return "unverified";
}

function normalizeConfidence(value: unknown): Finding["confidence"] {
  if (value === "terkonfirmasi" || value === "confirmed") return "confirmed";
  return "possible";
}

function normalizeVersionConfidence(
  value: unknown,
): ScanResult["components"][number]["versionConfidence"] {
  if (value === "kuat" || value === "strong") return "strong";
  if (value === "sedang" || value === "medium") return "medium";
  return "unknown";
}

function normalizeSurfaceStatus(
  value: unknown,
): NonNullable<ScanResult["surfaceScore"]>["items"][number]["status"] {
  if (value === "baik" || value === "good") return "good";
  if (value === "perhatian" || value === "attention") return "attention";
  if (value === "buruk" || value === "bad") return "bad";
  return "unknown";
}

function normalizeMethod(value: unknown): "headless-render" | "bundle-analysis" {
  if (value === "render-headless" || value === "headless-render") return "headless-render";
  return "bundle-analysis";
}

// Known legacy severity words get a real translation; anything else is
// wrapped unchanged by toLocalizedText.
const LEGACY_SEVERITY: Record<string, LocalizedText> = {
  kritis: tx("Kritis", "Critical"),
  tinggi: tx("Tinggi", "High"),
  sedang: tx("Sedang", "Medium"),
  rendah: tx("Rendah", "Low"),
};
function normalizeSeverityLabel(value: unknown): LocalizedText | null {
  if (typeof value === "string") {
    const known = LEGACY_SEVERITY[value.trim().toLowerCase()];
    if (known) return known;
  }
  return toLocalizedText(value);
}

type LegacyRecord = Record<string, any>;

function normalizeComponent(raw: LegacyRecord): ScanResult["components"][number] {
  return {
    ...raw,
    versionConfidence: normalizeVersionConfidence(raw.versionConfidence),
    evidence: localizedOrEmpty(raw.evidence),
    note: toLocalizedText(raw.note),
    slug: raw.slug ?? null,
    eol: toLocalizedText(raw.eol),
  } as ScanResult["components"][number];
}

function normalizeFinding(raw: LegacyRecord): Finding {
  return {
    ...raw,
    id: raw.id ?? `${raw.component}|${raw.cveId}`,
    severityLabel: normalizeSeverityLabel(raw.severityLabel),
    summary: localizedOrEmpty(raw.summary),
    cvssVector: raw.cvssVector ?? null,
    affectedRange: toLocalizedText(raw.affectedRange),
    references: raw.references ?? [],
    kevDateAdded: raw.kevDateAdded ?? null,
    epssPercentile: raw.epssPercentile ?? null,
    confidence: normalizeConfidence(raw.confidence),
    evidence: localizedOrEmpty(raw.evidence),
    sources: raw.sources ?? [],
    aliases: raw.aliases ?? [],
  } as Finding;
}

// Nested report sections shared by full results and stored partial scans.
function normalizeReportSections(raw: LegacyRecord): LegacyRecord {
  return {
    partialReason: toLocalizedText(raw.partialReason),
    dns: raw.dns
      ? { ...raw.dns, dnssecNote: toLocalizedText(raw.dns.dnssecNote) }
      : null,
    cors: raw.cors ? { ...raw.cors, note: localizedOrEmpty(raw.cors.note) } : null,
    cdnWaf: Array.isArray(raw.cdnWaf)
      ? raw.cdnWaf.map((entry: LegacyRecord) => ({
          ...entry,
          evidence: localizedOrEmpty(entry.evidence),
        }))
      : [],
    surfaceScore: raw.surfaceScore
      ? {
          ...raw.surfaceScore,
          label: localizedOrEmpty(raw.surfaceScore.label),
          items: Array.isArray(raw.surfaceScore.items)
            ? raw.surfaceScore.items.map((item: LegacyRecord) => ({
                ...item,
                label: localizedOrEmpty(item.label),
                status: normalizeSurfaceStatus(item.status),
                detail: localizedOrEmpty(item.detail),
              }))
            : [],
        }
      : null,
    bundleAnalysis: raw.bundleAnalysis
      ? { ...raw.bundleAnalysis, method: "bundle-analysis" as const }
      : null,
    publicSurface: raw.publicSurface
      ? {
          ...raw.publicSurface,
          apiReferences: Array.isArray(raw.publicSurface.apiReferences)
            ? raw.publicSurface.apiReferences.map((ref: LegacyRecord) => ({
                ...ref,
                source: localizedOrEmpty(ref.source),
              }))
            : [],
        }
      : null,
    render: raw.render
      ? {
          ...raw.render,
          method: normalizeMethod(raw.render.method),
          note: toLocalizedText(raw.render.note),
        }
      : null,
    subdomains: raw.subdomains
      ? {
          ...raw.subdomains,
          entries: Array.isArray(raw.subdomains.entries)
            ? raw.subdomains.entries.map((entry: LegacyRecord) => ({
                ...entry,
                note: toLocalizedText(entry.note),
                interestReasons: localizedList(entry.interestReasons),
              }))
            : [],
          error: toLocalizedText(raw.subdomains.error),
        }
      : null,
    notes: localizedList(raw.notes),
  };
}

// Older stored reports (before the detail expansion and before the
// bilingual contract) are filled with honest empty values and normalized
// to LocalizedText + English enums. Idempotent for current reports.
export function normalizeLegacyResult(rawInput: unknown): ScanResult {
  const raw = (rawInput ?? {}) as LegacyRecord;
  const sections = normalizeReportSections(raw);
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
    mixedContent: null,
    ...raw,
    ...sections,
    verdict: normalizeVerdict(raw.verdict),
    tls: raw.tls ? { san: [], cipher: null, ...raw.tls } : null,
    components: Array.isArray(raw.components) ? raw.components.map(normalizeComponent) : [],
    // A remote favicon URL from an old report is no longer rendered.
    faviconUrl:
      typeof raw.faviconUrl === "string" && !/^https?:\/\//i.test(raw.faviconUrl)
        ? raw.faviconUrl
        : null,
    findings: Array.isArray(raw.findings) ? raw.findings.map(normalizeFinding) : [],
    cookies: Array.isArray(raw.cookies)
      ? raw.cookies.map((cookie: LegacyRecord) => ({
          path: null, domain: null, ...cookie,
        }))
      : [],
    deepCheck: raw.deepCheck ?? null,
  } as unknown as ScanResult;
}

// Backwards-compatible name for existing importers.
export const normalizeResult = normalizeLegacyResult;

// A partial scan stored before an upgrade must also reach the scanner
// stages in the current shape.
function normalizeLegacyPartial(rawInput: unknown): PartialScan {
  const raw = (rawInput ?? {}) as LegacyRecord;
  return {
    ...raw,
    ...normalizeReportSections(raw),
    components: Array.isArray(raw.components) ? raw.components.map(normalizeComponent) : [],
  } as PartialScan;
}

async function loadPartial(deps: Deps, scanId: number): Promise<{ row: typeof schema.scans.$inferSelect; partial: PartialScan }> {
  const db = deps.db;
  const [row] = await db.select().from(schema.scans).where(eq(schema.scans.id, scanId));
  if (!row || !row.partialJson) {
    throw new ScanError(
      tx("Sesi scan tidak ditemukan. Mulai scan baru.", "Scan session not found. Start a new scan."),
    );
  }
  return { row, partial: normalizeLegacyPartial(JSON.parse(row.partialJson)) };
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
  // The old cache format (ID array without dates) is refreshed so KEV dates fill in.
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
    // A stale cache beats none, but KEV status is never invented.
    return cached ? parseKevCache(cached.cveIdsJson) : null;
  }
}

// ---------- No-login domain monitoring ----------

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
type AlertReason = "new" | "new-kev";
type WebhookStatus = "sent" | "failed" | "no-webhook";
interface AlertFinding {
  cveId: string;
  component: string;
  version: string;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  confidence: Finding["confidence"];
  fixedVersion: string | null;
  reason: AlertReason;
}
interface MonitorAlert {
  at: string;
  findings: AlertFinding[];
  reportShareToken: string | null;
  webhookStatus: WebhookStatus;
  webhookError: LocalizedText | null;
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
  confidence: z.enum(["confirmed", "possible"]),
  fixedVersion: z.string().nullable(),
  reason: z.enum(["new", "new-kev"]),
});
const monitorSummarySchema = z.object({
  id: z.number(),
  target: z.string(),
  verdict: z.enum(["danger", "possible", "safe", "unverified"]).nullable(),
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
      webhookStatus: z.enum(["sent", "failed", "no-webhook"]),
      webhookError: localizedTextSchema.nullable(),
    })
    .nullable(),
});
type MonitorSummary = z.infer<typeof monitorSummarySchema>;
type MonitorRow = typeof schema.monitors.$inferSelect;

function parseBaseline(row: MonitorRow): MonitorBaseline {
  const parsed = JSON.parse(row.baselineJson) as MonitorBaseline;
  // A baseline stored before the bilingual contract is normalized so the
  // re-match and every summary only see the current shape.
  return { ...parsed, result: normalizeLegacyResult(parsed.result) };
}

function normalizeWebhookStatus(value: unknown): WebhookStatus {
  if (value === "terkirim" || value === "sent") return "sent";
  if (value === "gagal" || value === "failed") return "failed";
  return "no-webhook";
}

function parseAlert(row: MonitorRow): MonitorAlert | null {
  if (!row.lastAlertJson) return null;
  try {
    const parsed = JSON.parse(row.lastAlertJson) as LegacyRecord;
    return {
      ...parsed,
      findings: Array.isArray(parsed.findings)
        ? parsed.findings.map((finding: LegacyRecord) => ({
            ...finding,
            confidence: normalizeConfidence(finding.confidence),
            reason: finding.reason === "baru-kev" || finding.reason === "new-kev"
              ? "new-kev"
              : "new",
          }))
        : [],
      webhookStatus: normalizeWebhookStatus(parsed.webhookStatus),
      webhookError: toLocalizedText(parsed.webhookError),
      webhookRetries: typeof parsed.webhookRetries === "number" ? parsed.webhookRetries : 0,
      payload: parsed.payload ?? {},
    } as MonitorAlert;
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
      webhookHost = "saved";
    }
  }
  return {
    id: row.id,
    target: row.target,
    verdict: row.lastVerdict ? normalizeVerdict(row.lastVerdict) : null,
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
  // The owner token never enters the payload. Only the read-only report
  // token is sent so the recipient can open the alert report.
  // Webhook payloads are single-language English. The documented event
  // names (celah.cve_baru / celah.webhook_uji) and the ?laporan= report
  // path are kept unchanged so existing consumers do not break.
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
      reason: f.reason === "new-kev" ? "newly added to CISA KEV" : "new CVE matching the stored stack",
    })),
    report_token: reportShareToken,
    report_path: reportShareToken ? `?report=${reportShareToken}` : null,
  };
}

interface CheckOutcome {
  newFindings: AlertFinding[];
  webhookStatus: WebhookStatus | "no-new";
  webhookError: LocalizedText | null;
  incomplete: boolean;
  reportShareToken: string | null;
  checkedAt: string;
}

// One monitor check: re-match the stored stack against advisory sources
// (without touching the target), compare with the baseline, and alert
// only when a CVE is new or an old CVE newly entered KEV. Silent when
// nothing is new — no webhook spam.
async function performMonitorCheck(deps: Deps, row: MonitorRow, manual: boolean): Promise<CheckOutcome> {
  const db = deps.db;
  const baseline = parseBaseline(row);
  const kev = await kevCached(deps);
  const rematched = normalizeLegacyResult(
    await rematchStoredStack(baseline.result, kev, { nvdCache: deps.nvdCache }),
  );
  const incomplete =
    kev === null ||
    rematched.notes.some(
      (note) =>
        note.en.toLowerCase().includes("incomplete") ||
        note.id.toLowerCase().includes("belum lengkap"),
    );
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
      reason: knownIds.has(f.id) ? ("new-kev" as const) : ("new" as const),
    }));
  const now = new Date();
  const checkedAt = now.toISOString();
  let alert = parseAlert(row);
  let webhookStatus: CheckOutcome["webhookStatus"] = "no-new";
  let webhookError: LocalizedText | null = null;
  let reportShareToken: string | null = null;
  let totalNewCount = row.totalNewCount;

  if (newFindings.length > 0) {
    // A fresh alert report with its own read-only link token.
    reportShareToken = newShareToken();
    await db.insert(schema.scans).values({
      target: rematched.target,
      finalUrl: rematched.finalUrl,
      status: "done",
      stage: "done",
      verdict: rematched.verdict,
      dangerCount: rematched.findings.filter((f) => f.confidence === "confirmed").length,
      possibleCount: rematched.findings.filter((f) => f.confidence === "possible").length,
      shareToken: reportShareToken,
      ownerToken: newShareToken(),
      resultJson: JSON.stringify(rematched),
      finishedAt: now,
    });
    const payload = alertPayload(row.target, newFindings, reportShareToken);
    if (row.webhookUrl) {
      const sent = await sendWebhookAlert(row.webhookUrl, payload, deps.resolveDns);
      webhookStatus = sent.ok ? "sent" : "failed";
      webhookError = toLocalizedText(sent.error);
    } else {
      webhookStatus = "no-webhook";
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
    alert.webhookStatus === "failed" &&
    alert.webhookRetries < 5 &&
    row.webhookUrl
  ) {
    // The previous alert webhook delivery failed: retry once per check,
    // same payload, without inventing a new alert.
    const sent = await sendWebhookAlert(row.webhookUrl, alert.payload, deps.resolveDns);
    alert = {
      ...alert,
      webhookStatus: sent.ok ? "sent" : "failed",
      webhookError: toLocalizedText(sent.error),
      webhookRetries: alert.webhookRetries + 1,
    };
    webhookStatus = sent.ok ? "sent" : "failed";
    webhookError = toLocalizedText(sent.error);
  }

  // The baseline only advances when the check is complete or there are
  // real new findings; a source failure must not erase known findings.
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
  if (!row) {
    throw new ScanError(
      tx(
        "Pantauan tidak ditemukan untuk token pemilik itu. Token salah atau pantauan sudah berhenti.",
        "Monitor not found for that owner token. The token is wrong or monitoring has stopped.",
      ),
    );
  }
  return row;
}


// ---------- No-login verified-owner mode ----------
// A separate secret owner token lives in the browser; the server stores
// only its SHA-256 hash. The single-use proof token is likewise stored
// only as a hash and bound to the owner token that created its challenge,
// so a leaked token cannot let someone else claim the same domain.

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


// Type helper: the request zod schema types the handler args and the
// response zod schema types the result, with no host runtime involved.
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
    description: "CELAH scan stage 1: validate the public target, fetch the homepage (or a partial report when the target refuses), fingerprint headers/CDN-WAF/cookies, DNS & email, and TLS; deep scans only for domains verified for the owner token.",
    request: z.object({
      target: z.string().trim().min(1, "Enter a domain or URL first.").max(300),
      verifiedOwnerToken: tokenSchema.nullable().optional(),
      requireOwnerVerified: z.boolean().optional(),
    }),
    response: z.object({
      ok: z.boolean(),
      scanId: z.number().nullable(),
      ownerToken: z.string().nullable(),
      error: localizedTextSchema.nullable(),
      finalUrl: z.string().nullable(),
      componentCount: z.number(),
    }),
    async handler(args) {
      const db = deps.db;
      try {
        // Deep scans are gated by ownership verification: the target host
        // must be exactly a domain verified for this owner token and not
        // expired. A wrong token / someone else's domain is rejected.
        let ownerVerified: OwnerVerifiedInfo | null = null;
        if (args.verifiedOwnerToken || args.requireOwnerVerified) {
          const host = parseTarget(args.target).hostname.toLowerCase().replace(/\.$/, "");
          const verified = args.verifiedOwnerToken
            ? await loadVerifiedForHost(deps, args.verifiedOwnerToken, host)
            : null;
          if (!verified) {
            if (args.requireOwnerVerified) {
              throw new ScanError(
                tx(
                  `${host} belum terverifikasi untuk token pemilik ini (atau verifikasinya kedaluwarsa), jadi scan dalam ditolak. Buktikan kepemilikan di Panel Mode pemilik, atau scan publik biasa tanpa mode pemilik.`,
                  `${host} is not verified for this owner token (or its verification has expired), so the deep scan was rejected. Prove ownership in the Owner mode panel, or run a regular public scan without owner mode.`,
                ),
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
              throw new ScanError(
                tx(
                  `Scan dalam ${host} baru saja jalan. Tunggu ±${waitSec} detik agar servermu tidak dibebani.`,
                  `A deep scan of ${host} just ran. Wait about ${waitSec} seconds so your server is not loaded.`,
                ),
              );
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
          // The favicon is stored inline as a data URL in the report; the
          // standalone build has no external blob storage.
          partial.faviconUrl = `data:${partial.faviconData.contentType};base64,${partial.faviconData.base64}`;
          partial.faviconData = null;
        }
        const final = new URL(partial.finalUrl);
        // DNS/email are read first (DoH gives the real IP), then the TLS
        // probe is pinned to that IP; both stay available even when the
        // target refuses the homepage.
        try {
          partial.dns = await fetchDnsSurface(final.hostname);
          if (partial.dns) mergeCdnWafFromDns(partial);
          else {
            partial.notes.push(
              tx("Record DNS tidak bisa dibaca saat scan ini.", "DNS records could not be read during this scan."),
            );
          }
        } catch {
          partial.notes.push(
            tx("Record DNS tidak bisa dibaca saat scan ini.", "DNS records could not be read during this scan."),
          );
        }
        if (final.protocol === "https:") {
          try {
            partial.tls = await deps.tlsProbe(final.hostname, partial.dns?.a[0] ?? null);
            if (!partial.tls) {
              partial.notes.push(
                tx("Sertifikat TLS tidak bisa diambil saat scan ini.", "The TLS certificate could not be retrieved during this scan."),
              );
            }
          } catch {
            partial.notes.push(
              tx("Sertifikat TLS tidak bisa diambil saat scan ini.", "The TLS certificate could not be retrieved during this scan."),
            );
          }
        }
        const ownerToken = newShareToken();
        const [row] = await db
          .insert(schema.scans)
          .values({
            target: partial.target,
            finalUrl: partial.finalUrl,
            status: "running",
            stage: "assets",
            shareToken: newShareToken(),
            ownerToken,
            partialJson: JSON.stringify(partial),
          })
          .returning();
        if (!row) throw new Error("scan insert failed");
        return { ok: true, scanId: row.id, ownerToken, error: null, finalUrl: partial.finalUrl, componentCount: partial.components.length };
      } catch (e) {
        return { ok: false, scanId: null, ownerToken: null, error: errorMessage(e), finalUrl: null, componentCount: 0 };
      }
    },
  }),

  scanAssets: defineAction({
    description: "CELAH scan stage 2: deep-check evidence (page signals, secret patterns in fetched bundles, http-to-https redirect probe, verified-owner exposed-file and OPTIONS checks), strengthen version evidence from JS file banners, JS bundle and public source-map analysis, optional headless rendering (CELAH_RENDER=1) with anti-SSRF interception, WordPress plugin/theme/core readmes, security.txt, public sitemap pages, and one polite CORS check.",
    request: z.object({
      scanId: z.number().int().positive(),
      ownerToken: z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/),
    }),
    response: z.object({ ok: z.boolean(), error: localizedTextSchema.nullable() }),
    async handler(args) {
      const db = deps.db;
      try {
        const { row, partial } = await loadPartial(deps, args.scanId);
        if (!row.ownerToken || row.ownerToken !== args.ownerToken) {
          throw new ScanError(
            tx("Sesi scan tidak valid. Mulai scan baru.", "Invalid scan session. Start a new scan."),
          );
        }
        const updated = await stageCheckAssets(partial, deps.resolveDns);
        // Optional headless rendering after bundle analysis: the rendered
        // DOM strengthens SPA detection. A target that refused the
        // homepage (partial report) is not rendered, so its WAF is not
        // loaded further; a render failure falls back to bundle analysis
        // as-is, without leaking the internal render error into the note.
        if (deps.renderPage && !updated.partialReport) {
          try {
            const outcome = await deps.renderPage(updated.finalUrl, deps.resolveDns);
            updated.render = {
              method: "headless-render",
              rendered: true,
              requests: outcome.requests,
              blockedRequests: outcome.blockedRequests,
              runtimeAssets: 0,
              note: null,
            };
            applyRenderProbe(updated, outcome.probe);
          } catch {
            updated.render = {
              method: "bundle-analysis",
              rendered: false,
              requests: 0,
              blockedRequests: 0,
              runtimeAssets: 0,
              note: tx(
                "Render headless tidak berhasil; deteksi SPA memakai analisis bundle JS, bukan render.",
                "Headless rendering did not succeed; SPA detection uses JS bundle analysis, not rendering.",
              ),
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
    description: "CELAH scan stage 3: build the deep-check posture findings and pentest priority queue, match versioned components against OSV/GHSA CVEs, WPVulnerability advisories (WordPress/PHP/nginx/Apache), and NVD via a curated CPE map; dedupe across sources; enrich with KEV and EPSS; store the report.",
    request: z.object({
      scanId: z.number().int().positive(),
      ownerToken: z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/),
    }),
    response: z.object({
      ok: z.boolean(),
      error: localizedTextSchema.nullable(),
      result: resultSchema.nullable(),
      shareToken: z.string().nullable(),
    }),
    async handler(args) {
      const db = deps.db;
      try {
        const { row, partial } = await loadPartial(deps, args.scanId);
        if (!row.ownerToken || row.ownerToken !== args.ownerToken) {
          throw new ScanError(
            tx("Sesi scan tidak valid. Mulai scan baru.", "Invalid scan session. Start a new scan."),
          );
        }
        const kev = await kevCached(deps);
        const matched: ScanResult = await stageMatchCves(partial, kev, { nvdCache: deps.nvdCache });
        const result = normalizeLegacyResult(matched);
        await db
          .update(schema.scans)
          .set({
            status: "done",
            stage: "done",
            verdict: result.verdict,
            dangerCount: result.findings.filter((f) => f.confidence === "confirmed").length,
            possibleCount: result.findings.filter((f) => f.confidence === "possible").length,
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
    description: "CELAH scan stage 4: read the target domain's public subdomains from the crt.sh CT log (24-hour cache), lightly check the top 40 surfaces, and merge into the report. A crt.sh failure does not fail the main report.",
    request: z.object({
      scanId: z.number().int().positive(),
      ownerToken: z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/),
    }),
    response: z.object({
      ok: z.boolean(),
      error: localizedTextSchema.nullable(),
      result: resultSchema.nullable(),
    }),
    async handler(args) {
      const db = deps.db;
      try {
        const [row] = await db.select().from(schema.scans).where(eq(schema.scans.id, args.scanId));
        if (!row || !row.ownerToken || row.ownerToken !== args.ownerToken || !row.resultJson || row.status !== "done") {
          throw new ScanError(
            tx("Sesi scan tidak valid. Mulai scan baru.", "Invalid scan session. Start a new scan."),
          );
        }
        const result = normalizeLegacyResult(JSON.parse(row.resultJson));
        // A still-fresh subdomain surface is not requested again: crt.sh
        // is not loaded and subdomains are not rechecked.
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
            error: tx(
              "Target berupa alamat IP; CT log hanya mencatat nama domain, jadi permukaan subdomain tidak tersedia.",
              "The target is an IP address; CT logs only record domain names, so the subdomain surface is unavailable.",
            ),
          };
        } else {
          const domain = registrableDomain(host);
          let names: string[] = [];
          let totalFound = 0;
          let fromCache = false;
          let ctError: LocalizedText | null = null;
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
              ctError =
                e instanceof ScanError
                  ? errorMessage(e)
                  : tx("crt.sh tidak bisa dihubungi saat ini.", "crt.sh could not be reached right now.");
            }
          }
          if (ctError) {
            surface = {
              domain, source: "crt.sh", fetchedAt: new Date().toISOString(),
              fromCache: false, totalFound: 0, checkedCount: 0, entries: [],
              error: tx(
                `${ctError.id} Permukaan subdomain belum terbaca; laporan utama tetap utuh. Scan ulang nanti untuk mencoba lagi.`,
                `${ctError.en} The subdomain surface could not be read yet; the main report is intact. Scan again later to retry.`,
              ),
            };
          } else {
            const shown = names.filter((n) => n !== host).slice(0, 50);
            const checked = await checkSubdomainSurface(shown.slice(0, 40), deps.resolveDns);
            const unchecked = shown.slice(40).map((name) => ({
              name, checked: false, status: null, title: null, server: null,
              cdnWaf: [] as string[], stack: [] as string[],
              interesting: /^(admin|login|auth|portal|dashboard|api|dev|staging|test|beta)\./i.test(name),
              interestReasons: /^(admin|login|auth|portal|dashboard|api|dev|staging|test|beta)\./i.test(name)
                ? [
                    tx(
                      "nama subdomain sensitif tercatat di CT log",
                      "sensitive subdomain name recorded in the CT log",
                    ),
                  ]
                : [] as LocalizedText[],
              note: tx(
                "Tercatat di CT log; permukaan ringannya belum dicek. Scan penuh untuk detailnya.",
                "Recorded in the CT log; its light surface has not been checked. Run a full scan for details.",
              ),
            }));
            surface = {
              domain, source: "crt.sh", fetchedAt: new Date().toISOString(),
              fromCache, totalFound, checkedCount: checked.length,
              entries: [...checked, ...unchecked], error: null,
            };
          }
        }
        result.subdomains = surface;
        // The priority queue gains interesting subdomains once stage 4 lands.
        if (result.deepCheck) {
          result.deepCheck.priorityQueue = buildPriorityQueue(
            result.findings,
            result.deepCheck.findings,
            surface.entries,
          );
        }
        const normalized = normalizeLegacyResult(result);
        await db
          .update(schema.scans)
          .set({ resultJson: JSON.stringify(normalized) })
          .where(eq(schema.scans.id, args.scanId));
        return { ok: true, error: null, result: normalized };
      } catch (e) {
        return { ok: false, error: errorMessage(e), result: null };
      }
    },
  }),


  getScanByToken: defineAction({
    description: "Open one CELAH report via its random share-link token, without login. A wrong or missing token returns null without leaking other reports.",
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
        result: normalizeLegacyResult(JSON.parse(row.resultJson)),
        shareToken: row.shareToken,
      };
    },
  }),

  deleteScan: defineAction({
    description: "Delete one CELAH scan report; only the owner-token holder (not the share-link token) can delete it.",
    request: z.object({ ownerToken: z.string().trim().min(32).max(128).regex(/^[A-Za-z0-9_-]+$/) }),
    response: z.object({ ok: z.boolean() }),
    async handler(args) {
      const db = deps.db;
      await db.delete(schema.scans).where(eq(schema.scans.ownerToken, args.ownerToken));
      
      return { ok: true };
    },
  }),

  createMonitor: defineAction({
    description: "Start monitoring a domain from a tokened scan report without login: store the stack and findings as the baseline, optional alert webhook, return the secret owner token.",
    request: z.object({
      shareToken: tokenSchema,
      ownerToken: tokenSchema.nullable().optional(),
      webhookUrl: webhookSchema,
    }),
    response: z.object({
      ok: z.boolean(),
      error: localizedTextSchema.nullable(),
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
          throw new ScanError(
            tx(
              "Laporan scan tidak ditemukan. Scan dulu, lalu pantau dari laporannya.",
              "Scan report not found. Run a scan first, then monitor from its report.",
            ),
          );
        }
        const result = normalizeLegacyResult(JSON.parse(scan.resultJson));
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
          throw new ScanError(
            tx(
              `Batas ${MAX_MONITORS_PER_OWNER} domain per token pemilik tercapai. Berhenti memantau salah satu dulu.`,
              `The limit of ${MAX_MONITORS_PER_OWNER} domains per owner token has been reached. Stop monitoring one first.`,
            ),
          );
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
        if (!row) throw new Error("monitor insert failed");
        
        return { ok: true, error: null, existed: false, ownerToken, monitor: monitorSummary(row) };
      } catch (e) {
        return { ok: false, error: errorMessage(e), existed: false, ownerToken: null, monitor: null };
      }
    },
  }),

  listMonitors: defineAction({
    description: "List the monitored domains owned by one secret owner token, without login; other tokens see nothing.",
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
    description: "Change or remove one monitor's alert webhook; owner token required, a new webhook must be public HTTPS validated against SSRF.",
    request: z.object({ ownerToken: tokenSchema, monitorId: z.number().int().positive(), webhookUrl: webhookSchema }),
    response: z.object({
      ok: z.boolean(),
      error: localizedTextSchema.nullable(),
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
    description: "Stop monitoring one domain; that monitor's owner token is required.",
    request: z.object({ ownerToken: tokenSchema, monitorId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean(), error: localizedTextSchema.nullable() }),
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
    description: "Check one monitor now: re-match the stored stack against advisories, webhook alert only when a CVE is new; owner token required and cooldown-limited.",
    request: z.object({ ownerToken: tokenSchema, monitorId: z.number().int().positive() }),
    response: z.object({
      ok: z.boolean(),
      error: localizedTextSchema.nullable(),
      newFindings: z.array(alertFindingSchema),
      webhookStatus: z.enum(["sent", "failed", "no-webhook", "no-new"]).nullable(),
      webhookError: localizedTextSchema.nullable(),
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
          throw new ScanError(
            tx(
              `Pemeriksaan manual dibatasi. Coba lagi dalam ±${waitMin} menit; pemeriksaan berkala harian tetap jalan.`,
              `Manual checks are rate-limited. Try again in about ${waitMin} minutes; the daily periodic check still runs.`,
            ),
          );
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
    description: "Send one test payload to your own monitor webhook so the owner can prove the alert channel works; owner token required.",
    request: z.object({ ownerToken: tokenSchema, monitorId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean(), error: localizedTextSchema.nullable(), status: z.number().nullable() }),
    async handler(args) {
      try {
        const row = await loadOwnedMonitor(deps, args.ownerToken, args.monitorId);
        if (!row.webhookUrl) {
          throw new ScanError(
            tx(
              "Pantauan ini belum punya webhook. Isi webhook dulu.",
              "This monitor has no webhook yet. Add a webhook first.",
            ),
          );
        }
        const sent = await sendWebhookAlert(
          row.webhookUrl,
          {
            event: "celah.webhook_uji",
            domain: row.target,
            checked_at: new Date().toISOString(),
            message: "CELAH webhook test: this domain monitor alert channel is connected. New CVE alerts will arrive with the celah.cve_baru event.",
          },
          deps.resolveDns,
        );
        return { ok: sent.ok, error: toLocalizedText(sent.error), status: sent.status };
      } catch (e) {
        return { ok: false, error: errorMessage(e), status: null };
      }
    },
  }),

  refreshMonitors: defineAction({
    description: "Daily periodic check of all monitors: re-match stored stacks against advisories and send a webhook only when a CVE is new; recently checked monitors are skipped.",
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
    description: "Create a domain-ownership proof challenge for verified-owner mode: a single-use random token bound to the browser's secret owner token, with DNS TXT, well-known file, and meta-tag instructions.",
    request: z.object({
      domain: z.string().trim().min(1, "Enter your domain first.").max(300),
      ownerToken: tokenSchema.nullable().optional(),
    }),
    response: z.object({
      ok: z.boolean(),
      error: localizedTextSchema.nullable(),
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
      const fail = (error: LocalizedText) => ({
        ok: false, error, ownerToken: null, domain: null, challengeToken: null,
        expiresAt: null, dnsName: null, dnsValue: null, fileUrl: null, metaTag: null,
        userAgent: CELAH_USER_AGENT,
      });
      try {
        const domain = parseOwnerDomain(args.domain);
        const ownerToken = args.ownerToken ?? newShareToken();
        const ownerTokenHash = await hashToken(ownerToken);
        // Anti-abuse: limit challenge creation per domain per hour.
        const hourAgo = new Date(Date.now() - 60 * 60 * 1000);
        const recent = await db
          .select()
          .from(schema.ownerChallenges)
          .where(eq(schema.ownerChallenges.domain, domain));
        if (recent.filter((r) => r.createdAt.getTime() > hourAgo.getTime()).length >= CHALLENGE_MAX_PER_DOMAIN_HOUR) {
          throw new ScanError(
            tx(
              `Terlalu banyak tantangan verifikasi dibuat untuk ${domain} dalam sejam terakhir. Coba lagi nanti.`,
              `Too many verification challenges were created for ${domain} in the last hour. Try again later.`,
            ),
          );
        }
        // This owner's older challenge for the same domain is burned: a
        // proof token shown before can no longer be used.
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
    description: "Check domain-ownership proof (DNS TXT, well-known file, meta tag) for one challenge; a match verifies the domain for 30 days for that owner token, and the proof token is burned after one use.",
    request: z.object({ ownerToken: tokenSchema, challengeToken: tokenSchema }),
    response: z.object({
      ok: z.boolean(),
      error: localizedTextSchema.nullable(),
      verified: z.boolean(),
      domain: z.string().nullable(),
      method: z.enum(["dns-txt", "well-known", "meta-tag"]).nullable(),
      expiresAt: z.string().nullable(),
      checks: z.array(
        z.object({
          method: z.enum(["dns-txt", "well-known", "meta-tag"]),
          found: z.boolean(),
          detail: localizedTextSchema,
        }),
      ),
    }),
    async handler(args) {
      const db = deps.db;
      const fail = (error: LocalizedText) => ({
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
          throw new ScanError(
            tx(
              "Token verifikasi tidak dikenal untuk token pemilik ini. Buat tantangan baru dari browser yang sama, lalu pasang buktinya.",
              "Verification token not recognized for this owner token. Create a new challenge from the same browser, then install its proof.",
            ),
          );
        }
        if (challenge.consumedAt) {
          throw new ScanError(
            tx(
              "Token verifikasi ini sudah pernah dipakai dan hangus. Buat tantangan baru bila perlu verifikasi ulang.",
              "This verification token was already used and is burned. Create a new challenge if you need to verify again.",
            ),
          );
        }
        if (challenge.expiresAt.getTime() <= Date.now()) {
          throw new ScanError(
            tx(
              "Tantangan verifikasi ini sudah kedaluwarsa. Buat tantangan baru, lalu pasang token barunya.",
              "This verification challenge has expired. Create a new challenge, then install its new token.",
            ),
          );
        }
        if (challenge.attempts >= VERIFY_MAX_ATTEMPTS) {
          throw new ScanError(
            tx(
              "Tantangan ini sudah terlalu sering diperiksa. Buat tantangan baru dengan token segar.",
              "This challenge has been checked too many times. Create a new challenge with a fresh token.",
            ),
          );
        }
        if (
          challenge.lastAttemptAt &&
          Date.now() - challenge.lastAttemptAt.getTime() < VERIFY_CHECK_COOLDOWN_MS
        ) {
          const waitSec = Math.ceil(
            (VERIFY_CHECK_COOLDOWN_MS - (Date.now() - challenge.lastAttemptAt.getTime())) / 1000,
          );
          throw new ScanError(
            tx(
              `Pemeriksaan verifikasi dibatasi agar tidak membebani DNS/servermu. Coba lagi dalam ±${waitSec} detik.`,
              `Verification checks are rate-limited so your DNS/server is not loaded. Try again in about ${waitSec} seconds.`,
            ),
          );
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
          throw new ScanError(
            tx(
              `Batas ${MAX_VERIFIED_PER_OWNER} domain terverifikasi per token pemilik tercapai. Cabut salah satu dulu.`,
              `The limit of ${MAX_VERIFIED_PER_OWNER} verified domains per owner token has been reached. Revoke one first.`,
            ),
          );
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
    description: "List the verified domains owned by one secret owner token, without login; other tokens see nothing.",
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
    description: "Revoke one domain's ownership verification; the owner token that verified it is required, and deep scans of that domain stop immediately.",
    request: z.object({ ownerToken: tokenSchema, domainId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean(), error: localizedTextSchema.nullable() }),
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
          throw new ScanError(
            tx(
              "Domain terverifikasi tidak ditemukan untuk token pemilik itu. Token salah atau verifikasi sudah dicabut.",
              "Verified domain not found for that owner token. The token is wrong or the verification was already revoked.",
            ),
          );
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
