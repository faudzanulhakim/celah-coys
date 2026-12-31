// Standalone CELAH server: one Bun process serves the UI, the no-login
// scan API, tokened reports, monitoring + webhooks, and dynamic SVG
// badges. Data lives in local SQLite. No host runtime involved.
// API errors are bilingual { id, en } via tx(); logs/comments are English.

import { Database } from "bun:sqlite";
import { drizzle } from "drizzle-orm/bun-sqlite";
import { desc, eq } from "drizzle-orm";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { createActions, normalizeLegacyResult, type ActionName } from "../server/src/actions";
import * as schema from "../server/src/schema";
import { parseTarget, tx, type ScanResult } from "../server/src/scanner";
import { badgeSvg } from "../client/src/reportExport";
import { resolveDns, tlsProbe } from "./net";
import { renderEnabled, renderPage } from "./render";
import { SlidingWindowLimiter } from "./abuse";

const envInt = (name: string, fallback: number) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
};

const PORT = envInt("PORT", 3000);
const HOST = process.env.HOST ?? "0.0.0.0";
const DATA_DIR = resolve(process.env.DATA_DIR ?? "./data");
const DB_PATH = process.env.DATABASE_PATH ?? join(DATA_DIR, "celah.db");
const RATE_LIMIT_PER_HOUR = envInt("RATE_LIMIT_PER_HOUR", 10);
const MAX_CONCURRENT_SCANS = Math.max(1, envInt("MAX_CONCURRENT_SCANS", 3));
const SCAN_CACHE_TTL_MS = envInt("SCAN_CACHE_TTL_MS", 60 * 60 * 1000);
const TRUST_PROXY = process.env.TRUST_PROXY === "1";
const MONITOR_REFRESH_MS = envInt("MONITOR_REFRESH_MS", 60 * 60 * 1000);
// Temporary scan reports: 24 hours by default, then automatically
// deleted from SQLite. Fractional values are accepted (e.g. 0.001) for
// testing/operators. 0 = retention explicitly disabled by the operator.
const REPORT_RETENTION_HOURS = (() => {
  const n = Number(process.env.REPORT_RETENTION_HOURS ?? 24);
  return Number.isFinite(n) && n >= 0 ? n : 24;
})();
const REPORT_RETENTION_MS = REPORT_RETENTION_HOURS * 60 * 60 * 1000;

mkdirSync(dirname(DB_PATH), { recursive: true });
const sqlite = new Database(DB_PATH, { create: true });
sqlite.exec("PRAGMA journal_mode = WAL;");
sqlite.exec(`
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  final_url TEXT,
  status TEXT NOT NULL,
  stage TEXT NOT NULL,
  verdict TEXT,
  danger_count INTEGER NOT NULL DEFAULT 0,
  possible_count INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  share_token TEXT UNIQUE,
  owner_token TEXT UNIQUE,
  partial_json TEXT,
  result_json TEXT,
  created_at INTEGER NOT NULL,
  finished_at INTEGER
);
CREATE TABLE IF NOT EXISTS monitors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  owner_token TEXT NOT NULL,
  webhook_url TEXT,
  baseline_json TEXT NOT NULL,
  last_verdict TEXT,
  total_new_count INTEGER NOT NULL DEFAULT 0,
  last_alert_json TEXT,
  last_checked_at INTEGER,
  last_manual_check_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS monitors_owner_token_idx ON monitors (owner_token);
CREATE UNIQUE INDEX IF NOT EXISTS monitors_owner_target_unique ON monitors (owner_token, target);
CREATE TABLE IF NOT EXISTS kev_cache (
  id INTEGER PRIMARY KEY,
  cve_ids_json TEXT NOT NULL,
  fetched_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_challenges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL,
  owner_token_hash TEXT NOT NULL,
  challenge_token_hash TEXT NOT NULL UNIQUE,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_attempt_at INTEGER,
  consumed_at INTEGER,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS owner_challenges_owner_domain_idx ON owner_challenges (owner_token_hash, domain);
CREATE INDEX IF NOT EXISTS owner_challenges_domain_created_idx ON owner_challenges (domain, created_at);
CREATE TABLE IF NOT EXISTS verified_domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL,
  owner_token_hash TEXT NOT NULL,
  method TEXT NOT NULL,
  verified_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_deep_scan_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS verified_domains_owner_domain_unique ON verified_domains (owner_token_hash, domain);
CREATE INDEX IF NOT EXISTS verified_domains_domain_idx ON verified_domains (domain);
CREATE TABLE IF NOT EXISTS ct_cache (
  domain TEXT PRIMARY KEY,
  names_json TEXT NOT NULL,
  total_found INTEGER NOT NULL,
  fetched_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ct_cache_fetched_at_idx ON ct_cache (fetched_at);
CREATE TABLE IF NOT EXISTS nvd_cache (
  cache_key TEXT PRIMARY KEY,
  response_json TEXT NOT NULL,
  fetched_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS nvd_cache_fetched_at_idx ON nvd_cache (fetched_at);
`);

const db = drizzle(sqlite, { schema });

// Physically delete expired reports. The monitors table is untouched:
// monitors owned by an owner token live until the owner stops them.
function cleanupExpiredReports(): number {
  if (REPORT_RETENTION_MS <= 0) return 0;
  const cutoff = Date.now() - REPORT_RETENTION_MS;
  const info = sqlite
    .query("DELETE FROM scans WHERE COALESCE(finished_at, created_at) < ?")
    .run(cutoff);
  return Number(info.changes ?? 0);
}
function cleanupExpiredChallenges(): void {
  sqlite.query("DELETE FROM owner_challenges WHERE expires_at < ?").run(Date.now());
}
// The crt.sh CT-log cache is only fresh for 24 hours; expired rows are
// physically dropped so old subdomain names do not pile up in SQLite.
function cleanupExpiredCtCache(): void {
  sqlite
    .query("DELETE FROM ct_cache WHERE fetched_at < ?")
    .run(Date.now() - 24 * 60 * 60 * 1000);
}
function cleanupExpiredNvdCache(): void {
  sqlite
    .query("DELETE FROM nvd_cache WHERE fetched_at < ?")
    .run(Date.now() - 24 * 60 * 60 * 1000);
}
cleanupExpiredReports();
cleanupExpiredChallenges();
cleanupExpiredCtCache();
cleanupExpiredNvdCache();
setInterval(() => {
  cleanupExpiredReports();
  cleanupExpiredChallenges();
  cleanupExpiredCtCache();
  cleanupExpiredNvdCache();
}, 10 * 60 * 1000).unref?.();
// 24-hour SQLite NVD cache; headless rendering only when the operator
// enables CELAH_RENDER=1 (needs system Chromium in the image/host).
const nvdCache = {
  async get(key: string): Promise<string | null> {
    const row = sqlite
      .query("SELECT response_json, fetched_at FROM nvd_cache WHERE cache_key = ?")
      .get(key) as { response_json: string; fetched_at: number } | null;
    if (!row || Date.now() - row.fetched_at >= 24 * 60 * 60 * 1000) return null;
    return row.response_json;
  },
  async set(key: string, value: string): Promise<void> {
    sqlite
      .query(
        "INSERT INTO nvd_cache (cache_key, response_json, fetched_at) VALUES (?, ?, ?) " +
          "ON CONFLICT(cache_key) DO UPDATE SET response_json = excluded.response_json, fetched_at = excluded.fetched_at",
      )
      .run(key, value, Date.now());
  },
};
const actions = createActions({
  db,
  resolveDns,
  tlsProbe,
  nvdCache,
  ...(renderEnabled() ? { renderPage } : {}),
});

// ---------- Public abuse protection ----------

const HOUR_MS = 60 * 60 * 1000;
const scanLimiter = new SlidingWindowLimiter(RATE_LIMIT_PER_HOUR, HOUR_MS);
const actionLimiter = new SlidingWindowLimiter(240, 60 * 1000);
const ownerVerifyLimiter = new SlidingWindowLimiter(30, HOUR_MS);
let activeScans = 0;
const scanSlots = new Map<number, number>(); // scanId -> slot taken at
const cachedScanIds = new Set<number>();

function clientIp(req: Request, server: Bun.Server<undefined>): string {
  if (TRUST_PROXY) {
    const forwarded = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
    if (forwarded) return forwarded;
  }
  return server.requestIP(req)?.address ?? "unknown";
}

function releaseSlot(scanId: number) {
  if (scanSlots.delete(scanId)) activeScans = Math.max(0, activeScans - 1);
}

// Slots abandoned by a client (tab closed mid-scan) are released after
// 10 minutes so they cannot lock the server forever.
setInterval(() => {
  const cutoff = Date.now() - 10 * 60 * 1000;
  for (const [scanId, takenAt] of scanSlots) {
    if (takenAt < cutoff) releaseSlot(scanId);
  }
}, 60 * 1000).unref?.();

// ---------- Scan result cache ----------

function targetKey(input: string): string | null {
  try {
    const url = parseTarget(input);
    return `${url.hostname.toLowerCase()}${url.pathname === "/" ? "" : url.pathname}`;
  } catch {
    return null;
  }
}

async function findCachedScan(input: string) {
  cleanupExpiredReports();
  if (SCAN_CACHE_TTL_MS === 0) return null;
  const key = targetKey(input);
  if (!key) return null;
  const rows = await db
    .select()
    .from(schema.scans)
    .where(eq(schema.scans.status, "done"))
    .orderBy(desc(schema.scans.finishedAt))
    .limit(50);
  const now = Date.now();
  return (
    rows.find((row) => {
      if (!row.resultJson || !row.finishedAt) return false;
      if (now - row.finishedAt.getTime() >= SCAN_CACHE_TTL_MS) return false;
      if (targetKey(row.finalUrl ?? row.target) !== key) return false;
      try {
        const parsed = JSON.parse(row.resultJson) as Partial<ScanResult>;
        if (parsed.deepScan || parsed.ownerVerified) return false;
      } catch {
        return false;
      }
      return true;
    }) ?? null
  );
}

function newToken(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------- Action dispatch with abuse controls ----------

interface ActionReply {
  status: number;
  body: unknown;
}

async function dispatch(
  action: string,
  args: Record<string, unknown>,
  ip: string,
): Promise<ActionReply> {
  if (!(action in actions)) {
    return { status: 404, body: { ok: false, error: tx("Action tidak dikenal.", "Unknown action.") } };
  }
  const name = action as ActionName;
  const def = actions[name] as unknown as {
    request: { parse: (v: unknown) => Record<string, unknown> };
    handler: (a: Record<string, unknown>) => Promise<Record<string, unknown>>;
  };
  let parsed: Record<string, unknown>;
  try {
    parsed = def.request.parse(args);
  } catch {
    return { status: 400, body: { ok: false, error: tx("Parameter tidak valid.", "Invalid parameters.") } };
  }

  // General limit for all actions: 240/minute/IP.
  if (!actionLimiter.allow(ip)) {
    return { status: 429, body: { ok: false, error: tx("Terlalu banyak permintaan. Tunggu sebentar.", "Too many requests. Wait a moment.") } };
  }

  // Owner-proof challenges/checks: 30/hour/IP.
  if (
    (name === "createOwnerChallenge" || name === "checkOwnerVerification") &&
    !ownerVerifyLimiter.allow(ip)
  ) {
    return {
      status: 429,
      body: { ok: false, error: tx("Terlalu banyak permintaan verifikasi pemilik dari alamat ini. Coba lagi nanti.", "Too many owner-verification requests from this address. Try again later.") },
    };
  }

  if (name === "scanStart") {
    const target = String(parsed.target ?? "");
    // An owner deep scan is never answered from cache: token verification
    // in the handler must run every time.
    const deepRequested = Boolean(parsed.requireOwnerVerified || parsed.verifiedOwnerToken);
    // Cache first: a recently scanned domain uses no scan quota.
    const cached = deepRequested ? null : await findCachedScan(target);
    if (cached?.resultJson) {
      const result = normalizeLegacyResult(JSON.parse(cached.resultJson) as ScanResult);
      const ownerToken = newToken();
      const [row] = await db
        .insert(schema.scans)
        .values({
          target: cached.target,
          finalUrl: cached.finalUrl,
          status: "done",
          stage: "done",
          verdict: result.verdict,
          dangerCount: result.findings.filter((f) => f.confidence === "confirmed").length,
          possibleCount: result.findings.filter((f) => f.confidence === "possible").length,
          shareToken: newToken(),
          ownerToken,
          partialJson: "{}",
          resultJson: JSON.stringify(result),
          finishedAt: new Date(),
        })
        .returning();
      if (row) {
        cachedScanIds.add(row.id);
        return {
          status: 200,
          body: {
            ok: true,
            result: {
              ok: true,
              scanId: row.id,
              ownerToken,
              error: null,
              finalUrl: result.finalUrl,
              componentCount: result.components.length,
            },
          },
        };
      }
    }
    if (!scanLimiter.allow(ip)) {
      return {
        status: 429,
        body: {
          ok: false,
          error: tx(
            `Batas ${RATE_LIMIT_PER_HOUR} scan per jam untuk alamat ini tercapai. Coba lagi nanti.`,
            `The limit of ${RATE_LIMIT_PER_HOUR} scans per hour for this address has been reached. Try again later.`,
          ),
        },
      };
    }
    if (activeScans >= MAX_CONCURRENT_SCANS) {
      scanLimiter.refund(ip);
      return {
        status: 429,
        body: { ok: false, error: tx("Server sedang memindai domain lain. Coba lagi sebentar.", "The server is scanning another domain. Try again shortly.") },
      };
    }
    activeScans += 1;
    try {
      const result = await def.handler(parsed);
      const scanId = typeof result.scanId === "number" ? result.scanId : null;
      if (result.ok && scanId !== null) {
        scanSlots.set(scanId, Date.now());
      } else {
        activeScans = Math.max(0, activeScans - 1);
        scanLimiter.refund(ip); // a scan that failed validation uses no quota
      }
      return { status: 200, body: { ok: true, result } };
    } catch (e) {
      activeScans = Math.max(0, activeScans - 1);
      scanLimiter.refund(ip);
      throw e;
    }
  }

  if (name === "scanAssets" && cachedScanIds.has(Number(parsed.scanId))) {
    return { status: 200, body: { ok: true, result: { ok: true, error: null } } };
  }
  if (name === "scanFinish" && cachedScanIds.has(Number(parsed.scanId))) {
    const [row] = await db
      .select()
      .from(schema.scans)
      .where(eq(schema.scans.id, Number(parsed.scanId)));
    cachedScanIds.delete(Number(parsed.scanId));
    if (row?.resultJson && row.ownerToken === parsed.ownerToken) {
      return {
        status: 200,
        body: {
          ok: true,
          result: {
            ok: true,
            error: null,
            result: normalizeLegacyResult(JSON.parse(row.resultJson) as ScanResult),
            shareToken: row.shareToken,
          },
        },
      };
    }
    return {
      status: 200,
      body: { ok: true, result: { ok: false, error: tx("Sesi scan tidak valid. Mulai scan baru.", "Invalid scan session. Start a new scan."), result: null, shareToken: null } },
    };
  }

  try {
    const result = await def.handler(parsed);
    if (name === "scanFinish") releaseSlot(Number(parsed.scanId));
    return { status: 200, body: { ok: true, result } };
  } catch (e) {
    if (name === "scanFinish") releaseSlot(Number(parsed.scanId));
    throw e;
  }
}

// Full scan in one endpoint for the public API: four stages run on the
// server. A stage-4 (CT log) failure does not fail the report.
async function fullScan(target: string, ip: string): Promise<ActionReply> {
  const start = await dispatch("scanStart", { target }, ip);
  if (start.status !== 200) return start;
  const startResult = (start.body as { result: Record<string, unknown> }).result;
  if (!startResult.ok) return { status: 422, body: { ok: false, error: startResult.error } };
  const scanId = startResult.scanId as number;
  const ownerToken = startResult.ownerToken as string;
  const assets = await dispatch("scanAssets", { scanId, ownerToken }, ip);
  const assetsResult = (assets.body as { result: Record<string, unknown> }).result;
  if (!assetsResult.ok) {
    releaseSlot(scanId);
    return { status: 422, body: { ok: false, error: assetsResult.error } };
  }
  const finish = await dispatch("scanFinish", { scanId, ownerToken }, ip);
  const finishResult = (finish.body as { result: Record<string, unknown> }).result;
  if (!finishResult.ok) return { status: 422, body: { ok: false, error: finishResult.error } };
  let result = finishResult.result;
  try {
    const subs = await dispatch("scanSubdomains", { scanId, ownerToken }, ip);
    const subsResult = (subs.body as { result?: Record<string, unknown> }).result;
    if (subs.status === 200 && subsResult?.ok && subsResult.result) {
      result = subsResult.result;
    }
  } catch { /* the main report is still returned as-is */ }
  return {
    status: 200,
    body: { ok: true, result, shareToken: finishResult.shareToken },
  };
}

// ---------- Dynamic SVG badge ----------

function badgeResponse(svg: string): Response {
  return new Response(svg, {
    headers: {
      "content-type": "image/svg+xml; charset=utf-8",
      "cache-control": "public, max-age=300",
    },
  });
}

function unknownBadge(domain: string, lang: "id" | "en" = "en"): string {
  return badgeSvg({
    target: domain,
    verdict: "unverified",
    findings: [],
  } as unknown as Parameters<typeof badgeSvg>[0], lang);
}

async function badgeForDomain(domain: string, lang: "id" | "en" = "en"): Promise<Response> {
  cleanupExpiredReports();
  const clean = domain.trim().toLowerCase().replace(/^www\./, "");
  const rows = await db
    .select()
    .from(schema.scans)
    .where(eq(schema.scans.status, "done"))
    .orderBy(desc(schema.scans.finishedAt))
    .limit(100);
  const row = rows.find(
    (r) => r.resultJson && r.target.toLowerCase().replace(/^www\./, "") === clean,
  );
  if (!row?.resultJson) return badgeResponse(unknownBadge(clean, lang));
  const result = normalizeLegacyResult(JSON.parse(row.resultJson) as ScanResult);
  return badgeResponse(badgeSvg(result as Parameters<typeof badgeSvg>[0], lang));
}

async function badgeForToken(token: string, lang: "id" | "en" = "en"): Promise<Response> {
  cleanupExpiredReports();
  const [row] = await db
    .select()
    .from(schema.scans)
    .where(eq(schema.scans.shareToken, token));
  if (!row?.resultJson || row.status !== "done") return badgeResponse(unknownBadge("report", lang));
  const result = normalizeLegacyResult(JSON.parse(row.resultJson) as ScanResult);
  return badgeResponse(badgeSvg(result as Parameters<typeof badgeSvg>[0], lang));
}

// ---------- Static client ----------

const clientDirCandidates = [
  join(import.meta.dir, "client"), // dist/server.js + dist/client
  join(import.meta.dir, "..", "dist", "client"), // dev: standalone/server.ts
];
const clientDir = clientDirCandidates.find((dir) => existsSync(join(dir, "index.html")));

const SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "content-security-policy":
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; font-src 'self' data:; base-uri 'self'; form-action 'self'",
};

function json(body: unknown, status = 200): Response {
  return Response.json(body, { status, headers: SECURITY_HEADERS });
}

async function serveStatic(pathname: string): Promise<Response> {
  if (!clientDir) {
    return new Response("Client not built yet. Run: bun run build", { status: 503 });
  }
  const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const filePath = resolve(join(clientDir, rel));
  if (!filePath.startsWith(resolve(clientDir))) {
    return new Response("Not found", { status: 404 });
  }
  const file = Bun.file(filePath);
  if (await file.exists()) {
    const immutable = rel.startsWith("assets/");
    return new Response(file, {
      headers: {
        ...SECURITY_HEADERS,
        "cache-control": immutable ? "public, max-age=31536000, immutable" : "no-cache",
      },
    });
  }
  // SPA fallback for client routes.
  return new Response(Bun.file(join(clientDir, "index.html")), {
    headers: { ...SECURITY_HEADERS, "cache-control": "no-cache" },
  });
}

// Periodic monitor checks (the handler itself skips monitors that are
// not due yet, so this interval is safe).
if (MONITOR_REFRESH_MS > 0) {
  setInterval(() => {
    actions.refreshMonitors.handler({}).catch(() => undefined);
  }, MONITOR_REFRESH_MS).unref?.();
}

const server = Bun.serve({
  port: PORT,
  hostname: HOST,
  async fetch(req) {
    const url = new URL(req.url);
    const ip = clientIp(req, server);
    try {
      if (url.pathname === "/healthz") {
        return json({ ok: true, service: "celah", activeScans, reportRetentionHours: REPORT_RETENTION_HOURS, render: renderEnabled() });
      }
      if (url.pathname === "/actions" && req.method === "POST") {
        const text = await req.text();
        if (text.length > 65_536) return json({ ok: false, error: tx("Permintaan terlalu besar.", "Request too large.") }, 413);
        let payload: { action?: unknown; args?: unknown };
        try {
          payload = JSON.parse(text) as typeof payload;
        } catch {
          return json({ ok: false, error: tx("JSON tidak valid.", "Invalid JSON.") }, 400);
        }
        if (typeof payload.action !== "string") {
          return json({ ok: false, error: tx("Action tidak dikenal.", "Unknown action.") }, 400);
        }
        const reply = await dispatch(
          payload.action,
          (payload.args ?? {}) as Record<string, unknown>,
          ip,
        );
        return json(reply.body, reply.status);
      }
      if (url.pathname === "/api/scan" && req.method === "POST") {
        const text = await req.text();
        if (text.length > 4096) return json({ ok: false, error: tx("Permintaan terlalu besar.", "Request too large.") }, 413);
        let payload: { target?: unknown };
        try {
          payload = JSON.parse(text) as typeof payload;
        } catch {
          return json({ ok: false, error: tx("JSON tidak valid.", "Invalid JSON.") }, 400);
        }
        if (typeof payload.target !== "string" || !payload.target.trim()) {
          return json({ ok: false, error: tx("Isi target domain dulu.", "Enter a target domain first.") }, 400);
        }
        const reply = await fullScan(payload.target, ip);
        return json(reply.body, reply.status);
      }
      if (url.pathname.startsWith("/api/report/")) cleanupExpiredReports();
      const reportMatch = url.pathname.match(/^\/api\/report\/([A-Za-z0-9_-]{32,128})$/);
      if (reportMatch?.[1] && req.method === "GET") {
        const data = await actions.getScanByToken.handler({ token: reportMatch[1] });
        if (!data.result) return json({ ok: false, error: tx("Laporan tidak ditemukan.", "Report not found.") }, 404);
        return json({ ok: true, result: data.result, shareToken: data.shareToken });
      }
      const badgeTokenMatch = url.pathname.match(/^\/badge\/token\/([A-Za-z0-9_-]{32,128})\.svg$/);
      if (badgeTokenMatch?.[1]) return badgeForToken(badgeTokenMatch[1], url.searchParams.get("lang") === "id" ? "id" : "en");
      const badgeMatch = url.pathname.match(/^\/badge\/(.+)\.svg$/);
      if (badgeMatch?.[1]) return badgeForDomain(decodeURIComponent(badgeMatch[1]), url.searchParams.get("lang") === "id" ? "id" : "en");
      if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/badge/")) {
        return json({ ok: false, error: tx("Endpoint tidak ditemukan.", "Endpoint not found.") }, 404);
      }
      if (req.method !== "GET" && req.method !== "HEAD") {
        return json({ ok: false, error: tx("Metode tidak didukung.", "Method not supported.") }, 405);
      }
      return serveStatic(url.pathname);
    } catch (e) {
      console.error("celah:", e instanceof Error ? e.message : e);
      return json({ ok: false, error: tx("Kesalahan server. Coba lagi.", "Server error. Please try again.") }, 500);
    }
  },
});

console.log(`CELAH listening on http://${HOST}:${server.port} (data: ${DB_PATH})`);
