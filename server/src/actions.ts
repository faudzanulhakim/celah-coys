import { defineAction, z, type ActionsModule, type Ctx } from "@hatch/space-sdk";
import { desc, eq } from "drizzle-orm";
import * as schema from "./schema";
import { privileged } from "@space/privileged";
import {
  ScanError,
  fetchKev,
  stageCheckAssets,
  stageFetchHomepage,
  stageMatchCves,
  type PartialScan,
  type ScanResult,
} from "./scanner";

const componentSchema = z.object({
  name: z.string(),
  kind: z.enum(["server", "runtime", "cms", "plugin", "theme", "library", "script", "framework", "build"]),
  version: z.string().nullable(),
  versionConfidence: z.enum(["kuat", "sedang", "tidak diketahui"]),
  evidence: z.string(),
  npmPackage: z.string().nullable(),
  note: z.string().nullable(),
  checkedCve: z.boolean(),
});

const findingSchema = z.object({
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
});

const resultSchema = z.object({
  target: z.string(),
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
    })
    .nullable(),
  thirdPartyScripts: z.array(
    z.object({ host: z.string(), count: z.number(), sriCount: z.number(), example: z.string() }),
  ),
  verdict: z.enum(["bahaya", "kemungkinan", "aman", "belum"]),
  findings: z.array(findingSchema),
  components: z.array(componentSchema),
  notes: z.array(z.string()),
  kevChecked: z.boolean(),
  epssChecked: z.boolean(),
});

const scanSummarySchema = z.object({
  id: z.number(),
  target: z.string(),
  verdict: z.enum(["bahaya", "kemungkinan", "aman", "belum"]).nullable(),
  dangerCount: z.number(),
  possibleCount: z.number(),
  kevCount: z.number(),
  componentCount: z.number(),
  faviconUrl: z.string().nullable(),
  createdAt: z.string(),
});

function dnsResolver(ctx: Ctx) {
  return async (hostname: string): Promise<string[]> => {
    const res = await ctx.executePrivileged(privileged.dnsLookup, { hostname });
    if (res.error) throw new Error(res.error);
    return res.addresses;
  };
}

function errorMessage(e: unknown): string {
  if (e instanceof ScanError) return e.message;
  return "Scan gagal karena kesalahan tak terduga. Coba lagi.";
}

async function loadPartial(ctx: Ctx, scanId: number): Promise<{ row: typeof schema.scans.$inferSelect; partial: PartialScan }> {
  const db = ctx.db<typeof schema>();
  const [row] = await db.select().from(schema.scans).where(eq(schema.scans.id, scanId));
  if (!row || !row.partialJson) throw new ScanError("Sesi scan tidak ditemukan. Mulai scan baru.");
  return { row, partial: JSON.parse(row.partialJson) as PartialScan };
}

function parseKevCache(json: string): Map<string, string | null> {
  const parsed = JSON.parse(json) as unknown;
  if (Array.isArray(parsed)) return new Map(parsed.map((id) => [String(id), null]));
  return new Map(Object.entries(parsed as Record<string, string | null>));
}

async function kevCached(ctx: Ctx): Promise<Map<string, string | null> | null> {
  const db = ctx.db<typeof schema>();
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
function normalizeResult(raw: Partial<ScanResult> & Pick<ScanResult, "target" | "finalUrl" | "httpStatus" | "scannedAt" | "verdict" | "findings" | "components" | "notes" | "kevChecked" | "epssChecked">): ScanResult {
  return {
    durationMs: null,
    pageTitle: null,
    serverHeader: null,
    assetCount: 0,
    assetChecksCount: 0,
    redirectChain: [],
    securityHeaders: [],
    tls: null,
    thirdPartyScripts: [],
    ...raw,
    // Favicon laporan lama berupa URL remote tidak dirender lagi.
    faviconUrl: raw.faviconUrl && !/^https?:\/\//i.test(raw.faviconUrl) ? raw.faviconUrl : null,
    findings: raw.findings.map((f) => {
      const partial = f as Partial<typeof f> & typeof f;
      return {
        ...partial,
        cvssVector: partial.cvssVector ?? null,
        affectedRange: partial.affectedRange ?? null,
        references: partial.references ?? [],
        kevDateAdded: partial.kevDateAdded ?? null,
        epssPercentile: partial.epssPercentile ?? null,
      };
    }),
  };
}

export const Actions = {
  scanStart: defineAction({
    description: "Tahap 1 scan CELAH: validasi target publik, ambil halaman utama, fingerprint stack yang terekspos.",
    privileged: [privileged.dnsLookup, privileged.tlsProbe],
    request: z.object({ target: z.string().trim().min(1, "Isi domain atau URL dulu.").max(300) }),
    response: z.object({
      ok: z.boolean(),
      scanId: z.number().nullable(),
      error: z.string().nullable(),
      finalUrl: z.string().nullable(),
      componentCount: z.number(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      try {
        const partial = await stageFetchHomepage(args.target, dnsResolver(ctx));
        if (partial.faviconData) {
          try {
            const bytes = Uint8Array.from(atob(partial.faviconData.base64), (ch) => ch.charCodeAt(0));
            const key = `favicon/${partial.target}-${Date.now()}`;
            await ctx.blobs.put(key, bytes, { contentType: partial.faviconData.contentType });
            partial.faviconUrl = await ctx.blobs.getUrl(key);
          } catch { partial.faviconUrl = null; }
          partial.faviconData = null;
        }
        const final = new URL(partial.finalUrl);
        if (final.protocol === "https:") {
          try {
            const probe = await ctx.executePrivileged(privileged.tlsProbe, { hostname: final.hostname });
            partial.tls = probe.tls;
            if (!probe.tls) partial.notes.push("Sertifikat TLS tidak bisa diambil saat scan ini.");
          } catch {
            partial.notes.push("Sertifikat TLS tidak bisa diambil saat scan ini.");
          }
        }
        const [row] = await db
          .insert(schema.scans)
          .values({
            target: partial.target,
            finalUrl: partial.finalUrl,
            status: "running",
            stage: "aset",
            partialJson: JSON.stringify(partial),
          })
          .returning();
        if (!row) throw new Error("insert scan gagal");
        return { ok: true, scanId: row.id, error: null, finalUrl: partial.finalUrl, componentCount: partial.components.length };
      } catch (e) {
        return { ok: false, scanId: null, error: errorMessage(e), finalUrl: null, componentCount: 0 };
      }
    },
  }),

  scanAssets: defineAction({
    description: "Tahap 2 scan CELAH: kuatkan bukti versi dari banner file JS, readme plugin, dan header theme WordPress.",
    privileged: [privileged.dnsLookup],
    request: z.object({ scanId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean(), error: z.string().nullable() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      try {
        const { partial } = await loadPartial(ctx, args.scanId);
        const updated = await stageCheckAssets(partial, dnsResolver(ctx));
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
    description: "Tahap 3 scan CELAH: cocokkan komponen berversi ke CVE OSV, perkaya KEV dan EPSS, simpan laporan.",
    request: z.object({ scanId: z.number().int().positive() }),
    response: z.object({
      ok: z.boolean(),
      error: z.string().nullable(),
      result: resultSchema.nullable(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      try {
        const { partial } = await loadPartial(ctx, args.scanId);
        const kev = await kevCached(ctx);
        const result: ScanResult = await stageMatchCves(partial, kev);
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
        ctx.invalidateQueries();
        return { ok: true, error: null, result };
      } catch (e) {
        return { ok: false, error: errorMessage(e), result: null };
      }
    },
  }),

  listScans: defineAction({
    description: "Daftar riwayat scan CELAH terakhir beserta vonisnya.",
    request: z.object({ limit: z.number().int().positive().max(50).default(15) }),
    response: z.object({ scans: z.array(scanSummarySchema) }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const rows = await db
        .select()
        .from(schema.scans)
        .where(eq(schema.scans.status, "done"))
        .orderBy(desc(schema.scans.id))
        .limit(args.limit);
      return {
        scans: rows.map((r) => {
          let kevCount = 0;
          let componentCount = 0;
          let faviconUrl: string | null = null;
          try {
            const parsed = r.resultJson ? (JSON.parse(r.resultJson) as Partial<ScanResult>) : null;
            kevCount = parsed?.findings?.filter((f) => f.kev).length ?? 0;
            componentCount = parsed?.components?.length ?? 0;
            // Favicon laporan lama berupa URL remote tidak dirender lagi.
            faviconUrl = parsed?.faviconUrl && !/^https?:\/\//i.test(parsed.faviconUrl) ? parsed.faviconUrl : null;
          } catch { /* ringkasan tetap tampil tanpa hitungan detail */ }
          return {
            id: r.id,
            target: r.target,
            verdict: r.verdict,
            dangerCount: r.dangerCount,
            possibleCount: r.possibleCount,
            kevCount,
            componentCount,
            faviconUrl,
            createdAt: r.createdAt.toISOString(),
          };
        }),
      };
    },
  }),

  getScan: defineAction({
    description: "Ambil laporan lengkap satu scan CELAH dari riwayat.",
    request: z.object({ scanId: z.number().int().positive() }),
    response: z.object({ result: resultSchema.nullable() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const [row] = await db.select().from(schema.scans).where(eq(schema.scans.id, args.scanId));
      if (!row?.resultJson) return { result: null };
      return { result: normalizeResult(JSON.parse(row.resultJson) as ScanResult) };
    },
  }),

  deleteScan: defineAction({
    description: "Hapus satu laporan scan CELAH dari riwayat.",
    request: z.object({ scanId: z.number().int().positive() }),
    response: z.object({ ok: z.boolean() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      await db.delete(schema.scans).where(eq(schema.scans.id, args.scanId));
      ctx.invalidateQueries();
      return { ok: true };
    },
  }),
} satisfies ActionsModule;
