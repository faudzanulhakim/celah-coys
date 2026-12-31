/* Inventaris stack: semua software terdeteksi dikelompokkan per lapisan,
   dari data hasil scan yang sudah ada (components + cdnWaf + findings).
   Tidak ada komponen karangan: lapisan kosong tidak ditampilkan, versi
   hanya ditulis bila terbaca dari bukti. Dipakai panel laporan, PDF,
   dan ringkasan salin agar ketiganya selalu sama. Label mengikuti
   bahasa UI (ID/EN) versi mandiri. */

import type { Lang } from "./lang";

export interface InventoryComponent {
  name: string;
  kind: string;
  version: string | null;
  versionConfidence: string;
  evidence: string;
  note: string | null;
  checkedCve: boolean;
  eol?: string | null;
}

export interface InventoryFinding {
  component: string;
  confidence: "terkonfirmasi" | "kemungkinan";
  kev: boolean;
}

export interface InventorySource {
  components: InventoryComponent[];
  findings: InventoryFinding[];
  cdnWaf?: { name: string; evidence: string }[] | null;
}

export type InventoryStatus = "bahaya" | "kemungkinan" | "belum" | "aman";

export interface InventoryRow {
  name: string;
  version: string | null;
  /** kuat | sedang | tidak diketahui (keyakinan versi dari scanner). */
  versionConfidence: string;
  evidence: string;
  note: string | null;
  eol: string | null;
  status: InventoryStatus;
  confirmedCount: number;
  possibleCount: number;
  kevCount: number;
  checkedCve: boolean;
}

export interface InventoryLayer {
  key: string;
  label: string;
  rows: InventoryRow[];
}

export interface StackInventory {
  layers: InventoryLayer[];
  total: number;
  versioned: number;
  unverified: number;
  clean: number;
}

/* Urutan lapisan dari luar ke dalam: edge dulu, build tool terakhir. */
const LAYERS: { key: string; label: Record<Lang, string>; kinds: string[] }[] = [
  { key: "edge", label: { id: "Edge / CDN-WAF", en: "Edge / CDN-WAF" }, kinds: [] },
  { key: "server", label: { id: "Server", en: "Server" }, kinds: ["server"] },
  { key: "runtime", label: { id: "Runtime", en: "Runtime" }, kinds: ["runtime"] },
  { key: "framework", label: { id: "Framework", en: "Framework" }, kinds: ["framework"] },
  { key: "cms", label: { id: "CMS", en: "CMS" }, kinds: ["cms"] },
  { key: "plugin", label: { id: "Plugin", en: "Plugin" }, kinds: ["plugin"] },
  { key: "theme", label: { id: "Theme", en: "Theme" }, kinds: ["theme"] },
  { key: "library", label: { id: "Library JS", en: "JS library" }, kinds: ["library"] },
  { key: "script", label: { id: "Layanan pihak ketiga", en: "Third-party service" }, kinds: ["script"] },
  { key: "build", label: { id: "Build tool", en: "Build tool" }, kinds: ["build"] },
];

const EDGE_NOTE: Record<Lang, string> = {
  id: "Lapisan CDN/WAF terdeteksi; server origin di belakangnya tersembunyi, jadi lapisannya belum terverifikasi — bukan aman.",
  en: "A CDN/WAF layer was detected; the origin server behind it is hidden, so that layer is unverified — not safe.",
};

const STATUS_RANK: Record<InventoryStatus, number> = {
  bahaya: 0, kemungkinan: 1, belum: 2, aman: 3,
};

function rowFromComponent(c: InventoryComponent, findings: InventoryFinding[]): InventoryRow {
  const mine = findings.filter((f) => f.component === c.name);
  const confirmedCount = mine.filter((f) => f.confidence === "terkonfirmasi").length;
  const possibleCount = mine.length - confirmedCount;
  const status: InventoryStatus =
    confirmedCount > 0 ? "bahaya" : mine.length > 0 ? "kemungkinan" : c.checkedCve ? "aman" : "belum";
  return {
    name: c.name,
    version: c.version,
    versionConfidence: c.versionConfidence,
    evidence: c.evidence,
    note: c.note,
    eol: c.eol ?? null,
    status,
    confirmedCount,
    possibleCount,
    kevCount: mine.filter((f) => f.kev).length,
    checkedCve: c.checkedCve,
  };
}

export function buildStackInventory(result: InventorySource, lang: Lang = "id"): StackInventory {
  const cdnWaf = result.cdnWaf ?? [];
  const edgeNames = new Set(cdnWaf.map((c) => c.name.toLowerCase()));
  // CDN/WAF kadang juga tercatat sebagai komponen server (laporan parsial /
  // CNAME DNS); tampilkan sekali saja di lapisan Edge.
  const components = result.components.filter(
    (c) => !(c.kind === "server" && edgeNames.has(c.name.toLowerCase())),
  );

  const layers: InventoryLayer[] = [];
  for (const layer of LAYERS) {
    let rows: InventoryRow[];
    if (layer.key === "edge") {
      rows = cdnWaf.map((c) => {
        const comp = result.components.find(
          (x) => x.kind === "server" && x.name.toLowerCase() === c.name.toLowerCase(),
        );
        return {
          name: c.name,
          version: null,
          versionConfidence: "tidak diketahui",
          evidence: c.evidence,
          note: comp?.note ?? EDGE_NOTE[lang],
          eol: null,
          status: "belum" as InventoryStatus,
          confirmedCount: 0,
          possibleCount: 0,
          kevCount: 0,
          checkedCve: false,
        };
      });
    } else {
      rows = components
        .filter((c) => layer.kinds.includes(c.kind))
        .map((c) => rowFromComponent(c, result.findings));
    }
    if (rows.length === 0) continue;
    rows.sort(
      (a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status] || a.name.localeCompare(b.name),
    );
    layers.push({ key: layer.key, label: layer.label[lang], rows });
  }

  const all = layers.flatMap((l) => l.rows);
  return {
    layers,
    total: all.length,
    versioned: all.filter((r) => r.version !== null).length,
    unverified: all.filter((r) => r.status === "belum").length,
    clean: all.filter((r) => r.status === "aman").length,
  };
}

/** Status CVE ringkas satu baris inventaris. */
export function inventoryStatusText(row: InventoryRow, lang: Lang = "id"): string {
  const parts: string[] = [];
  if (lang === "en") {
    if (row.confirmedCount > 0) parts.push(`${row.confirmedCount} confirmed CVE${row.confirmedCount === 1 ? "" : "s"}`);
    if (row.possibleCount > 0) parts.push(`${row.possibleCount} likely CVE${row.possibleCount === 1 ? "" : "s"}`);
    if (row.kevCount > 0) parts.push(`${row.kevCount} active KEV`);
    if (parts.length > 0) return parts.join(" · ");
    return row.checkedCve
      ? "clean — checked, no matching CVE"
      : "unverified";
  }
  if (row.confirmedCount > 0) parts.push(`${row.confirmedCount} CVE terkonfirmasi`);
  if (row.possibleCount > 0) parts.push(`${row.possibleCount} CVE kemungkinan`);
  if (row.kevCount > 0) parts.push(`${row.kevCount} KEV aktif`);
  if (parts.length > 0) return parts.join(" · ");
  return row.checkedCve
    ? "bersih — sudah diperiksa, tidak ada CVE cocok"
    : "belum terverifikasi";
}

/** Label keyakinan versi yang terbaca manusia. */
export function inventoryConfidenceText(row: InventoryRow, lang: Lang = "id"): string {
  if (lang === "en") {
    if (row.version === null) return "version not exposed";
    return row.versionConfidence === "kuat"
      ? "strong version evidence"
      : row.versionConfidence === "sedang"
        ? "medium version evidence"
        : "version evidence unknown";
  }
  if (row.version === null) return "versi tidak terekspos";
  return row.versionConfidence === "kuat"
    ? "bukti versi kuat"
    : row.versionConfidence === "sedang"
      ? "bukti versi sedang"
      : "bukti versi tidak diketahui";
}
