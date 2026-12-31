/* Stack inventory: every detected piece of software grouped by layer,
   built from scan data that already exists (components + cdnWaf +
   findings). Nothing is invented: empty layers are not shown, and a
   version is only written when readable from evidence. Used by the
   report panel, the PDF, and the copy summary so all three agree.
   Server text arrives as LocalizedText (legacy stored reports may hold
   plain strings) and is resolved here with pickText for the given
   language; enum codes are normalized to the current English ones.
   The id/en label tables below are this module's own dictionaries —
   it cannot import i18n.ts, whose React chain must stay out of the
   standalone badge import path. */

import {
  normalizeConfidence, normalizeVersionConfidence, pickText,
  type Lang, type LocalizedText, type VerdictCode, type VersionConfidenceCode,
} from "./lang";

export interface InventoryComponent {
  name: string;
  kind: string;
  version: string | null;
  versionConfidence: string;
  evidence: LocalizedText | string;
  note: LocalizedText | string | null;
  checkedCve: boolean;
  eol?: LocalizedText | string | null;
}

export interface InventoryFinding {
  component: string;
  confidence: string;
  kev: boolean;
}

export interface InventorySource {
  components: InventoryComponent[];
  findings: InventoryFinding[];
  cdnWaf?: { name: string; evidence: LocalizedText | string }[] | null;
}

export type InventoryStatus = VerdictCode;

export interface InventoryRow {
  name: string;
  version: string | null;
  /** Normalized version-evidence confidence from the scanner. */
  versionConfidence: VersionConfidenceCode;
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

/* Layer order from outside in: edge first, build tools last. */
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
  danger: 0, possible: 1, unverified: 2, safe: 3,
};

function rowFromComponent(
  c: InventoryComponent, findings: InventoryFinding[], lang: Lang,
): InventoryRow {
  const mine = findings.filter((f) => f.component === c.name);
  const confirmedCount = mine.filter(
    (f) => normalizeConfidence(f.confidence) === "confirmed",
  ).length;
  const possibleCount = mine.length - confirmedCount;
  const status: InventoryStatus =
    confirmedCount > 0 ? "danger" : mine.length > 0 ? "possible" : c.checkedCve ? "safe" : "unverified";
  return {
    name: c.name,
    version: c.version,
    versionConfidence: normalizeVersionConfidence(c.versionConfidence),
    evidence: pickText(c.evidence, lang),
    note: pickText(c.note, lang) || null,
    eol: pickText(c.eol, lang) || null,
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
  // A CDN/WAF sometimes also appears as a server component (partial
  // report / DNS CNAME); show it once, in the Edge layer.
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
          versionConfidence: "unknown",
          evidence: pickText(c.evidence, lang),
          note: pickText(comp?.note, lang) || EDGE_NOTE[lang],
          eol: null,
          status: "unverified" as InventoryStatus,
          confirmedCount: 0,
          possibleCount: 0,
          kevCount: 0,
          checkedCve: false,
        };
      });
    } else {
      rows = components
        .filter((c) => layer.kinds.includes(c.kind))
        .map((c) => rowFromComponent(c, result.findings, lang));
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
    unverified: all.filter((r) => r.status === "unverified").length,
    clean: all.filter((r) => r.status === "safe").length,
  };
}

/** Short CVE status for one inventory row. */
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

/** Human-readable version-confidence label. */
export function inventoryConfidenceText(row: InventoryRow, lang: Lang = "id"): string {
  if (lang === "en") {
    if (row.version === null) return "version not exposed";
    return row.versionConfidence === "strong"
      ? "strong version evidence"
      : row.versionConfidence === "medium"
        ? "medium version evidence"
        : "version evidence unknown";
  }
  if (row.version === null) return "versi tidak terekspos";
  return row.versionConfidence === "strong"
    ? "bukti versi kuat"
    : row.versionConfidence === "medium"
      ? "bukti versi sedang"
      : "bukti versi tidak diketahui";
}
