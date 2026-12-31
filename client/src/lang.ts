/* Shared language types for the client and the report export. This file
   deliberately has no DOM/React imports: standalone/server.ts imports
   reportExport.ts for the dynamic badge, so its import chain must stay
   light and browser-free.

   Server-generated text is bilingual: LocalizedText { id, en }. Reports
   stored before that contract may still hold plain Indonesian strings
   and legacy Indonesian enum codes, so pickText passes plain strings
   through unchanged and the normalize* helpers map legacy codes onto
   the current English ones. The legacy literals below are the only
   place those old codes are named. */

export type Lang = "id" | "en";

/** Bilingual server-generated text; the client picks by active language. */
export interface LocalizedText {
  id: string;
  en: string;
}

/** A localized field as it may arrive: new object, legacy plain string, or absent. */
export type LocalizedValue = LocalizedText | string | null | undefined;

/**
 * Resolve a localized field for display. Plain strings (legacy stored
 * reports) pass through as-is; a missing side falls back to the other
 * language rather than showing nothing.
 */
export function pickText(value: LocalizedValue, lang: Lang): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  return value[lang] || value.en || value.id || "";
}

/* Current English enum codes emitted by the server. */
export type VerdictCode = "danger" | "possible" | "safe" | "unverified";
export type ConfidenceCode = "confirmed" | "possible";
export type VersionConfidenceCode = "strong" | "medium" | "unknown";
export type SurfaceStatusCode = "good" | "attention" | "bad" | "unknown";
export type RenderMethodCode = "headless-render" | "bundle-analysis";
export type WebhookStatusCode = "sent" | "failed" | "none";

const LEGACY_VERDICT: Record<string, VerdictCode> = {
  danger: "danger", possible: "possible", safe: "safe", unverified: "unverified",
  bahaya: "danger", kemungkinan: "possible", aman: "safe", belum: "unverified",
};
const LEGACY_CONFIDENCE: Record<string, ConfidenceCode> = {
  confirmed: "confirmed", possible: "possible",
  terkonfirmasi: "confirmed", kemungkinan: "possible",
};
const LEGACY_VERSION_CONFIDENCE: Record<string, VersionConfidenceCode> = {
  strong: "strong", medium: "medium", unknown: "unknown",
  kuat: "strong", sedang: "medium", "tidak diketahui": "unknown",
};
const LEGACY_SURFACE_STATUS: Record<string, SurfaceStatusCode> = {
  good: "good", attention: "attention", bad: "bad", unknown: "unknown",
  baik: "good", perhatian: "attention", buruk: "bad", "tidak diketahui": "unknown",
};
const LEGACY_RENDER_METHOD: Record<string, RenderMethodCode> = {
  "headless-render": "headless-render", "bundle-analysis": "bundle-analysis",
  "render-headless": "headless-render", "analisis-bundle": "bundle-analysis",
};
const LEGACY_WEBHOOK_STATUS: Record<string, WebhookStatusCode> = {
  sent: "sent", failed: "failed", none: "none",
  terkirim: "sent", gagal: "failed",
};

/** Unknown or missing verdicts are unverified, never safe. */
export function normalizeVerdict(value: string | null | undefined): VerdictCode {
  return (value && LEGACY_VERDICT[value]) || "unverified";
}

/** Unknown finding confidence degrades to possible, never confirmed. */
export function normalizeConfidence(value: string | null | undefined): ConfidenceCode {
  return (value && LEGACY_CONFIDENCE[value]) || "possible";
}

export function normalizeVersionConfidence(
  value: string | null | undefined,
): VersionConfidenceCode {
  return (value && LEGACY_VERSION_CONFIDENCE[value]) || "unknown";
}

export function normalizeSurfaceStatus(
  value: string | null | undefined,
): SurfaceStatusCode {
  return (value && LEGACY_SURFACE_STATUS[value]) || "unknown";
}

export function normalizeRenderMethod(
  value: string | null | undefined,
): RenderMethodCode {
  return (value && LEGACY_RENDER_METHOD[value]) || "bundle-analysis";
}

export function normalizeWebhookStatus(
  value: string | null | undefined,
): WebhookStatusCode {
  return (value && LEGACY_WEBHOOK_STATUS[value]) || "none";
}

/* Legacy stored reports carry the surface-score label as a plain
   Indonesian word; new reports carry LocalizedText. */
const LEGACY_SURFACE_LABEL: Record<string, LocalizedText> = {
  Kuat: { id: "Kuat", en: "Strong" },
  Cukup: { id: "Cukup", en: "Fair" },
  "Perlu perhatian": { id: "Perlu perhatian", en: "Needs attention" },
  Lemah: { id: "Lemah", en: "Weak" },
};

export function surfaceScoreLabelText(value: LocalizedValue, lang: Lang): string {
  if (typeof value === "string" && LEGACY_SURFACE_LABEL[value]) {
    return pickText(LEGACY_SURFACE_LABEL[value], lang);
  }
  return pickText(value, lang);
}

/* Date/time locale follows the UI language. */
export function localeFor(lang: Lang): string {
  return lang === "id" ? "id-ID" : "en-GB";
}
