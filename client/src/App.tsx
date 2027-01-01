import { useEffect, useMemo, useState, type CSSProperties, type FormEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Actions, type ApiResponse } from "./api";
import { badgeMarkdown, badgeStatusText, badgeSvg, buildPentestBrief, buildReportPdf } from "./reportExport";
import { localeFor, useLang, type Lang, type Strings } from "./i18n";
import {
  normalizeConfidence, normalizeSurfaceStatus, normalizeVerdict,
  normalizeWebhookStatus, pickText, surfaceScoreLabelText, type VerdictCode,
} from "./lang";
import {
  buildStackInventory, inventoryConfidenceText, inventoryStatusText, type InventoryRow,
} from "./stackInventory";


type ScanResult = NonNullable<ApiResponse<Actions, "scanFinish">["result"]>;
type Finding = ScanResult["findings"][number];
type Component = ScanResult["components"][number];
/* Verdicts are normalized to English codes; legacy stored history may
   still hold the old Indonesian codes. */
type Verdict = VerdictCode;
/* History lives only in its owner's browser: a summary plus the report
   token. The server offers no report list; opening or deleting a
   report always requires its random token. */
interface HistoryEntry {
  ownerVerified?: boolean;
  token: string;
  ownerToken: string;
  target: string;
  verdict: string;
  dangerCount: number;
  possibleCount: number;
  kevCount: number;
  faviconUrl: string | null;
  createdAt: string;
}
const HISTORY_KEY = "celah-history-v1";
function loadHistory(): HistoryEntry[] {
  try {
    const raw = window.localStorage.getItem(HISTORY_KEY);
    const parsed = raw ? (JSON.parse(raw) as HistoryEntry[]) : [];
    return Array.isArray(parsed) ? parsed.filter((e) => e && typeof e.token === "string" && typeof e.ownerToken === "string") : [];
  } catch {
    return [];
  }
}
function saveHistory(entries: HistoryEntry[]) {
  try {
    window.localStorage.setItem(HISTORY_KEY, JSON.stringify(entries));
  } catch { /* local storage unavailable; this session's history still shows */ }
}

/* No-login monitoring: the secret owner token lives in this browser.
   Whoever holds that token controls the monitoring list, so it can be
   copied to move monitoring to another browser. */
type Monitor = ApiResponse<Actions, "listMonitors">["monitors"][number];
const MONITOR_OWNER_KEY = "celah-monitor-owner-v1";
function loadMonitorOwner(): string | null {
  try {
    const raw = window.localStorage.getItem(MONITOR_OWNER_KEY);
    return raw && raw.length >= 32 ? raw : null;
  } catch {
    return null;
  }
}
function saveMonitorOwner(token: string | null) {
  try {
    if (token) window.localStorage.setItem(MONITOR_OWNER_KEY, token);
    else window.localStorage.removeItem(MONITOR_OWNER_KEY);
  } catch { /* ignore */ }
}

/* Verified owner mode: a secret owner token separate from the
   monitoring token, living in this browser. The server stores only
   its hash. */
type VerifiedDomain = ApiResponse<Actions, "listVerifiedDomains">["domains"][number];
const OWNER_SECRET_KEY = "celah-owner-secret-v1";
function loadOwnerSecret(): string | null {
  try {
    const raw = window.localStorage.getItem(OWNER_SECRET_KEY);
    return raw && raw.length >= 32 ? raw : null;
  } catch {
    return null;
  }
}
function saveOwnerSecret(token: string | null) {
  try {
    if (token) window.localStorage.setItem(OWNER_SECRET_KEY, token);
    else window.localStorage.removeItem(OWNER_SECRET_KEY);
  } catch { /* ignore */ }
}
/* The exact user agent the standalone scanner sends (the UA constant
   in server/src/scanner.ts), shown as-is in the WAF allowlist guide.
   If the scanner UA changes, change it here too. */
const CELAH_USER_AGENT = "CELAH/0.1 (+https://github.com/faudzanulhakim/celah-coys)";

const EXAMPLES = ["getbootstrap.com/docs/3.4/", "wordpress.org", "example.com"];
const HEADER_LABEL: Record<string, string> = {
  "strict-transport-security": "HSTS",
  "content-security-policy": "Content-Security-Policy",
  "x-content-type-options": "X-Content-Type-Options",
  "x-frame-options": "X-Frame-Options",
  "referrer-policy": "Referrer-Policy",
  "permissions-policy": "Permissions-Policy",
  "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
  "cross-origin-embedder-policy": "Cross-Origin-Embedder-Policy",
};

function verdictWord(v: string | null | undefined, t: Strings): string {
  return t.verdict[normalizeVerdict(v)];
}
function threatLevel(v: string | null | undefined): number {
  const code = normalizeVerdict(v);
  return code === "danger" ? 4 : code === "possible" ? 3 : code === "unverified" ? 2 : 1;
}
const VERDICT_CLASS: Record<Verdict, string> = {
  danger: "verdict-danger", possible: "verdict-possible",
  safe: "verdict-safe", unverified: "verdict-unverified",
};
function verdictClass(v: string | null | undefined): string {
  return VERDICT_CLASS[normalizeVerdict(v)];
}
function formatTime(iso: string, lang: Lang): string {
  return new Intl.DateTimeFormat(localeFor(lang), {
    day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit",
  }).format(new Date(iso));
}
function formatDate(iso: string, lang: Lang): string {
  return new Intl.DateTimeFormat(localeFor(lang), { day: "numeric", month: "short", year: "numeric" }).format(new Date(iso));
}
/* Report link: this page's address + the report's random token.
   Opening it shows the same report without login; without the token
   there is no way to guess or list someone else's report. New links
   use ?report=; legacy ?laporan= links are still accepted on open. */
function shareUrlFor(token: string | null): string | null {
  if (!token) return null;
  return `${window.location.origin}${window.location.pathname}?report=${token}`;
}
function tokenFromUrl(): string | null {
  const search = new URLSearchParams(window.location.search);
  const fromSearch = search.get("report") ?? search.get("laporan");
  if (fromSearch) return fromSearch;
  const hash = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  return hash.get("report") ?? hash.get("laporan");
}
async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch { ok = false; }
    ta.remove();
    return ok;
  }
}
function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function formatDuration(ms: number | null, t: Strings, lang: Lang): string {
  if (ms === null) return t.notRecorded;
  const secs = (ms / 1000).toFixed(1);
  return ms < 1000 ? `${ms} ms` : t.seconds(lang === "id" ? secs.replace(".", ",") : secs);
}

type ComponentStatus = Verdict;
function componentStatus(c: Component, findings: Finding[]): ComponentStatus {
  const mine = findings.filter((f) => f.component === c.name);
  if (mine.some((f) => normalizeConfidence(f.confidence) === "confirmed")) return "danger";
  if (mine.length > 0) return "possible";
  return c.checkedCve ? "safe" : "unverified";
}
const STATUS_SHAPE: Record<ComponentStatus, string> = {
  danger: "▲", possible: "◆", unverified: "○", safe: "✓",
};
const STATUS_COLOR: Record<ComponentStatus, string> = {
  danger: "var(--danger)", possible: "var(--warning)", unverified: "var(--dim)", safe: "var(--safe)",
};
const STATUS_BG: Record<ComponentStatus, string> = {
  danger: "var(--danger-bg)", possible: "var(--warning-bg)", unverified: "var(--unknown-bg)", safe: "var(--safe-bg)",
};
const PANE_STATUS: Record<Verdict, string> = {
  danger: "#ff4a33", possible: "#f5a623", unverified: "#9aa4ad", safe: "#2fbf8f",
};

/* Fracture geometry: branches are derived from real data. */
const IMPACT = { x: 640, y: 300 };
interface Branch {
  points: string;
  end: { x: number; y: number };
  width: number;
  color: string;
  label: string | null;
  sub: string | null;
  findingIndex: number | null;
  kev: boolean;
}
function hashSeed(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return (h >>> 0) / 4294967295;
}
function jaggedPath(angle: number, length: number, seed: number): { points: string; end: { x: number; y: number } } {
  const pts: string[] = [`${IMPACT.x},${IMPACT.y}`];
  const steps = 7;
  let a = angle;
  let x = IMPACT.x;
  let y = IMPACT.y;
  for (let i = 1; i <= steps; i++) {
    const seg = (length / steps) * (0.75 + hashSeed(`${seed}-${i}`) * 0.55);
    a += (hashSeed(`${seed}-a${i}`) - 0.5) * 0.34;
    x += Math.cos(a) * seg;
    y += Math.sin(a) * seg * 0.82;
    x = Math.max(24, Math.min(976, x));
    y = Math.max(30, Math.min(600, y));
    pts.push(`${Math.round(x)},${Math.round(y)}`);
  }
  return { points: pts.join(" "), end: { x, y } };
}
/* The same fracture points, drawn as a smooth organic curve
   (Catmull-Rom → Bézier) so cracks flow instead of snapping. */
function smoothPath(points: string): string {
  const pts = points.split(" ").map((p) => {
    const [x = 0, y = 0] = p.split(",").map(Number);
    return { x, y };
  });
  if (pts.length < 3) return `M ${pts.map((p) => `${p.x},${p.y}`).join(" L ")}`;
  let d = `M ${pts[0]?.x},${pts[0]?.y}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(0, i - 1)] ?? pts[i];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[Math.min(pts.length - 1, i + 2)] ?? p2;
    if (!p0 || !p1 || !p2 || !p3) continue;
    const c1x = p1.x + (p2.x - p0.x) / 6;
    const c1y = p1.y + (p2.y - p0.y) / 6;
    const c2x = p2.x - (p3.x - p1.x) / 6;
    const c2y = p2.y - (p3.y - p1.y) / 6;
    d += ` C ${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${p2.x},${p2.y}`;
  }
  return d;
}
function buildBranches(result: ScanResult | null, scanning: boolean, stage: number, strings: Strings): Branch[] {
  if (scanning) {
    return Array.from({ length: 3 + stage * 3 }, (_, i) => {
      const angle = (i / (3 + stage * 3)) * Math.PI * 2 + 0.4;
      const { points, end } = jaggedPath(angle, 150 + stage * 110 + hashSeed(`scan${i}`) * 90, i * 13);
      return { points, end, width: 2, color: "rgba(242,243,240,0.75)", label: null, sub: null, findingIndex: null, kev: false };
    });
  }
  if (!result) return [];
  if (result.findings.length > 0) {
    // The glass pane shows the top risk branches; the ledger holds all.
    const top = result.findings.slice(0, 14);
    const n = top.length;
    return top.map((f, i) => {
      const t = n === 1 ? 0.5 : i / (n - 1);
      const angle = ((150 - t * 225) * Math.PI) / 180 + (hashSeed(f.cveId) - 0.5) * 0.18;
      const length = 160 + (f.cvss ?? 4) * 40;
      const { points, end } = jaggedPath(angle, length, Math.round(hashSeed(f.cveId) * 997));
      return {
        points, end,
        width: 1.6 + (f.epss ?? 0.08) * 5.2,
        color: f.kev ? "#ff3524" : normalizeConfidence(f.confidence) === "confirmed" ? "#ff7a4d" : "#f5a623",
        label: f.cveId,
        sub: `${f.component} ${f.version}${f.kev ? " · KEV" : ""}`,
        findingIndex: i,
        kev: f.kev,
      };
    });
  }
  const unverified = result.components.filter((c) => componentStatus(c, result.findings) === "unverified");
  return unverified.slice(0, 9).map((c, i, arr) => {
    const t = arr.length === 1 ? 0.5 : i / (arr.length - 1);
    const angle = ((160 - t * 220) * Math.PI) / 180;
    const { points, end } = jaggedPath(angle, 150 + hashSeed(c.name) * 130, i * 31);
    return {
      points, end, width: 1.4, color: "rgba(154,164,173,0.8)",
      label: c.name, sub: c.version ? strings.branchUnmatchedV(c.version) : strings.branchUnmatched,
      findingIndex: null, kev: false,
    };
  });
}

function useClock(lang: Lang): string {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const t = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(t);
  }, []);
  return new Intl.DateTimeFormat(localeFor(lang), { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(now);
}

export function App() {
  const { lang, setLang, t } = useLang();
  const [target, setTarget] = useState("");
  const [inputError, setInputError] = useState("");
  const [stage, setStage] = useState(0);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [shareToken, setShareToken] = useState<string | null>(null);
  const [tokenNotice, setTokenNotice] = useState<"opening" | "notFound" | "failed" | "">("");
  const [scanTarget, setScanTarget] = useState("");
  const clock = useClock(lang);
  const [history, setHistory] = useState<HistoryEntry[]>(loadHistory);
  const [monitorOwner, setMonitorOwnerState] = useState<string | null>(loadMonitorOwner);
  function setMonitorOwner(token: string | null) {
    setMonitorOwnerState(token);
    saveMonitorOwner(token);
  }
  const monitorsQuery = useQuery({
    queryKey: ["monitors", monitorOwner],
    queryFn: async () => (monitorOwner ? (await api.listMonitors({ ownerToken: monitorOwner })).monitors : []),
    enabled: Boolean(monitorOwner),
  });
  const monitors = monitorsQuery.data ?? [];
  const [ownerSecret, setOwnerSecretState] = useState<string | null>(loadOwnerSecret);
  const [scanningDeep, setScanningDeep] = useState(false);
  function setOwnerSecret(token: string | null) {
    setOwnerSecretState(token);
    saveOwnerSecret(token);
  }
  const verifiedQuery = useQuery({
    queryKey: ["verified-domains", ownerSecret],
    queryFn: async () =>
      ownerSecret ? (await api.listVerifiedDomains({ ownerToken: ownerSecret })).domains : [],
    enabled: Boolean(ownerSecret),
  });
  const verifiedDomains = verifiedQuery.data ?? [];

  function showReport(data: ScanResult, token: string | null) {
    setResult(data);
    setShareToken(token);
    setInputError("");
    setTokenNotice("");
    if (token) {
      window.history.replaceState(null, "", `?report=${token}`);
    }
  }

  // Open a report from a tokenized link (?report=…; legacy ?laporan=… too).
  useEffect(() => {
    const token = tokenFromUrl();
    if (!token) return;
    let cancelled = false;
    setTokenNotice("opening");
    api.getScanByToken({ token })
      .then((data) => {
        if (cancelled) return;
        if (data.result) {
          setResult(data.result);
          setShareToken(data.shareToken);
          setTokenNotice("");
        } else {
          setTokenNotice("notFound");
        }
      })
      .catch(() => {
        if (!cancelled) setTokenNotice("failed");
      });
    return () => { cancelled = true; };
  }, []);

  const scan = useMutation({
    mutationFn: async (args: { value: string; deep: boolean }): Promise<{ result: ScanResult; shareToken: string | null; ownerToken: string | null }> => {
      setStage(1);
      setScanningDeep(args.deep);
      const start = await api.scanStart({
        target: args.value,
        verifiedOwnerToken: args.deep ? ownerSecret : null,
        requireOwnerVerified: args.deep,
      });
      if (!start.ok || start.scanId === null || !start.ownerToken) throw new Error(pickText(start.error, lang) || t.scanStartFailed);
      setStage(2);
      const assets = await api.scanAssets({ scanId: start.scanId, ownerToken: start.ownerToken });
      if (!assets.ok) throw new Error(pickText(assets.error, lang) || t.scanAssetsFailed);
      setStage(3);
      const finish = await api.scanFinish({ scanId: start.scanId, ownerToken: start.ownerToken });
      if (!finish.ok || !finish.result) throw new Error(pickText(finish.error, lang) || t.scanMatchFailed);
      // Stage 4 is separate: the crt.sh CT log is slow and sometimes
      // fails, so its failure must not sink the main report.
      setStage(4);
      let result = finish.result;
      try {
        const subs = await api.scanSubdomains({ scanId: start.scanId, ownerToken: start.ownerToken });
        if (subs.ok && subs.result) result = subs.result;
      } catch { /* the main report still shows as-is */ }
      return { result, shareToken: finish.shareToken, ownerToken: start.ownerToken };
    },
    onSuccess: (data) => {
      showReport(data.result, data.shareToken);
      if (data.shareToken && data.ownerToken) {
        const entry: HistoryEntry = {
          ownerVerified: data.result.deepScan,
          token: data.shareToken,
          ownerToken: data.ownerToken,
          target: data.result.target,
          verdict: data.result.verdict,
          dangerCount: data.result.findings.filter((f) => normalizeConfidence(f.confidence) === "confirmed").length,
          possibleCount: data.result.findings.filter((f) => normalizeConfidence(f.confidence) === "possible").length,
          kevCount: data.result.findings.filter((f) => f.kev).length,
          faviconUrl: data.result.faviconUrl,
          createdAt: data.result.scannedAt,
        };
        setHistory((prev) => {
          const next = [entry, ...prev.filter((e) => e.token !== entry.token)].slice(0, 15);
          saveHistory(next);
          return next;
        });
      }
    },
    onError: (error) => setInputError(error instanceof Error ? error.message : t.scanFailed),
    onSettled: () => { setStage(0); setScanningDeep(false); },
  });

  const openHistory = useMutation({
    mutationFn: async (token: string) => {
      const data = await api.getScanByToken({ token });
      if (!data.result) throw new Error(t.reportGone);
      return { result: data.result, shareToken: data.shareToken };
    },
    onSuccess: (data) => {
      showReport(data.result, data.shareToken);
      window.scrollTo({ top: 0, behavior: "smooth" });
    },
    onError: (error) => setInputError(error instanceof Error ? error.message : t.reportOpenFailedShort),
  });

  const removeHistory = useMutation({
    mutationFn: async (entry: HistoryEntry) => api.deleteScan({ ownerToken: entry.ownerToken }),
    onSuccess: (_data, entry) => {
      const token = entry.token;
      setHistory((prev) => {
        const next = prev.filter((e) => e.token !== token);
        saveHistory(next);
        return next;
      });
      if (shareToken === token) setShareToken(null);
    },
    onError: () => setInputError(t.historyDeleteFailed),
  });

  function runScan(value: string, deep = false) {
    const v = value.trim();
    if (!v) {
      setInputError(t.fillDomain);
      return;
    }
    // A domain already verified as this browser's automatically gets a
    // deep scan; other domains stay ordinary public scans.
    let host = "";
    try {
      host = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`).hostname.toLowerCase();
    } catch { host = ""; }
    const isVerified = verifiedDomains.some((d) => d.domain === host && !d.expired);
    setInputError("");
    setScanTarget(v);
    scan.mutate({ value: v, deep: deep || isVerified });
  }
  function onSubmit(event: FormEvent) {
    event.preventDefault();
    runScan(target);
  }

  const scanning = stage > 0;
  const statusWord = scanning ? t.statusScanning : result ? verdictWord(result.verdict, t).toUpperCase() : t.statusReady;
  const statusColor = scanning ? "#f5a623" : result ? PANE_STATUS[normalizeVerdict(result.verdict)] : "#2fbf8f";

  return (
    <div className="min-h-screen bg-[var(--ground)] text-[var(--text)]">
      <div className="mx-auto max-w-[1560px] px-3 pb-12 pt-4 sm:px-6 sm:pt-6">
        {/* Breathing page header */}
        <header className="flex flex-wrap items-end justify-between gap-x-8 gap-y-3 px-1 pb-6 pt-1 sm:px-2">
          <div className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
            <h1 className="font-display text-[38px] font-bold leading-none sm:text-[46px]">
              CELAH<span className="text-[var(--accent)]">.</span>
            </h1>
            <p className="max-w-[320px] text-[14px] leading-snug text-[var(--dim)]">
              {t.tagline}
            </p>
          </div>
          <div className="flex items-center gap-4 text-[13px]">
            <span className="hidden text-[var(--dim)] lg:inline">OSV/GHSA · WPVulnerability · NVD · CISA KEV · FIRST EPSS · crt.sh</span>
            <span className="font-mono tabular-nums text-[var(--dim)]" aria-label={t.clockLabel}>{clock}</span>
            <span className="flex rounded-full bg-[var(--surface)] p-1 shadow-[var(--shadow-soft)]" role="group" aria-label={t.langLabel}>
              {(["id", "en"] as Lang[]).map((code) => (
                <button
                  key={code}
                  type="button"
                  onClick={() => setLang(code)}
                  aria-pressed={lang === code}
                  className={`rounded-full px-3 py-1 text-[12px] font-bold uppercase tracking-wide transition-all duration-300 ${
                    lang === code
                      ? "bg-[var(--text)] text-[var(--surface)] shadow-[var(--shadow-soft)]"
                      : "text-[var(--dim)] hover:text-[var(--text)]"
                  }`}
                >
                  {code}
                </button>
              ))}
            </span>
            <span
              role="status"
              aria-label={t.statusLabel(statusWord)}
              className="inline-flex items-center gap-2 rounded-full bg-[var(--surface)] px-3.5 py-1.5 font-semibold shadow-[var(--shadow-soft)] transition-colors duration-500"
              style={{ color: statusColor === "#9aa4ad" ? "var(--dim)" : statusColor }}
            >
              <span aria-hidden className={`h-2 w-2 rounded-full ${scanning || (result && normalizeVerdict(result.verdict) === "danger") ? "alarm-pulse" : ""}`} style={{ background: statusColor }} />
              {statusWord}
            </span>
          </div>
        </header>

        {tokenNotice && (
          <p role="status" className="rise-in mb-5 rounded-2xl bg-[var(--surface)] px-5 py-3.5 text-sm shadow-[var(--shadow-soft)]">
            {tokenNotice === "opening" ? t.openingReport : tokenNotice === "notFound" ? t.reportNotFound : t.reportOpenFailed}
          </p>
        )}
        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_400px]">
          <GlassPane
            result={result}
            scanning={scanning}
            stage={stage}
            scanTarget={scanTarget}
            target={target}
            setTarget={setTarget}
            onSubmit={onSubmit}
            runScan={(v) => runScan(v)}
            inputError={inputError}
            scanningDeep={scanningDeep}
          />
          <aside className="min-w-0">
            {result && !scanning && (
              <VerdictRail
                result={result}
                shareToken={shareToken}
                monitorOwner={monitorOwner}
                setMonitorOwner={setMonitorOwner}
                monitors={monitors}
              />
            )}
            <OwnerPanel
              ownerSecret={ownerSecret}
              setOwnerSecret={setOwnerSecret}
              domains={verifiedDomains}
              loading={verifiedQuery.isLoading}
              scanning={scanning}
              onDeepScan={(domain) => {
                setTarget(domain);
                window.scrollTo({ top: 0, behavior: "smooth" });
                runScan(domain, true);
              }}
            />
            <MonitorPanel
              ownerToken={monitorOwner}
              setOwnerToken={setMonitorOwner}
              monitors={monitors}
              loading={monitorsQuery.isLoading}
              onOpenReport={(token) => openHistory.mutate(token)}
            />
            <HistoryRail
              entries={history}
              onOpen={(token) => openHistory.mutate(token)}
              onDelete={(entry) => removeHistory.mutate(entry)}
            />
          </aside>
        </div>

        {result && !scanning && (
          <Ledger
            result={result}
            onScanSubdomain={(name) => {
              setTarget(name);
              window.scrollTo({ top: 0, behavior: "smooth" });
              runScan(name);
            }}
          />
        )}
      </div>
    </div>
  );
}

function GlassPane(props: {
  result: ScanResult | null;
  scanning: boolean;
  stage: number;
  scanTarget: string;
  target: string;
  setTarget: (v: string) => void;
  onSubmit: (e: FormEvent) => void;
  runScan: (v: string) => void;
  inputError: string;
  scanningDeep: boolean;
}) {
  const { result, scanning, stage } = props;
  const { lang, t } = useLang();
  const branches = useMemo(
    () => buildBranches(result, scanning, stage, t),
    [result, scanning, stage, t],
  );
  const verdict = result ? normalizeVerdict(result.verdict) : undefined;
  const impactColor = scanning ? "#f5a623" : verdict ? PANE_STATUS[verdict] : "rgba(242,243,240,0.55)";
  const ringCount = scanning ? stage + 1 : verdict ? threatLevel(verdict) + 1 : 2;

  function jumpToFinding(i: number) {
    document.getElementById(`finding-${i}`)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  const paneGlow = scanning
    ? "rgba(245,166,35,0.14)"
    : verdict === "danger"
      ? "rgba(255,53,36,0.16)"
      : verdict === "possible"
        ? "rgba(245,166,35,0.13)"
        : verdict === "safe"
          ? "rgba(47,191,143,0.12)"
          : "rgba(255,255,255,0.07)";

  return (
    <section
      className="glass-pane h-[620px] sm:h-[660px] xl:h-[calc(100vh-168px)] xl:min-h-[660px]"
      style={{ "--pane-glow": paneGlow } as CSSProperties}
      aria-label={t.paneAria}
    >
      {/* Flowing fracture */}
      <svg viewBox="0 0 1000 700" preserveAspectRatio="xMidYMid slice" className="absolute inset-0 h-full w-full" aria-hidden>
        <defs>
          <radialGradient id="impact-halo">
            <stop offset="0%" stopColor={impactColor} stopOpacity={0.5} />
            <stop offset="45%" stopColor={impactColor} stopOpacity={0.16} />
            <stop offset="100%" stopColor={impactColor} stopOpacity={0} />
          </radialGradient>
          <filter id="crack-glow" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="5" />
          </filter>
        </defs>
        {Array.from({ length: ringCount }, (_, i) => (
          <circle
            key={i}
            cx={IMPACT.x} cy={IMPACT.y} r={52 + i * 58}
            fill="none"
            stroke={impactColor}
            strokeOpacity={0.22 - i * 0.04}
            strokeWidth={1.1}
          />
        ))}
        {branches.map((b, i) => (
          <g key={i}>
            <path
              d={smoothPath(b.points)} fill="none" stroke={b.color}
              strokeWidth={b.width + 5} strokeOpacity={0.35}
              strokeLinecap="round" filter="url(#crack-glow)"
            />
            <path
              className="crack-line"
              style={{ "--crack-len": 1200, animationDelay: `${i * 110}ms` } as CSSProperties}
              d={smoothPath(b.points)} fill="none" stroke={b.color}
              strokeWidth={b.width}
              strokeLinecap="round"
            />
            <circle cx={b.end.x} cy={b.end.y} r={b.kev ? 11 : 8} fill={b.color} opacity={0.25} />
            <circle cx={b.end.x} cy={b.end.y} r={b.kev ? 5.5 : 4} fill={b.color} />
          </g>
        ))}
        <circle cx={IMPACT.x} cy={IMPACT.y} r={86} fill="url(#impact-halo)" className="halo-breathe" />
        <circle cx={IMPACT.x} cy={IMPACT.y} r={26} fill="none" stroke={impactColor} strokeWidth={1.3} strokeOpacity={0.65} />
        <circle cx={IMPACT.x} cy={IMPACT.y} r={6.5} fill={impactColor} className={verdict === "danger" || scanning ? "alarm-pulse" : undefined} />
      </svg>

      {scanning && (
        <div aria-hidden className="scan-sweep pointer-events-none absolute inset-y-0 left-0 w-36 bg-gradient-to-r from-transparent via-white/[0.09] to-transparent" />
      )}

      {/* Branch labels floating at the crack tips */}
      {branches.map((b, i) =>
        b.label ? (
          <button
            key={`label-${i}`}
            type="button"
            disabled={b.findingIndex === null}
            onClick={() => b.findingIndex !== null && jumpToFinding(b.findingIndex)}
            aria-label={b.findingIndex !== null ? t.viewDetail(b.label) : b.label}
            className="chip-in absolute z-20 max-w-[140px] text-left transition-transform duration-300 hover:scale-[1.04] disabled:cursor-default disabled:hover:scale-100 sm:max-w-[200px]"
            style={{
              left: `clamp(70px, ${(b.end.x / 1000) * 100}%, calc(100% - 70px))`,
              top: `clamp(60px, ${(b.end.y / 700) * 100}%, calc(100% - 228px))`,
              animationDelay: `${350 + i * 110}ms`,
            }}
          >
            <span className={`block translate-y-3 rounded-2xl px-3 py-1.5 font-mono text-[10px] font-semibold leading-snug shadow-[0_10px_24px_-8px_rgba(0,0,0,0.55)] backdrop-blur-md sm:text-[11px] ${b.kev ? "bg-[#ff3524] text-white" : "bg-white/[0.12] text-white ring-1 ring-white/20"}`}>
              <span className="whitespace-nowrap">{b.label}</span>
              {b.sub && <span className="hidden font-normal opacity-80 sm:block">{b.sub}</span>}
            </span>
          </button>
        ) : null,
      )}

      {/* Checked layers, floating softly on the glass */}
      {!result && !scanning && (
        <div aria-hidden className="pointer-events-none absolute inset-0 z-10 hidden sm:block">
          {t.layers.map(([name, note], i) => {
            const pos = ["left-10 top-[47%]", "left-10 top-[63%]", "right-10 top-[47%] text-right", "right-10 top-[63%] text-right"][i];
            return (
            <span key={name} className={`absolute ${pos}`}>
              <span className="block text-[13px] font-medium text-white/60">{name}</span>
              <span className="block text-[12px] text-[var(--pane-dim)]/75">{note}</span>
            </span>
            );
          })}
        </div>
      )}

      {/* Pane head: verdict / state */}
      <div className="absolute left-6 top-6 z-20 max-w-[78%] sm:left-10 sm:top-10">
        {scanning ? (
          <>
            <p className="text-[13px] font-medium text-[var(--pane-dim)]">
              {props.scanningDeep ? t.deepScanLocked : t.targetLocked}
            </p>
            <p className="evidence-text pt-1 font-mono text-lg font-semibold sm:text-xl">{props.scanTarget}</p>
            <p className="font-display pt-4 text-[44px] font-bold leading-none sm:text-[60px]">{t.scanningWord}<span className="text-[#f5a623]">…</span></p>
          </>
        ) : result ? (
          <>
            <div className="flex items-center gap-3.5">
              <Favicon url={result.faviconUrl} target={result.target} />
              <div className="min-w-0">
                <p className="evidence-text font-mono text-[15px] font-semibold leading-tight sm:text-base">{result.target}</p>
                {result.pageTitle && <p className="truncate text-[13px] text-[var(--pane-dim)]">{result.pageTitle}</p>}
              </div>
            </div>
            <p
              className="font-display rise-in pt-5 text-[54px] font-bold leading-[0.98] sm:text-[80px]"
              style={{ color: PANE_STATUS[normalizeVerdict(result.verdict)], textShadow: `0 0 44px ${PANE_STATUS[normalizeVerdict(result.verdict)]}55` }}
            >
              {verdictWord(result.verdict, t)}
            </p>
            <p className="pt-3 text-[13px] text-[var(--pane-dim)]">
              {t.threatLevel(threatLevel(result.verdict))} · {formatTime(result.scannedAt, lang)}
              {result.partialReport && (
                <span className="block pt-1 font-medium text-[#f5b95f]">
                  {t.partialBadge(result.httpStatus)}
                </span>
              )}
              {result.ownerVerified && (
                <span className="mt-2 inline-flex items-center gap-1.5 rounded-full bg-[#2fbf8f]/15 px-3 py-1 text-[11px] font-bold text-[#2fbf8f] ring-1 ring-[#2fbf8f]/40">
                  {t.ownerBadge}
                </span>
              )}
            </p>
          </>
        ) : (
          <>
            <p className="text-[13px] font-medium text-[var(--pane-dim)]">{t.yourSurface}</p>
            <p className="font-display pt-4 text-[38px] font-bold leading-[1.04] sm:text-[62px]">
              {t.glassLine1}<br />{t.glassLine2}<span className="text-[var(--accent)]">.</span>
            </p>
            <p className="max-w-[280px] pt-4 text-[14px] leading-relaxed text-[var(--pane-dim)] sm:max-w-[350px] sm:text-[15px]">
              {t.glassDesc}
            </p>
          </>
        )}
      </div>

      {/* Threat scale */}
      <div className="absolute right-6 top-6 z-20 sm:right-10 sm:top-10" aria-hidden>
        <div className="flex items-end gap-1.5">
          {[1, 2, 3, 4].map((n) => {
            const active = scanning ? n <= stage + 1 : result ? n <= threatLevel(result.verdict) : false;
            return (
              <span
                key={n}
                className="w-2 rounded-full transition-all duration-700"
                style={{
                  height: 12 + n * 6,
                  background: active ? impactColor : "rgba(255,255,255,0.16)",
                  boxShadow: active ? `0 0 12px ${impactColor}88` : undefined,
                }}
              />
            );
          })}
        </div>
        <p className="pt-2 text-right text-[11px] text-[var(--pane-dim)]">{t.threat}</p>
      </div>

      {/* Scan stages on the pane */}
      {scanning && (
        <ol className="absolute bottom-60 left-6 z-20 space-y-2 sm:bottom-48 sm:left-10" aria-label={t.stageAria(stage)}>
          {t.stages.map((label, i) => {
            const n = i + 1;
            const state = n < stage ? "done" : n === stage ? "active" : "waiting";
            return (
              <li key={label} className={`flex items-center gap-2.5 text-[13px] transition-colors duration-500 ${state === "waiting" ? "text-[var(--pane-dim)]/55" : state === "active" ? "font-medium text-white" : "text-[#2fbf8f]"}`}>
                <span aria-hidden className={`flex h-5 w-5 items-center justify-center rounded-full text-[11px] ${state === "active" ? "bg-white/15" : state === "done" ? "bg-[#2fbf8f]/15" : "bg-white/[0.06]"}`}>
                  {state === "done" ? "✓" : n}
                </span>
                {label}{state === "active" ? "…" : ""}
              </li>
            );
          })}
        </ol>
      )}

      {/* Form floating at the base of the glass */}
      <div className="absolute inset-x-4 bottom-4 z-20 rounded-[24px] bg-black/35 px-5 pb-4 pt-4 shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_18px_36px_-16px_rgba(0,0,0,0.6)] backdrop-blur-xl sm:inset-x-6 sm:bottom-6 sm:px-6">
        <form onSubmit={props.onSubmit}>
          <label htmlFor="celah-target" className="text-[13px] font-medium text-[var(--pane-dim)]">
            {t.formLabel}
          </label>
          <div className="mt-2.5 flex gap-2.5">
            <input
              name="target" maxLength={300} required
              id="celah-target"
              type="text"
              inputMode="url"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder="example.com"
              value={props.target}
              onChange={(e) => props.setTarget(e.target.value)}
              disabled={scanning}
              className="min-w-0 flex-1 rounded-2xl bg-white/[0.09] px-4.5 py-3.5 font-mono text-[15px] text-white shadow-[inset_0_0_0_1px_rgba(255,255,255,0.14)] outline-none transition-shadow placeholder:text-[var(--pane-dim)] focus:shadow-[inset_0_0_0_1.5px_rgba(255,255,255,0.45)] disabled:opacity-60"
            />
            <button
              type="submit"
              disabled={scanning}
              className="font-display shrink-0 rounded-2xl bg-[var(--accent)] px-7 py-3.5 text-[17px] font-bold text-white shadow-[0_14px_28px_-10px_rgba(232,50,30,0.65)] transition-all duration-300 hover:-translate-y-0.5 hover:bg-[var(--accent-hover)] hover:shadow-[0_18px_32px_-10px_rgba(232,50,30,0.7)] active:translate-y-0 active:scale-[0.98] disabled:opacity-60 disabled:hover:translate-y-0 sm:px-10"
            >
              {scanning ? t.scanningBtn : "Scan"}
            </button>
          </div>
        </form>
        {props.inputError && (
          <p role="alert" className="rise-in mt-3 rounded-2xl bg-[#3a1d18]/85 px-4 py-3 text-sm leading-relaxed text-[#ffb4a2] ring-1 ring-[#ff7a6e]/30">
            {props.inputError}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-1.5 pt-3" role="group" aria-label={t.examplesAria}>
          <span className="pr-1 text-[12px] text-[var(--pane-dim)]">{t.tryLabel}</span>
          {EXAMPLES.map((ex) => (
            <button
              key={ex}
              type="button"
              disabled={scanning}
              onClick={() => { props.setTarget(ex); props.runScan(ex); }}
              aria-label={ex}
              className="rounded-full bg-white/[0.07] px-3.5 py-1.5 font-mono text-[11px] leading-tight text-white/85 ring-1 ring-white/10 transition-all duration-300 hover:bg-white/[0.16] hover:text-white disabled:opacity-60 sm:text-[12px]"
            >
              {ex.replace("getbootstrap.com/docs/3.4/", "bootstrap 3.4")}
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}

function RailHeading({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <h2 className="font-display text-[19px] font-bold">{children}</h2>
      {aside}
    </div>
  );
}

function VerdictRail({ result, shareToken, monitorOwner, setMonitorOwner, monitors }: {
  result: ScanResult;
  shareToken: string | null;
  monitorOwner: string | null;
  setMonitorOwner: (token: string | null) => void;
  monitors: Monitor[];
}) {
  const { lang, t } = useLang();
  const queryClient = useQueryClient();
  const [monitorWebhook, setMonitorWebhook] = useState("");
  const [monitorMsg, setMonitorMsg] = useState("");
  const [monitorError, setMonitorError] = useState("");
  const existingMonitor = monitors.find((m) => m.target === result.target);
  useEffect(() => {
    setMonitorMsg("");
    setMonitorError("");
  }, [result.target, result.scannedAt]);
  const createMonitor = useMutation({
    mutationFn: async () => {
      if (!shareToken) throw new Error(t.monitorNoToken);
      const data = await api.createMonitor({
        shareToken,
        ownerToken: monitorOwner,
        webhookUrl: monitorWebhook.trim() ? monitorWebhook.trim() : null,
      });
      if (!data.ok || !data.ownerToken) throw new Error(pickText(data.error, lang) || t.monitorCreateFailed);
      return data;
    },
    onSuccess: (data) => {
      if (data.ownerToken) setMonitorOwner(data.ownerToken);
      setMonitorError("");
      setMonitorMsg(
        data.existed
          ? t.monitorExisted(result.target)
          : t.monitorActive(result.target, result.findings.length, Boolean(monitorWebhook.trim())),
      );
      void queryClient.invalidateQueries({ queryKey: ["monitors"] });
    },
    onError: (error) => {
      setMonitorMsg("");
      setMonitorError(error instanceof Error ? error.message : t.monitorCreateFailed);
    },
  });
  const [copiedKind, setCopiedKind] = useState<string | null>(null);
  const [copyFailed, setCopyFailed] = useState("");
  const shareUrl = shareUrlFor(shareToken);
  const badge = badgeSvg(result, lang);
  const markdown = badgeMarkdown(result, shareUrl, lang);
  const confirmed = result.findings.filter((f) => normalizeConfidence(f.confidence) === "confirmed").length;
  const possible = result.findings.length - confirmed;
  const kevCount = result.findings.filter((f) => f.kev).length;
  const counts: Record<ComponentStatus, number> = { danger: 0, possible: 0, unverified: 0, safe: 0 };
  for (const c of result.components) counts[componentStatus(c, result.findings)] += 1;

  const summary = result.partialReport
    ? `${pickText(result.partialReason, lang) || t.partialFallback(result.httpStatus)}${result.findings.length > 0 ? t.partialBannerCves(result.findings.length) : ""}`
    : normalizeVerdict(result.verdict) === "unverified"
      ? t.summaryUnverified
      : result.findings.length === 0
        ? t.summaryNone
        : t.summaryCounts(confirmed, possible, kevCount);

  async function copySummary() {
    const lines = [
      `CELAH — ${result.target}: ${verdictWord(result.verdict, t)}${result.ownerVerified ? t.ownerSummarySuffix : ""}`,
      summary,
      ...result.findings.map(
        (f) =>
          `- [${t.confidenceWord[normalizeConfidence(f.confidence)]}] ${f.component} ${f.version} · ${f.cveId}${f.aliases && f.aliases.length > 0 ? ` (${f.aliases.join(", ")})` : ""}${f.sources && f.sources.length > 0 ? ` · ${f.sources.join("/")}` : ""}${f.cvss !== null ? ` · CVSS ${f.cvss.toFixed(1)}` : ""}${f.kev ? " · KEV" : ""}${f.fixedVersion ? ` · ${t.fixTo(f.fixedVersion)}` : ""}`,
      ),
      ...(() => {
        const inventory = buildStackInventory(result, lang);
        if (inventory.total === 0) return [];
        return [
          t.summaryInventoryLine(inventory.total, inventory.versioned, inventory.unverified),
          ...inventory.layers.map(
            (layer) =>
              `- ${layer.label}: ${layer.rows
                .map((r) => `${r.name} ${r.version ?? `(${t.versionNotExposed})`} [${inventoryStatusText(r, lang)}]`)
                .join(" · ")}`,
          ),
        ];
      })(),
      ...(result.deepCheck
        ? [t.summaryDeepCheckLine(
            result.deepCheck.findings.length,
            result.deepCheck.counts.critical + result.deepCheck.counts.high,
          )]
        : []),
      ...(result.render?.rendered
        ? [t.summaryRenderLine(result.render.runtimeAssets)]
        : result.bundleAnalysis && result.bundleAnalysis.bundlesChecked > 0
          ? [t.summaryBundleLine(result.bundleAnalysis.bundlesChecked, result.bundleAnalysis.sourceMapsChecked)]
          : []),
      ...(result.subdomains && !result.subdomains.error
        ? [t.summarySubdomainsLine(result.subdomains.totalFound, result.subdomains.checkedCount)]
        : result.subdomains?.error
          ? [t.summarySubdomainsError(pickText(result.subdomains.error, lang))]
          : []),
      t.scannedLine(formatTime(result.scannedAt, lang), result.finalUrl),
    ];
    await copyWithFeedback("summary", lines.join("\n"));
  }
  async function copyWithFeedback(kind: string, text: string) {
    if (await copyText(text)) {
      setCopyFailed("");
      setCopiedKind(kind);
      window.setTimeout(() => setCopiedKind(null), 2000);
    } else {
      setCopiedKind(null);
      setCopyFailed(t.copyFailed);
    }
  }
  function downloadJson() {
    downloadBlob(
      new Blob([JSON.stringify(result, null, 2)], { type: "application/json" }),
      `celah-${result.target}.json`,
    );
  }
  function downloadPdf() {
    const bytes = buildReportPdf(result, shareUrl, lang);
    downloadBlob(
      new Blob([bytes.buffer as ArrayBuffer], { type: "application/pdf" }),
      `celah-${result.target}.pdf`,
    );
  }
  function downloadBrief() {
    downloadBlob(
      new Blob([buildPentestBrief(result, lang)], { type: "text/markdown" }),
      `celah-${result.target}-pentest-brief.md`,
    );
  }
  function downloadBadge() {
    downloadBlob(new Blob([badge], { type: "image/svg+xml" }), "celah-badge.svg");
  }

  const metrics: { label: string; value: number; cls: string }[] = [
    { label: t.metricDanger, value: counts.danger, cls: counts.danger ? verdictClass("danger") : "" },
    { label: t.metricPossible, value: counts.possible, cls: counts.possible ? verdictClass("possible") : "" },
    { label: t.metricUnverified, value: counts.unverified, cls: "" },
    { label: t.metricUnaffected, value: counts.safe, cls: "" },
    { label: t.metricConfirmedCve, value: confirmed, cls: confirmed ? verdictClass("danger") : "" },
    { label: t.metricKevActive, value: kevCount, cls: kevCount ? verdictClass("danger") : "" },
  ];
  const meta: [string, string][] = [
    [t.metaFinalUrl, result.finalUrl],
    [t.metaHttpStatus, String(result.httpStatus)],
    [t.metaScanTime, formatTime(result.scannedAt, lang)],
    [t.metaDuration, formatDuration(result.durationMs, t, lang)],
    [t.metaServer, result.serverHeader ?? t.notAnnounced],
    [t.metaAssets, result.assetCount ? t.assetsCount(result.assetCount) : t.notRecorded],
    [t.metaAssetEvidence, result.assetChecksCount ? t.filesCount(result.assetChecksCount) : t.noneWord],
    ["security.txt", result.securityTxt?.present ? t.presentWord : result.securityTxt ? t.notFoundWord : t.notRecorded],
    [t.metaSitemapPages, result.sitemap ? t.pagesCount(result.sitemap.pagesChecked.length) : t.notRecorded],
    ...(result.render?.rendered
      ? [[t.metaRender, t.metaRenderValue(result.render.runtimeAssets)] as [string, string]]
      : result.bundleAnalysis
        ? [[t.metaBundle, t.metaBundleValue(result.bundleAnalysis.bundlesChecked, result.bundleAnalysis.sourceMapsChecked)] as [string, string]]
        : []),
    ...(result.subdomains
      ? [[t.metaSubdomains, result.subdomains.error ? t.metaSubdomainsUnreadable : t.metaSubdomainsValue(result.subdomains.totalFound, result.subdomains.checkedCount)] as [string, string]]
      : []),
    ...(result.cdnWaf.length > 0
      ? [["CDN/WAF", result.cdnWaf.map((c) => c.name).join(" · ")] as [string, string]]
      : []),
    ...(result.partialReport ? [[t.metaReportType, t.metaPartialValue] as [string, string]] : []),
    ...(result.ownerVerified
      ? [[t.ownerMetaLabel, t.ownerMetaValue(t.ownerMethod[result.ownerVerified.method], formatDate(result.ownerVerified.expiresAt, lang))] as [string, string]]
      : []),
    [t.metaComponents, (() => {
      const inventory = buildStackInventory(result, lang);
      const fw = result.components.filter((c) => c.kind === "framework").length;
      const lib = result.components.filter((c) => c.kind === "library").length;
      const parts = [t.componentsCount(inventory.total), t.versionedCount(inventory.versioned)];
      if (fw) parts.push(t.frameworksCount(fw));
      if (lib) parts.push(t.librariesCount(lib));
      return parts.join(" · ");
    })()],
  ];

  return (
    <section className="soft-surface rise-in px-6 py-6" aria-label={t.summaryAria(result.target)}>
      <RailHeading aside={<span className="text-[12px] text-[var(--dim)]">{t.incidentReport}</span>}>
        {t.verdictHeading}
      </RailHeading>
      {result.ownerVerified && (
        <p className="mt-3 inline-flex items-center gap-1.5 rounded-full bg-[var(--safe-bg)] px-3.5 py-1.5 text-[12px] font-bold text-[var(--safe)]">
          {t.ownerBadgeLong}
        </p>
      )}
      <p className="pt-3 text-[15px] leading-relaxed">{summary}</p>
      {kevCount > 0 && (
        <p role="alert" className="mt-4 rounded-2xl bg-[var(--danger-bg)] px-4.5 py-3.5 text-[14px] leading-relaxed ring-1 ring-[var(--danger)]/25">
          <span className={`font-bold ${verdictClass("danger")}`}>{t.kevAlertBold(kevCount)}</span>{" "}
          {t.kevAlertRest}
        </p>
      )}
      <dl className="grid grid-cols-3 gap-x-3 gap-y-5 pt-6">
        {metrics.map((m) => (
          <div key={m.label}>
            <dd className={`font-display text-[32px] font-bold leading-none tabular-nums ${m.cls}`}>{m.value}</dd>
            <dt className="pt-1.5 text-[11px] leading-snug text-[var(--dim)]">{m.label}</dt>
          </div>
        ))}
      </dl>
      {result.surfaceScore && (
        <div className="mt-5 rounded-2xl bg-[var(--inset)] px-4.5 py-4" aria-label={t.surfaceScoreHeading}>
          <div className="flex items-baseline justify-between gap-3">
            <p className="text-[13px] font-semibold">{t.surfaceScoreHeading}</p>
            <p className="font-display text-[22px] font-bold leading-none tabular-nums">
              {result.surfaceScore.score}
              <span className="text-[13px] font-semibold text-[var(--dim)]">/100 · {surfaceScoreLabelText(result.surfaceScore.label, lang)}</span>
            </p>
          </div>
          <div
            className="mt-2.5 h-2 overflow-hidden rounded-full bg-[var(--surface-2)]"
            role="img"
            aria-label={t.surfaceScoreAria(result.surfaceScore.score, surfaceScoreLabelText(result.surfaceScore.label, lang))}
          >
            <div
              className="h-full rounded-full transition-all duration-700"
              style={{
                width: `${result.surfaceScore.score}%`,
                background:
                  result.surfaceScore.score >= 65
                    ? "var(--safe)"
                    : result.surfaceScore.score >= 40
                      ? "var(--warning)"
                      : "var(--danger)",
              }}
            />
          </div>
          <ul className="flex flex-wrap gap-1.5 pt-3">
            {result.surfaceScore.items.map((item) => {
              const status = normalizeSurfaceStatus(item.status);
              return (
              <li
                key={item.key}
                title={`${t.surfaceStatus[status]} — ${pickText(item.detail, lang)}`}
                className="rounded-full px-3 py-1 text-[11px] font-semibold"
                style={{
                  background:
                    status === "good"
                      ? "var(--safe-bg)"
                      : status === "attention"
                        ? "var(--warning-bg)"
                        : status === "bad"
                          ? "var(--danger-bg)"
                          : "var(--unknown-bg)",
                  color:
                    status === "good"
                      ? "var(--safe)"
                      : status === "attention"
                        ? "var(--warning)"
                        : status === "bad"
                          ? "var(--danger)"
                          : "var(--dim)",
                }}
              >
                {status === "good" ? "✓" : status === "attention" ? "◆" : status === "bad" ? "▲" : "○"}{" "}
                {t.surfaceItem[item.key] ?? pickText(item.label, lang)}
              </li>
              );
            })}
          </ul>
          <p className="pt-2.5 text-[11px] leading-relaxed text-[var(--dim)]">
            {t.surfaceScoreDesc}
          </p>
        </div>
      )}
      <dl className="mt-5 rounded-2xl bg-[var(--inset)] px-4.5 py-2">
        {meta.map(([k, v]) => (
          <div key={k} className="flex items-baseline justify-between gap-4 border-b border-[var(--border)] py-2.5 last:border-b-0">
            <dt className="shrink-0 text-[12px] text-[var(--dim)]">{k}</dt>
            <dd className="evidence-text text-right font-mono text-[12px] font-semibold">{v}</dd>
          </div>
        ))}
      </dl>
      <div className="pt-6">
        <h3 className="font-display text-[15px] font-bold">{t.shareHeading}</h3>
        <p className="pt-1.5 text-[12px] leading-relaxed text-[var(--dim)]">
          {t.shareDesc}
        </p>
        <label htmlFor="celah-share-link" className="sr-only">{t.shareLinkLabel}</label>
        <input
          id="celah-share-link"
          type="text"
          readOnly
          value={shareUrl ?? t.shareLinkUnavailable}
          onFocus={(e) => e.target.select()}
          className="mt-3 w-full rounded-2xl bg-[var(--inset)] px-4 py-3 font-mono text-[11px] text-[var(--dim)] outline-none"
        />
        {copyFailed && <p role="alert" className={`pt-2 text-[12px] font-medium ${verdictClass("possible")}`}>{copyFailed}</p>}
        <div className="grid grid-cols-2 gap-2.5 pt-3">
          <button
            type="button"
            disabled={!shareUrl}
            onClick={() => shareUrl && void copyWithFeedback("link", shareUrl)}
            className="rounded-2xl bg-[var(--accent)] px-4 py-3 text-sm font-semibold text-white shadow-[0_14px_28px_-12px_rgba(232,50,30,0.65)] transition-all duration-300 hover:-translate-y-0.5 hover:bg-[var(--accent-hover)] active:translate-y-0 disabled:opacity-50 disabled:hover:translate-y-0"
          >
            {copiedKind === "link" ? t.copiedLink : t.copyLink}
          </button>
          <button
            type="button"
            onClick={downloadPdf}
            className="rounded-2xl bg-[var(--text)] px-4 py-3 text-sm font-semibold text-[var(--surface)] transition-all duration-300 hover:-translate-y-0.5 hover:shadow-[var(--shadow-lift)] active:translate-y-0"
          >
            {t.downloadPdf}
          </button>
        </div>

        <div className="mt-5 rounded-2xl bg-[var(--inset)] px-4.5 py-4">
          <p className="text-[12px] font-semibold">{t.badgeStatus}</p>
          <img
            src={`data:image/svg+xml;utf8,${encodeURIComponent(badge)}`}
            alt={t.badgeAlt(result.target, badgeStatusText(result, lang))}
            className="mt-2.5 h-6 w-auto max-w-full"
          />
          <p className="evidence-text mt-3 font-mono text-[11px] leading-relaxed text-[var(--dim)]">{markdown}</p>
          <p className="pt-2 text-[12px] leading-relaxed text-[var(--dim)]">
            {t.badgeDescBefore}
            <span className="font-mono">celah-badge.svg</span>
            {t.badgeDescAfter}
          </p>
          <div className="grid grid-cols-2 gap-2.5 pt-3">
            <button
              type="button"
              onClick={() => void copyWithFeedback("markdown", markdown)}
              className="rounded-2xl bg-[var(--surface)] px-3 py-2.5 text-[13px] font-semibold shadow-[var(--shadow-soft)] transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
            >
              {copiedKind === "markdown" ? t.copied : t.copyBadgeMd}
            </button>
            <button
              type="button"
              onClick={downloadBadge}
              className="rounded-2xl bg-[var(--surface)] px-3 py-2.5 text-[13px] font-semibold shadow-[var(--shadow-soft)] transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
            >
              {t.downloadBadgeSvg}
            </button>
          </div>
        </div>
      </div>
      <div className="pt-6">
        <h3 className="font-display text-[15px] font-bold">{t.monitorHeading}</h3>
        <p className="pt-1.5 text-[12px] leading-relaxed text-[var(--dim)]">
          {t.monitorDesc}
        </p>
        {existingMonitor && !monitorMsg ? (
          <p className="mt-3 rounded-2xl bg-[var(--safe-bg)] px-4 py-3 text-[13px] leading-relaxed">
            <span className={`font-semibold ${verdictClass("safe")}`}>{t.monitoredWord}</span>{" "}
            {t.monitoredSince(formatTime(existingMonitor.createdAt, lang), existingMonitor.baselineFindingCount, existingMonitor.totalNewCount)}
          </p>
        ) : (
          <>
            <label htmlFor="celah-monitor-webhook" className="sr-only">{t.webhookLabel}</label>
            <input
              name="webhookUrl" maxLength={600}
              id="celah-monitor-webhook"
              type="text"
              inputMode="url"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder={t.webhookPlaceholder}
              value={monitorWebhook}
              onChange={(e) => setMonitorWebhook(e.target.value)}
              className="mt-3 w-full rounded-2xl bg-[var(--inset)] px-4 py-3 font-mono text-[11px] outline-none placeholder:text-[var(--dim)]"
            />
            <button
              type="button"
              disabled={createMonitor.isPending || !shareToken}
              onClick={() => createMonitor.mutate()}
              aria-label={t.monitorTargetAria(result.target)}
              className="mt-2.5 w-full rounded-2xl bg-[var(--text)] px-4 py-3 text-sm font-semibold text-[var(--surface)] transition-all duration-300 hover:-translate-y-0.5 hover:shadow-[var(--shadow-lift)] active:translate-y-0 disabled:opacity-50 disabled:hover:translate-y-0"
            >
              {createMonitor.isPending ? t.activatingMonitor : t.monitorTarget(result.target)}
            </button>
            {!shareToken && (
              <p className="pt-2 text-[12px] text-[var(--dim)]">{t.monitorNeedsToken}</p>
            )}
          </>
        )}
        {monitorMsg && (
          <p role="status" className="rise-in mt-3 rounded-2xl bg-[var(--safe-bg)] px-4 py-3 text-[13px] leading-relaxed">{monitorMsg}</p>
        )}
        {monitorError && (
          <p role="alert" className="rise-in mt-3 rounded-2xl bg-[var(--danger-bg)] px-4 py-3 text-[13px] leading-relaxed">{monitorError}</p>
        )}
      </div>
      <div className="flex gap-2.5 pt-5">
        <button
          type="button"
          onClick={copySummary}
          className="flex-1 rounded-2xl bg-[var(--surface-2)] px-4 py-3 text-sm font-semibold transition-all duration-300 hover:-translate-y-0.5 hover:shadow-[var(--shadow-soft)] active:translate-y-0"
        >
          {copiedKind === "summary" ? t.copied : t.copySummary}
        </button>
        <button
          type="button"
          onClick={downloadJson}
          className="flex-1 rounded-2xl bg-[var(--surface-2)] px-4 py-3 text-sm font-semibold transition-all duration-300 hover:-translate-y-0.5 hover:shadow-[var(--shadow-soft)] active:translate-y-0"
        >
          {t.downloadJson}
        </button>
      </div>
      <button
        type="button"
        onClick={downloadBrief}
        className="mt-2.5 w-full rounded-2xl bg-[var(--surface-2)] px-4 py-3 text-sm font-semibold transition-all duration-300 hover:-translate-y-0.5 hover:shadow-[var(--shadow-soft)] active:translate-y-0"
      >
        {t.downloadBrief}
      </button>
    </section>
  );
}

type OwnerChallenge = ApiResponse<Actions, "createOwnerChallenge">;
type OwnerCheck = ApiResponse<Actions, "checkOwnerVerification">["checks"][number];

function CopyBlock({ label, value, ariaLabel }: { label: string; value: string; ariaLabel: string }) {
  const { t } = useLang();
  const [copied, setCopied] = useState(false);
  return (
    <div className="rounded-2xl bg-[var(--surface)] px-4 py-3 shadow-[var(--shadow-soft)]">
      <div className="flex items-center justify-between gap-3">
        <p className="text-[11px] font-semibold text-[var(--dim)]">{label}</p>
        <button
          type="button"
          aria-label={ariaLabel}
          onClick={() => {
            void copyText(value).then((ok) => {
              if (ok) {
                setCopied(true);
                window.setTimeout(() => setCopied(false), 2000);
              }
            });
          }}
          className="shrink-0 rounded-full bg-[var(--surface-2)] px-3 py-1 text-[11px] font-semibold transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
        >
          {copied ? t.copied : t.copyWord}
        </button>
      </div>
      <p className="evidence-text pt-1.5 font-mono text-[11px] leading-relaxed">{value}</p>
    </div>
  );
}

function OwnerPanel(props: {
  ownerSecret: string | null;
  setOwnerSecret: (token: string | null) => void;
  domains: VerifiedDomain[];
  loading: boolean;
  scanning: boolean;
  onDeepScan: (domain: string) => void;
}) {
  const { lang, t } = useLang();
  const queryClient = useQueryClient();
  const [domainInput, setDomainInput] = useState("");
  const [inputError, setInputError] = useState("");
  const [challenge, setChallenge] = useState<OwnerChallenge | null>(null);
  const [checks, setChecks] = useState<OwnerCheck[]>([]);
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [restoreToken, setRestoreToken] = useState("");
  const [showRestore, setShowRestore] = useState(false);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ["verified-domains"] });

  const createChallenge = useMutation({
    mutationFn: async () => {
      const domain = domainInput.trim();
      if (!domain) throw new Error(t.ownerFillDomain);
      const data = await api.createOwnerChallenge({ domain, ownerToken: props.ownerSecret });
      if (!data.ok || !data.challengeToken || !data.ownerToken) {
        throw new Error(pickText(data.error, lang) || t.ownerCreateFailed);
      }
      return data;
    },
    onSuccess: (data) => {
      if (data.ownerToken) props.setOwnerSecret(data.ownerToken);
      setChallenge(data);
      setChecks([]);
      setError("");
      setMsg("");
    },
    onError: (e) => {
      setMsg("");
      setError(e instanceof Error ? e.message : t.ownerCreateFailed);
    },
  });

  const checkVerification = useMutation({
    mutationFn: async () => {
      if (!challenge?.challengeToken || !props.ownerSecret) {
        throw new Error(t.ownerCheckFirst);
      }
      const data = await api.checkOwnerVerification({
        ownerToken: props.ownerSecret,
        challengeToken: challenge.challengeToken,
      });
      if (!data.ok) throw new Error(pickText(data.error, lang) || t.ownerCheckFailed);
      return data;
    },
    onSuccess: (data) => {
      setChecks(data.checks);
      setError("");
      if (data.verified && data.domain) {
        setMsg(
          t.ownerVerifiedMsg(
            data.domain,
            data.method ? t.ownerMethod[data.method] : t.ownerProofWord,
            data.expiresAt ? formatDate(data.expiresAt, lang) : t.ownerVerifiedFallbackDate,
          ),
        );
        setChallenge(null);
        invalidate();
      } else {
        setMsg("");
      }
    },
    onError: (e) => {
      setMsg("");
      setError(e instanceof Error ? e.message : t.ownerCheckFailed);
    },
  });

  function applyRestore() {
    const token = restoreToken.trim();
    if (token.length < 32) {
      setError(t.ownerRestoreInvalid);
      return;
    }
    props.setOwnerSecret(token);
    setRestoreToken("");
    setShowRestore(false);
    setChallenge(null);
    setChecks([]);
    setError("");
    setMsg(t.ownerRestoreApplied);
  }

  return (
    <section className="soft-surface mt-5 px-6 py-6" aria-label={t.ownerPanelAria}>
      <RailHeading
        aside={
          props.domains.length > 0 ? (
            <span className="text-[12px] text-[var(--dim)]">
              {t.ownerDomainsAside(props.domains.filter((d) => !d.expired).length)}
            </span>
          ) : undefined
        }
      >
        {t.ownerPanelHeading}
      </RailHeading>
      <p className="pt-3 text-[13px] leading-relaxed text-[var(--dim)]">
        {t.ownerPanelDesc}
      </p>

      {props.ownerSecret && props.loading && (
        <p className="py-4 text-sm text-[var(--dim)]">{t.ownerLoading}</p>
      )}
      {props.domains.length > 0 && (
        <ul className="pt-2">
          {props.domains.map((d) => (
            <VerifiedDomainItem
              key={d.id}
              domain={d}
              ownerSecret={props.ownerSecret ?? ""}
              scanning={props.scanning}
              onDeepScan={props.onDeepScan}
              onReverify={(domain) => {
                setDomainInput(domain);
                setChallenge(null);
                setChecks([]);
                setMsg("");
                setError("");
              }}
            />
          ))}
        </ul>
      )}

      <div className="pt-4">
        <label htmlFor="celah-owner-domain" className="text-[12px] font-medium text-[var(--dim)]">
          {t.ownerDomainLabel}
        </label>
        <div className="mt-2 flex gap-2.5">
          <input
            name="domain" maxLength={300} required
            id="celah-owner-domain"
            type="text"
            inputMode="url"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            placeholder="example.com"
            value={domainInput}
            onChange={(e) => setDomainInput(e.target.value)}
            className="min-w-0 flex-1 rounded-2xl bg-[var(--inset)] px-4 py-3 font-mono text-[13px] outline-none placeholder:text-[var(--dim)]"
          />
          <button
            type="button"
            disabled={createChallenge.isPending}
            onClick={() => {
              if (!domainInput.trim()) {
                setInputError(t.ownerFillDomain);
                return;
              }
              setInputError("");
              createChallenge.mutate();
            }}
            aria-label={t.ownerCreateAria}
            className="shrink-0 rounded-2xl bg-[var(--text)] px-4 py-3 text-[13px] font-semibold text-[var(--surface)] transition-all duration-300 hover:-translate-y-0.5 hover:shadow-[var(--shadow-lift)] active:translate-y-0 disabled:opacity-50 disabled:hover:translate-y-0"
          >
            {createChallenge.isPending ? t.ownerCreating : t.ownerCreateToken}
          </button>
        </div>
        {inputError && <p role="alert" className={`pt-2 text-[12px] font-medium ${verdictClass("possible")}`}>{inputError}</p>}
        <p className="pt-2 text-[12px] leading-relaxed text-[var(--dim)]">
          {t.ownerHostNoteBefore}
          <span className="font-mono">www.example.com</span>
          {t.ownerHostNoteAfter}
        </p>
      </div>

      {challenge?.challengeToken && challenge.domain && (
        <div className="rise-in mt-4 rounded-3xl bg-[var(--inset)] px-4.5 py-4">
          <p className="text-[13px] font-semibold">
            {t.ownerChallengeTitle(challenge.domain)}
          </p>
          <p className="pt-1.5 text-[12px] leading-relaxed text-[var(--dim)]">
            {t.ownerChallengeNote(
              challenge.expiresAt ? formatDate(challenge.expiresAt, lang) : t.ownerChallengeFallbackDate,
            )}
          </p>
          <div className="space-y-2.5 pt-3.5">
            <div>
              <p className="pb-1.5 text-[12px] font-semibold">{t.ownerStepDns}</p>
              <div className="space-y-2">
                <CopyBlock label={t.ownerDnsNameLabel} value={challenge.dnsName ?? ""} ariaLabel={t.ownerDnsNameAria} />
                <CopyBlock label={t.ownerDnsValueLabel} value={challenge.dnsValue ?? ""} ariaLabel={t.ownerDnsValueAria} />
              </div>
            </div>
            <div>
              <p className="pb-1.5 text-[12px] font-semibold">{t.ownerStepFile}</p>
              <div className="space-y-2">
                <CopyBlock label={t.ownerFileUrlLabel} value={challenge.fileUrl ?? ""} ariaLabel={t.ownerFileUrlAria} />
                <CopyBlock label={t.ownerFileBodyLabel} value={challenge.challengeToken} ariaLabel={t.ownerFileBodyAria} />
              </div>
            </div>
            <div>
              <p className="pb-1.5 text-[12px] font-semibold">{t.ownerStepMeta}</p>
              <CopyBlock label={t.ownerMetaTagLabel} value={challenge.metaTag ?? ""} ariaLabel={t.ownerMetaAria} />
            </div>
          </div>
          <button
            type="button"
            disabled={checkVerification.isPending}
            onClick={() => checkVerification.mutate()}
            aria-label={t.ownerCheckAria(challenge.domain)}
            className="mt-4 w-full rounded-2xl bg-[var(--accent)] px-4 py-3 text-sm font-semibold text-white shadow-[0_14px_28px_-12px_rgba(232,50,30,0.65)] transition-all duration-300 hover:-translate-y-0.5 hover:bg-[var(--accent-hover)] active:translate-y-0 disabled:opacity-50 disabled:hover:translate-y-0"
          >
            {checkVerification.isPending ? t.ownerChecking : t.ownerCheckBtn}
          </button>
          <p className="pt-2 text-[12px] leading-relaxed text-[var(--dim)]">
            {t.ownerCheckNote}
          </p>
        </div>
      )}

      {checks.length > 0 && (
        <ul className="space-y-2 pt-4" aria-label={t.ownerChecksAria}>
          {checks.map((c) => (
            <li
              key={c.method}
              className="rounded-2xl px-4 py-3 text-[12px] leading-relaxed"
              style={{ background: c.found ? "var(--safe-bg)" : "var(--warning-bg)" }}
            >
              <span className="font-bold">{c.found ? "✓" : "○"} {t.ownerMethod[c.method]}</span>
              <span className="block pt-0.5">{pickText(c.detail, lang)}</span>
            </li>
          ))}
        </ul>
      )}
      {msg && <p role="status" className="rise-in mt-4 rounded-2xl bg-[var(--safe-bg)] px-4 py-3 text-[13px] leading-relaxed">{msg}</p>}
      {error && <p role="alert" className="rise-in mt-4 rounded-2xl bg-[var(--danger-bg)] px-4 py-3 text-[13px] leading-relaxed">{error}</p>}

      <details className="group mt-5 rounded-3xl bg-[var(--inset)] px-4.5 py-4">
        <summary className="cursor-pointer list-none text-[13px] font-semibold [&::-webkit-details-marker]:hidden">
          {t.ownerWafHeading} <span className="text-[var(--dim)] group-open:hidden">+</span>
          <span className="hidden text-[var(--dim)] group-open:inline">−</span>
        </summary>
        <div className="detail-body space-y-3 pt-3 text-[12px] leading-relaxed text-[var(--dim)]">
          <p>{t.ownerWafIntro}</p>
          <CopyBlock label={t.ownerUaLabel} value={challenge?.userAgent ?? CELAH_USER_AGENT} ariaLabel={t.ownerUaAria} />
          <ol className="list-decimal space-y-1.5 pl-5">
            {t.ownerWafSteps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        </div>
      </details>

      {props.ownerSecret && (
        <div className="mt-4 rounded-2xl bg-[var(--inset)] px-4.5 py-4">
          <p className="text-[12px] font-semibold">{t.ownerSecretTitle}</p>
          <p className="evidence-text pt-1.5 font-mono text-[11px] text-[var(--dim)]">
            {props.ownerSecret.slice(0, 8)}…{props.ownerSecret.slice(-4)}
          </p>
          <p className="pt-2 text-[12px] leading-relaxed text-[var(--dim)]">
            {t.ownerSecretDesc}
          </p>
          <button
            type="button"
            onClick={() => {
              if (!props.ownerSecret) return;
              void copyText(props.ownerSecret).then((ok) => {
                if (ok) {
                  setCopiedSecret(true);
                  window.setTimeout(() => setCopiedSecret(false), 2000);
                }
              });
            }}
            className="mt-3 rounded-2xl bg-[var(--surface)] px-3.5 py-2.5 text-[13px] font-semibold shadow-[var(--shadow-soft)] transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
          >
            {copiedSecret ? t.tokenCopied : t.ownerCopyToken}
          </button>
        </div>
      )}
      <div className="pt-4">
        {!showRestore ? (
          <button
            type="button"
            onClick={() => setShowRestore(true)}
            className="text-[13px] font-semibold text-[var(--link)]"
          >
            {props.ownerSecret ? t.ownerUseOtherToken : t.ownerHaveToken}
          </button>
        ) : (
          <div>
            <label htmlFor="celah-owner-restore" className="text-[12px] font-medium text-[var(--dim)]">
              {t.ownerSecretTitle}
            </label>
            <input
              name="ownerToken" minLength={32} maxLength={128} required
              id="celah-owner-restore"
              type="text"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder={t.pasteOwnerToken}
              value={restoreToken}
              onChange={(e) => setRestoreToken(e.target.value)}
              className="mt-2 w-full rounded-2xl bg-[var(--inset)] px-4 py-3 font-mono text-[11px] outline-none placeholder:text-[var(--dim)]"
            />
            <div className="flex gap-2.5 pt-2.5">
              <button
                type="button"
                onClick={applyRestore}
                className="flex-1 rounded-2xl bg-[var(--text)] px-4 py-2.5 text-[13px] font-semibold text-[var(--surface)] transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
              >
                {t.useThisToken}
              </button>
              <button
                type="button"
                onClick={() => setShowRestore(false)}
                className="rounded-2xl bg-[var(--surface-2)] px-4 py-2.5 text-[13px] font-semibold transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
              >
                {t.cancel}
              </button>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

function VerifiedDomainItem(props: {
  domain: VerifiedDomain;
  ownerSecret: string;
  scanning: boolean;
  onDeepScan: (domain: string) => void;
  onReverify: (domain: string) => void;
}) {
  const { lang, t } = useLang();
  const queryClient = useQueryClient();
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const [error, setError] = useState("");
  const d = props.domain;
  const revoke = useMutation({
    mutationFn: async () => {
      const data = await api.revokeVerifiedDomain({ ownerToken: props.ownerSecret, domainId: d.id });
      if (!data.ok) throw new Error(pickText(data.error, lang) || t.ownerRevokeFailed);
      return data;
    },
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["verified-domains"] }),
    onError: (e) => setError(e instanceof Error ? e.message : t.ownerRevokeFailed),
  });
  return (
    <li className="-mx-3 rounded-3xl px-3 py-4 transition-colors duration-300 hover:bg-[var(--inset)]">
      <div className="flex items-start gap-3">
        <span
          aria-hidden
          className="mt-1 h-9 w-1 shrink-0 rounded-full"
          style={{ background: d.expired ? "var(--warning)" : "var(--safe)" }}
        />
        <div className="min-w-0 flex-1">
          <p className="evidence-text font-mono text-[13px] font-semibold">{d.domain}</p>
          <p className="pt-0.5 text-xs leading-relaxed text-[var(--dim)]">
            {d.expired ? (
              <span className={`font-semibold ${verdictClass("possible")}`}>
                {t.ownerExpiredLine(formatDate(d.expiresAt, lang))}
              </span>
            ) : (
              <>
                <span className={`font-semibold ${verdictClass("safe")}`}>{t.ownerVerifiedWord}</span>
                {" · "}{t.ownerViaLine(t.ownerMethod[d.method], formatDate(d.verifiedAt, lang), formatDate(d.expiresAt, lang))}
              </>
            )}
          </p>
        </div>
      </div>
      {error && <p role="alert" className="rise-in mt-3 rounded-2xl bg-[var(--danger-bg)] px-4 py-3 text-[12px] leading-relaxed">{error}</p>}
      <div className="flex flex-wrap gap-2 pt-3.5">
        {!d.expired && (
          <button
            type="button"
            disabled={props.scanning}
            onClick={() => props.onDeepScan(d.domain)}
            aria-label={t.ownerDeepScanAria(d.domain)}
            className="rounded-full bg-[var(--accent)] px-4 py-2 text-[12px] font-semibold text-white shadow-[0_10px_20px_-10px_rgba(232,50,30,0.65)] transition-all duration-300 hover:-translate-y-0.5 hover:bg-[var(--accent-hover)] active:translate-y-0 disabled:opacity-50 disabled:hover:translate-y-0"
          >
            {props.scanning ? t.scanningBtn : t.ownerDeepScan}
          </button>
        )}
        {d.expired && (
          <button
            type="button"
            onClick={() => props.onReverify(d.domain)}
            aria-label={t.ownerReverifyAria(d.domain)}
            className="rounded-full bg-[var(--text)] px-4 py-2 text-[12px] font-semibold text-[var(--surface)] transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
          >
            {t.ownerReverify}
          </button>
        )}
        {!confirmRevoke ? (
          <button
            type="button"
            onClick={() => setConfirmRevoke(true)}
            aria-label={t.ownerRevokeAria(d.domain)}
            className="rounded-full px-4 py-2 text-[12px] font-semibold text-[var(--dim)] transition-colors duration-300 hover:bg-[var(--danger-bg)] hover:text-[var(--danger)]"
          >
            {t.ownerRevoke}
          </button>
        ) : (
          <>
            <button
              type="button"
              disabled={revoke.isPending}
              onClick={() => revoke.mutate()}
              aria-label={t.ownerRevokeConfirmAria(d.domain)}
              className="rounded-full bg-[var(--danger)] px-4 py-2 text-[12px] font-bold text-white transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0 disabled:opacity-50"
            >
              {revoke.isPending ? t.ownerRevoking : t.ownerYesRevoke}
            </button>
            <button
              type="button"
              onClick={() => setConfirmRevoke(false)}
              className="rounded-full bg-[var(--surface-2)] px-4 py-2 text-[12px] font-semibold transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
            >
              {t.ownerKeepVerified}
            </button>
          </>
        )}
      </div>
    </li>
  );
}

function MonitorPanel(props: {
  ownerToken: string | null;
  setOwnerToken: (token: string | null) => void;
  monitors: Monitor[];
  loading: boolean;
  onOpenReport: (token: string) => void;
}) {
  const { t } = useLang();
  const [restoreToken, setRestoreToken] = useState("");
  const [restoreMsg, setRestoreMsg] = useState("");
  const [showRestore, setShowRestore] = useState(false);
  const [copiedToken, setCopiedToken] = useState(false);
  const { ownerToken, monitors } = props;

  async function copyOwnerToken() {
    if (!ownerToken) return;
    if (await copyText(ownerToken)) {
      setCopiedToken(true);
      window.setTimeout(() => setCopiedToken(false), 2000);
    }
  }
  function applyRestore() {
    const token = restoreToken.trim();
    if (token.length < 32) {
      setRestoreMsg(t.restoreInvalid);
      return;
    }
    props.setOwnerToken(token);
    setRestoreToken("");
    setShowRestore(false);
    setRestoreMsg(t.restoreApplied);
  }

  return (
    <section className="soft-surface mt-5 px-6 py-6" aria-label={t.panelAria}>
      <RailHeading
        aside={
          monitors.length > 0 ? (
            <span className="text-[12px] text-[var(--dim)]">
              {t.domainsAside(monitors.length, monitors.reduce((n, m) => n + m.totalNewCount, 0))}
            </span>
          ) : undefined
        }
      >
        {t.panelHeading}
      </RailHeading>
      {!ownerToken && monitors.length === 0 && (
        <p className="py-4 text-sm leading-relaxed text-[var(--dim)]">
          {t.panelEmptyBefore}
          <span className="font-semibold text-[var(--text)]">{t.panelEmptyBold}</span>
          {t.panelEmptyAfter}
        </p>
      )}
      {ownerToken && props.loading && (
        <p className="py-4 text-sm text-[var(--dim)]">{t.loadingMonitors}</p>
      )}
      {ownerToken && !props.loading && monitors.length === 0 && (
        <p className="py-4 text-sm leading-relaxed text-[var(--dim)]">
          {t.panelEmptyWithToken}
        </p>
      )}
      {monitors.length > 0 && (
        <ul className="pt-2">
          {monitors.map((m) => (
            <MonitorItem
              key={m.id}
              monitor={m}
              ownerToken={ownerToken ?? ""}
              onOpenReport={props.onOpenReport}
            />
          ))}
        </ul>
      )}
      {ownerToken && (
        <div className="mt-4 rounded-2xl bg-[var(--inset)] px-4.5 py-4">
          <p className="text-[12px] font-semibold">{t.ownerTokenTitle}</p>
          <p className="evidence-text pt-1.5 font-mono text-[11px] text-[var(--dim)]">
            {ownerToken.slice(0, 8)}…{ownerToken.slice(-4)}
          </p>
          <p className="pt-2 text-[12px] leading-relaxed text-[var(--dim)]">
            {t.ownerTokenDesc}
          </p>
          <button
            type="button"
            onClick={() => void copyOwnerToken()}
            className="mt-3 rounded-2xl bg-[var(--surface)] px-3.5 py-2.5 text-[13px] font-semibold shadow-[var(--shadow-soft)] transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
          >
            {copiedToken ? t.tokenCopied : t.copyOwnerToken}
          </button>
        </div>
      )}
      <div className="pt-4">
        {!showRestore ? (
          <button
            type="button"
            onClick={() => setShowRestore(true)}
            className="text-[13px] font-semibold text-[var(--link)]"
          >
            {ownerToken ? t.useOtherToken : t.haveToken}
          </button>
        ) : (
          <div>
            <label htmlFor="celah-monitor-restore" className="text-[12px] font-medium text-[var(--dim)]">
              {t.ownerTokenLabel}
            </label>
            <input
              name="ownerToken" minLength={32} maxLength={128} required
              id="celah-monitor-restore"
              type="text"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              placeholder={t.pasteOwnerToken}
              value={restoreToken}
              onChange={(e) => setRestoreToken(e.target.value)}
              className="mt-2 w-full rounded-2xl bg-[var(--inset)] px-4 py-3 font-mono text-[11px] outline-none placeholder:text-[var(--dim)]"
            />
            <div className="flex gap-2.5 pt-2.5">
              <button
                type="button"
                onClick={applyRestore}
                className="flex-1 rounded-2xl bg-[var(--text)] px-4 py-2.5 text-[13px] font-semibold text-[var(--surface)] transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
              >
                {t.useThisToken}
              </button>
              <button
                type="button"
                onClick={() => setShowRestore(false)}
                className="rounded-2xl bg-[var(--surface-2)] px-4 py-2.5 text-[13px] font-semibold transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
              >
                {t.cancel}
              </button>
            </div>
          </div>
        )}
        {restoreMsg && <p role="status" className="pt-2.5 text-[12px] leading-relaxed text-[var(--dim)]">{restoreMsg}</p>}
      </div>
      <p className="mt-4 border-t border-[var(--border)] pt-4 text-[12px] leading-relaxed text-[var(--dim)]">
        {t.panelFooter}
      </p>
    </section>
  );
}

function MonitorItem({ monitor: m, ownerToken, onOpenReport }: {
  monitor: Monitor;
  ownerToken: string;
  onOpenReport: (token: string) => void;
}) {
  const { lang, t } = useLang();
  const queryClient = useQueryClient();
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [editingWebhook, setEditingWebhook] = useState(false);
  const [webhookInput, setWebhookInput] = useState("");
  const [confirmStop, setConfirmStop] = useState(false);
  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ["monitors"] });

  const checkNow = useMutation({
    mutationFn: async () => {
      const data = await api.checkMonitorNow({ ownerToken, monitorId: m.id });
      if (!data.ok) throw new Error(pickText(data.error, lang) || t.checkFailed);
      return data;
    },
    onSuccess: (data) => {
      setError("");
      if (data.newFindings.length === 0) {
        setMsg(
          t.checkedNoNew(data.checkedAt ? formatTime(data.checkedAt, lang) : t.justNow, data.incomplete),
        );
      } else {
        setMsg(
          `${t.newCves(data.newFindings.length, data.newFindings.map((f) => f.cveId).join(", "))} ${
            normalizeWebhookStatus(data.webhookStatus) === "sent"
              ? t.webhookSent
              : normalizeWebhookStatus(data.webhookStatus) === "failed"
                ? t.webhookFailedRetry(pickText(data.webhookError, lang) || t.webhookNotConnected)
                : t.webhookNoneAlert
          }`,
        );
      }
      invalidate();
    },
    onError: (e) => {
      setMsg("");
      setError(e instanceof Error ? e.message : t.checkFailed);
    },
  });
  const saveWebhook = useMutation({
    mutationFn: async () => {
      const data = await api.updateMonitorWebhook({
        ownerToken,
        monitorId: m.id,
        webhookUrl: webhookInput.trim() ? webhookInput.trim() : null,
      });
      if (!data.ok) throw new Error(pickText(data.error, lang) || t.webhookSaveFailed);
      return data;
    },
    onSuccess: () => {
      setError("");
      setMsg(webhookInput.trim() ? t.webhookSaved : t.webhookRemoved);
      setEditingWebhook(false);
      setWebhookInput("");
      invalidate();
    },
    onError: (e) => setError(e instanceof Error ? e.message : t.webhookSaveFailed),
  });
  const testWebhook = useMutation({
    mutationFn: async () => {
      const data = await api.testMonitorWebhook({ ownerToken, monitorId: m.id });
      if (!data.ok) throw new Error(pickText(data.error, lang) || t.testFailed);
      return data;
    },
    onSuccess: (data) => {
      setError("");
      setMsg(t.testSent(data.status));
    },
    onError: (e) => setError(e instanceof Error ? e.message : t.testFailed),
  });
  const stopMonitor = useMutation({
    mutationFn: async () => {
      const data = await api.deleteMonitor({ ownerToken, monitorId: m.id });
      if (!data.ok) throw new Error(pickText(data.error, lang) || t.stopFailed);
      return data;
    },
    onSuccess: () => invalidate(),
    onError: (e) => setError(e instanceof Error ? e.message : t.stopFailed),
  });

  const verdict = normalizeVerdict(m.verdict);
  return (
    <li className="-mx-3 rounded-3xl px-3 py-4 transition-colors duration-300 hover:bg-[var(--inset)]">
      <div className="flex items-start gap-3">
        <span aria-hidden className="mt-1 h-9 w-1 shrink-0 rounded-full" style={{ background: STATUS_COLOR[verdict] }} />
        <div className="min-w-0 flex-1">
          <p className="evidence-text font-mono text-[13px] font-semibold">{m.target}</p>
          <p className="pt-0.5 text-xs leading-relaxed text-[var(--dim)]">
            <span className={`${verdictClass(verdict)} font-semibold`}>{verdictWord(verdict, t)}</span>
            {" · "}{t.monitorMeta(m.baselineFindingCount, m.versionedCount, m.totalNewCount)}
          </p>
          <p className="pt-0.5 text-xs text-[var(--dim)]">
            {t.lastChecked(m.lastCheckedAt ? formatTime(m.lastCheckedAt, lang) : null, m.webhookHost)}
          </p>
        </div>
      </div>
      {m.lastAlert && (
        <div className="mt-3 rounded-2xl bg-[var(--danger-bg)] px-4 py-3 text-[12px] leading-relaxed">
          <p className={`font-semibold ${verdictClass("danger")}`}>
            {t.alertLine(formatTime(m.lastAlert.at, lang), m.lastAlert.findings.length)}
          </p>
          <p className="evidence-text pt-1 font-mono text-[11px]">
            {m.lastAlert.findings.map((f) => `${f.cveId} (${f.component} ${f.version}${f.kev ? ", KEV" : ""})`).join(" · ")}
          </p>
          <p className="pt-1 text-[var(--dim)]">
            {t.webhookLine(normalizeWebhookStatus(m.lastAlert.webhookStatus), pickText(m.lastAlert.webhookError, lang) || null)}
          </p>
          {m.lastAlert.reportShareToken && (
            <button
              type="button"
              onClick={() => onOpenReport(m.lastAlert!.reportShareToken!)}
              aria-label={t.openAlertAria(m.target)}
              className="mt-2 rounded-full bg-[var(--surface)] px-3.5 py-1.5 text-[12px] font-semibold shadow-[var(--shadow-soft)] transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
            >
              {t.openAlertReport}
            </button>
          )}
        </div>
      )}
      {msg && <p role="status" className="rise-in mt-3 rounded-2xl bg-[var(--safe-bg)] px-4 py-3 text-[12px] leading-relaxed">{msg}</p>}
      {error && <p role="alert" className="rise-in mt-3 rounded-2xl bg-[var(--danger-bg)] px-4 py-3 text-[12px] leading-relaxed">{error}</p>}
      {editingWebhook && (
        <div className="pt-3">
          <label htmlFor={`celah-webhook-${m.id}`} className="text-[12px] font-medium text-[var(--dim)]">
            {t.webhookEditLabel(m.target)}
          </label>
          <input
            name="webhookUrl" maxLength={600}
            id={`celah-webhook-${m.id}`}
            type="text"
            inputMode="url"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            placeholder={t.webhookEditPlaceholder}
            value={webhookInput}
            onChange={(e) => setWebhookInput(e.target.value)}
            className="mt-2 w-full rounded-2xl bg-[var(--surface)] px-4 py-3 font-mono text-[11px] outline-none placeholder:text-[var(--dim)]"
          />
          <div className="flex gap-2.5 pt-2.5">
            <button
              type="button"
              disabled={saveWebhook.isPending}
              onClick={() => saveWebhook.mutate()}
              aria-label={t.saveWebhookAria(m.target)}
              className="flex-1 rounded-2xl bg-[var(--text)] px-4 py-2.5 text-[13px] font-semibold text-[var(--surface)] transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0 disabled:opacity-50"
            >
              {saveWebhook.isPending ? t.saving : t.saveWebhook}
            </button>
            <button
              type="button"
              onClick={() => setEditingWebhook(false)}
              className="rounded-2xl bg-[var(--surface-2)] px-4 py-2.5 text-[13px] font-semibold transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
            >
              {t.cancel}
            </button>
          </div>
        </div>
      )}
      <div className="flex flex-wrap gap-2 pt-3.5">
        <button
          type="button"
          disabled={checkNow.isPending}
          onClick={() => checkNow.mutate()}
          aria-label={t.checkNowAria(m.target)}
          className="rounded-full bg-[var(--accent)] px-4 py-2 text-[12px] font-semibold text-white shadow-[0_10px_20px_-10px_rgba(232,50,30,0.65)] transition-all duration-300 hover:-translate-y-0.5 hover:bg-[var(--accent-hover)] active:translate-y-0 disabled:opacity-50 disabled:hover:translate-y-0"
        >
          {checkNow.isPending ? t.checking : t.checkNow}
        </button>
        <button
          type="button"
          onClick={() => setEditingWebhook((v) => !v)}
          aria-label={t.editWebhookAria(m.target)}
          className="rounded-full bg-[var(--surface-2)] px-4 py-2 text-[12px] font-semibold transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
        >
          {t.editWebhook}
        </button>
        {m.webhookHost && (
          <button
            type="button"
            disabled={testWebhook.isPending}
            onClick={() => testWebhook.mutate()}
            aria-label={t.testAria(m.target)}
            className="rounded-full bg-[var(--surface-2)] px-4 py-2 text-[12px] font-semibold transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0 disabled:opacity-50"
          >
            {testWebhook.isPending ? t.sending : t.testWebhook}
          </button>
        )}
        {!confirmStop ? (
          <button
            type="button"
            onClick={() => setConfirmStop(true)}
            aria-label={t.stopAria(m.target)}
            className="rounded-full px-4 py-2 text-[12px] font-semibold text-[var(--dim)] transition-colors duration-300 hover:bg-[var(--danger-bg)] hover:text-[var(--danger)]"
          >
            {t.stopMonitoring}
          </button>
        ) : (
          <>
            <button
              type="button"
              disabled={stopMonitor.isPending}
              onClick={() => stopMonitor.mutate()}
              aria-label={t.confirmStopAria(m.target)}
              className="rounded-full bg-[var(--danger)] px-4 py-2 text-[12px] font-bold text-white transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0 disabled:opacity-50"
            >
              {stopMonitor.isPending ? t.stopping : t.yesStop}
            </button>
            <button
              type="button"
              onClick={() => setConfirmStop(false)}
              className="rounded-full bg-[var(--surface-2)] px-4 py-2 text-[12px] font-semibold transition-all duration-300 hover:-translate-y-0.5 active:translate-y-0"
            >
              {t.keepMonitoring}
            </button>
          </>
        )}
      </div>
    </li>
  );
}

function HistoryRail(props: {
  entries: HistoryEntry[];
  onOpen: (token: string) => void;
  onDelete: (entry: HistoryEntry) => void;
}) {
  const { entries } = props;
  const { t } = useLang();
  return (
    <section className="soft-surface mt-5 px-6 py-6" aria-label={t.historyAria}>
      <RailHeading
        aside={
          entries.length > 0 ? (
            <span className="text-[12px] text-[var(--dim)]">
              {t.reportsAside(entries.length, entries.reduce((n, s) => n + s.kevCount, 0))}
            </span>
          ) : undefined
        }
      >
        {t.historyHeading}
      </RailHeading>
      {entries.length === 0 && (
        <p className="py-4 text-sm leading-relaxed text-[var(--dim)]">
          {t.historyEmpty}
        </p>
      )}
      {entries.length > 0 && (
        <ul className="pt-2">
          {entries.map((row) => (
            <HistoryItem key={row.token} row={row} onOpen={() => props.onOpen(row.token)} onDelete={() => props.onDelete(row)} />
          ))}
        </ul>
      )}
      <p className="mt-4 border-t border-[var(--border)] pt-4 text-[12px] leading-relaxed text-[var(--dim)]">
        {t.historyFooter}
      </p>
    </section>
  );
}

function HistoryItem({ row, onOpen, onDelete }: { row: HistoryEntry; onOpen: () => void; onDelete: () => void }) {
  const { lang, t } = useLang();
  const verdict = normalizeVerdict(row.verdict);
  const parts = [
    row.dangerCount + row.possibleCount === 0 ? t.noCveMatch : t.cveCount(row.dangerCount + row.possibleCount),
    row.kevCount > 0 ? `${row.kevCount} KEV` : null,
    row.ownerVerified ? t.historyOwnerVerified : null,
    formatTime(row.createdAt, lang),
  ].filter(Boolean);
  return (
    <li className="-mx-3 flex items-center gap-3 rounded-2xl px-3 py-3 transition-colors duration-300 hover:bg-[var(--inset)]">
      <span aria-hidden className="h-9 w-1 shrink-0 rounded-full" style={{ background: STATUS_COLOR[verdict] }} />
      <Favicon url={row.faviconUrl} target={row.target} small />
      <button type="button" onClick={onOpen} className="min-w-0 flex-1 text-left" aria-label={t.openReportAria(row.target)}>
        <span className="block truncate font-mono text-[13px] font-semibold">{row.target}</span>
        <span className="block pt-0.5 text-xs text-[var(--dim)]">
          <span className={`${verdictClass(verdict)} font-semibold`}>{verdictWord(verdict, t)}</span>
          {" · "}{parts.join(" · ")}
        </span>
      </button>
      <button
        type="button"
        onClick={onDelete}
        aria-label={t.deleteHistoryAria(row.target)}
        className="shrink-0 rounded-full px-2.5 py-1 text-xs text-[var(--dim)] transition-colors duration-300 hover:bg-[var(--danger-bg)] hover:text-[var(--danger)]"
      >
        {t.deleteWord}
      </button>
    </li>
  );
}

function Favicon({ url, target, small = false }: { url: string | null; target: string; small?: boolean }) {
  const [failed, setFailed] = useState(false);
  const size = small ? "h-6 w-6 text-[11px]" : "h-9 w-9 text-sm";
  if (!url || failed) {
    return (
      <span aria-hidden className={`flex shrink-0 items-center justify-center rounded-xl bg-[var(--unknown-bg)] font-semibold text-[var(--dim)] ${size}`}>
        {target.charAt(0).toUpperCase()}
      </span>
    );
  }
  return (
    <img
      src={url}
      alt=""
      width={small ? 24 : 36}
      height={small ? 24 : 36}
      className={`shrink-0 rounded-xl bg-[var(--surface-2)] object-contain p-0.5 ${size}`}
      onError={() => setFailed(true)}
      aria-label={`Favicon ${target}`}
    />
  );
}

/* Evidence ledger: one surface below the glass pane. */
function Ledger({ result, onScanSubdomain }: { result: ScanResult; onScanSubdomain: (name: string) => void }) {
  const { lang, t } = useLang();
  const kevCount = result.findings.filter((f) => f.kev).length;
  return (
    <main className="soft-surface rise-in mt-5 px-6 py-7 sm:px-9 sm:py-8" aria-label={t.reportAria(result.target)}>
      {result.findings.length > 0 && (
        <section aria-label={t.findingsAria}>
          <div className="flex flex-wrap items-baseline justify-between gap-3">
            <h2 className="font-display text-[24px] font-bold">
              {t.findingsHeading}
            </h2>
            <span className="text-[13px] text-[var(--dim)]">
              {t.findingsCount(result.findings.length)}
              {kevCount > 0 && <span className={`font-semibold ${verdictClass("danger")}`}>{t.kevActive(kevCount)}</span>}
            </span>
          </div>
          <p className="pt-2.5 text-[13px] leading-relaxed text-[var(--dim)]">
            <span className="font-semibold text-[var(--text)]">{t.legendConfirmed}</span> {t.legendConfirmedDesc} ·{" "}
            <span className="font-semibold text-[var(--text)]">{t.legendPossible}</span> {t.legendPossibleDesc} ·{" "}
            <span className="font-semibold text-[var(--text)]">{t.legendUnverified}</span> {t.legendUnverifiedDesc} ·{" "}
            <span className="font-semibold text-[var(--text)]">{t.legendUnaffected}</span> {t.legendUnaffectedDesc}
          </p>
          <div>
            {result.findings.map((f, i) => (
              <FindingRow key={f.id} finding={f} defaultOpen={i === 0} priority={i + 1} index={i} />
            ))}
          </div>
        </section>
      )}
      <DeepCheckPanel result={result} />
      <StackInventoryPanel result={result} />
      <PublicSurfaceSection result={result} />
      <SurfaceSection result={result} />
      <SubdomainSection result={result} onScanSubdomain={onScanSubdomain} />
      {result.notes.map((note, i) => (
        <p key={`${i}-${pickText(note, lang)}`} className="pt-4 text-sm text-[var(--dim)]">{pickText(note, lang)}</p>
      ))}
    </main>
  );
}

function SectionHeading({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3 pt-12">
      <h2 className="font-display text-[24px] font-bold">{children}</h2>
      {aside}
    </div>
  );
}

function DetailItem({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-5 border-t border-[var(--border)] py-3.5 first:border-t-0">
      <span className="w-28 shrink-0 pt-0.5 text-[12px] font-medium text-[var(--dim)] sm:w-44">{label}</span>
      <span className="evidence-text min-w-0 flex-1 text-sm leading-relaxed">{children}</span>
    </div>
  );
}

function FindingRow({ finding: f, defaultOpen, priority, index }: { finding: Finding; defaultOpen: boolean; priority: number; index: number }) {
  const { lang, t } = useLang();
  const confirmed = normalizeConfidence(f.confidence) === "confirmed";
  const severity = pickText(f.severityLabel, lang);
  const actNow = f.kev || (priority === 1 && confirmed);
  const branchColor = f.kev ? "#ff3524" : confirmed ? "#ff7a4d" : "#f5a623";
  return (
    <article id={`finding-${index}`} className="-mx-3 scroll-mt-4 rounded-3xl px-3 transition-colors duration-300 hover:bg-[var(--inset)] sm:-mx-4 sm:px-4">
      <details open={defaultOpen} className="group">
        <summary className="cursor-pointer list-none py-6 [&::-webkit-details-marker]:hidden">
          <span className="flex items-start gap-4 sm:gap-6">
            <span className="flex w-[76px] shrink-0 flex-col items-start">
              <svg viewBox="0 0 76 26" className="mb-1.5 h-[26px] w-[76px]" aria-hidden>
                <path
                  d={smoothPath(`2,13 ${18 + (f.cvss ?? 4) * 2},${13 - (f.cvss ?? 4)} ${34 + (f.cvss ?? 4) * 3.4},${10 + hashSeed(f.cveId) * 8} ${Math.min(74, 30 + (f.cvss ?? 4) * 5)},${6 + hashSeed(f.cveId + "y") * 14}`)}
                  fill="none" stroke={branchColor} strokeWidth={1.4 + (f.epss ?? 0.08) * 3.4} strokeLinecap="round"
                />
                <circle cx={2} cy={13} r={3} fill={branchColor} />
              </svg>
              <span className={`font-display text-[36px] font-bold leading-none ${confirmed ? verdictClass("danger") : verdictClass("possible")}`}>
                {f.cvss !== null ? f.cvss.toFixed(1) : "—"}
              </span>
              <span className="pt-1.5 text-[11px] text-[var(--dim)]">CVSS</span>
            </span>
            <span className="min-w-0 flex-1">
              <span className="flex flex-wrap items-center gap-x-3 gap-y-2">
                <span className="font-display text-[19px] font-bold">
                  {f.component} <span className="font-mono text-sm font-semibold">{f.version}</span>
                </span>
                <span
                  className={`rounded-full px-3 py-1 text-[11px] font-semibold ${confirmed ? verdictClass("danger") : verdictClass("possible")}`}
                  style={{ background: confirmed ? "var(--danger-bg)" : "var(--warning-bg)" }}
                >
                  {confirmed ? t.confirmedChip : t.possibleChip}
                </span>
                {f.kev && (
                  <span className="rounded-full bg-[var(--danger)] px-3 py-1 text-[11px] font-bold text-white shadow-[0_8px_16px_-8px_rgba(217,45,32,0.7)]">
                    {t.kevChip}
                  </span>
                )}
                {actNow && <span className={`text-[12px] font-bold ${verdictClass("danger")}`}>{t.priority(priority)}</span>}
                <span className="ml-auto rounded-full bg-[var(--surface-2)] px-3 py-1 text-[12px] font-medium text-[var(--dim)] transition-colors group-hover:text-[var(--text)] group-open:hidden">{t.detail}</span>
                <span className="ml-auto hidden rounded-full bg-[var(--surface-2)] px-3 py-1 text-[12px] font-medium text-[var(--dim)] group-open:inline">{t.close}</span>
              </span>
              <span className="block max-w-[760px] pt-2 leading-relaxed">{pickText(f.summary, lang)}</span>
              <span className="flex flex-wrap items-baseline gap-x-5 gap-y-1 pt-3 text-sm text-[var(--dim)]">
                <span className="font-mono font-semibold text-[var(--text)]">{f.cveId}</span>
                {severity && <span>{severity}</span>}
                {f.epss !== null && (
                  <span>EPSS <span className="font-mono font-semibold text-[var(--text)]">{f.epss.toFixed(2)}</span></span>
                )}
                {f.fixedVersion && (
                  <span>{t.fixToLabel} <span className="font-mono font-semibold text-[var(--safe)]">{f.fixedVersion}+</span></span>
                )}
              </span>
            </span>
          </span>
        </summary>
        <div className="detail-body pb-5 pl-0 sm:pl-[100px]">
          <DetailItem label={t.evidenceLabel}><span className="font-mono">{pickText(f.evidence, lang)}</span></DetailItem>
          <DetailItem label={t.sourcesLabel}>
            <span className="font-mono">
              {(f.sources && f.sources.length > 0 ? f.sources.join(" · ") : "—")}
              {f.aliases && f.aliases.length > 0 ? ` · ${f.aliases.join(", ")}` : ""}
            </span>
          </DetailItem>
          <DetailItem label={t.affectedRange}>
            {pickText(f.affectedRange, lang) ? <span className="font-mono">{pickText(f.affectedRange, lang)}</span> : t.notProvided}
          </DetailItem>
          <DetailItem label="CVSS">
            {f.cvss !== null ? (
              <>
                <span className="font-semibold">{f.cvss.toFixed(1)}</span>
                {severity ? ` (${severity})` : ""}
                {f.cvssVector && <span className="block font-mono text-[var(--dim)]">{f.cvssVector}</span>}
              </>
            ) : t.scoreUnavailable}
          </DetailItem>
          <DetailItem label="EPSS">
            {f.epss !== null ? (
              <>
                {f.epss.toFixed(3)} {t.epssDesc(f.epssPercentile !== null ? (f.epssPercentile * 100).toFixed(1).replace(".", lang === "id" ? "," : ".") : null)}
              </>
            ) : t.notAvailable}
          </DetailItem>
          <DetailItem label="CISA KEV">
            {f.kev ? (
              <span className={`font-semibold ${verdictClass("danger")}`}>
                {t.kevRegistered(f.kevDateAdded ? formatDate(f.kevDateAdded, lang) : null)}
              </span>
            ) : t.kevNotRegistered}
          </DetailItem>
          <DetailItem label={t.fixLabel}>
            {t.fixText(f.component, f.fixedVersion, f.kev)}
            {!confirmed && (
              <span className="block pt-1 text-[var(--dim)]">
                {t.fixUnconfirmedNote}
              </span>
            )}
          </DetailItem>
          {f.references.length > 0 && (
            <DetailItem label={t.referencesLabel}>
              <span className="flex flex-col gap-1">
                {f.references.map((r) => (
                  <a
                    key={r.url}
                    href={r.url}
                    target="_blank"
                    rel="noreferrer"
                    className="evidence-text font-mono text-[var(--link)] underline decoration-[var(--border)] underline-offset-4"
                  >
                    {r.type.toLowerCase()} · {r.url.replace(/^https?:\/\//, "")}
                  </a>
                ))}
              </span>
            </DetailItem>
          )}
        </div>
      </details>
    </article>
  );
}

/* Deep check / pentest starter: posture findings grouped by severity
   with evidence and remediation, plus the combined priority queue.
   One flowing section in the fracture-glass report, no card pile. */
function DeepCheckPanel({ result }: { result: ScanResult }) {
  const { lang, t } = useLang();
  const dc = result.deepCheck;
  if (!dc) return null;
  const highCount = dc.counts.critical + dc.counts.high;
  const severityColor = (sev: string) =>
    sev === "critical" || sev === "high"
      ? "var(--danger)"
      : sev === "medium"
        ? "#f5a623"
        : "var(--dim)";
  const groups = (["critical", "high", "medium", "low", "info"] as const)
    .map((sev) => ({ sev, rows: dc.findings.filter((f) => f.severity === sev) }))
    .filter((g) => g.rows.length > 0);
  return (
    <>
      <SectionHeading
        aside={
          <span className="text-[13px] text-[var(--dim)]">
            {t.deepCheckAside(dc.findings.length, highCount)}
          </span>
        }
      >
        {t.deepCheckHeading}
      </SectionHeading>
      <p className="max-w-[760px] pt-2.5 text-[13px] leading-relaxed text-[var(--dim)]">
        {t.deepCheckIntro}
      </p>
      {dc.priorityQueue.length > 0 && (
        <div className="pt-6">
          <h3 className="font-display text-[17px] font-bold">{t.priorityHeading}</h3>
          <p className="pt-1 text-[13px] leading-relaxed text-[var(--dim)]">{t.priorityIntro}</p>
          <ol className="pt-2">
            {dc.priorityQueue.map((item) => (
              <li
                key={`${item.rank}-${item.refId}`}
                className="flex gap-4 border-t border-[var(--border)] py-3.5 first:border-t-0"
              >
                <span
                  className="font-display w-8 shrink-0 text-[20px] font-bold leading-none"
                  style={{ color: severityColor(item.severity) }}
                >
                  {item.rank}
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block text-sm font-semibold leading-relaxed">
                    {pickText(item.title, lang)}
                  </span>
                  <span className="evidence-text block pt-0.5 text-[13px] leading-relaxed text-[var(--dim)]">
                    {pickText(item.reason, lang)}
                  </span>
                </span>
              </li>
            ))}
          </ol>
        </div>
      )}
      <div className="pt-6">
        <h3 className="font-display text-[17px] font-bold">{t.postureHeading}</h3>
        {dc.findings.length === 0 && (
          <p className="pt-2 text-sm text-[var(--dim)]">{t.deepCheckEmpty}</p>
        )}
        {groups.map((group) => (
          <div key={group.sev} className="pt-4">
            <p
              className="text-[12px] font-bold uppercase tracking-wide"
              style={{ color: severityColor(group.sev) }}
            >
              {t.severityWord(group.sev)} · {group.rows.length}
            </p>
            <div>
              {group.rows.map((f) => (
                <article
                  key={f.id}
                  className="border-t border-[var(--border)] py-4 first:border-t-0"
                >
                  <p className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                    <span className="text-[15px] font-semibold leading-relaxed">
                      {pickText(f.title, lang)}
                    </span>
                    <span className="rounded-full bg-[var(--surface-2)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--dim)]">
                      {t.postureConfidenceWord(f.confidence)}
                    </span>
                    {f.ownerOnly && (
                      <span className="rounded-full bg-[var(--surface-2)] px-2.5 py-0.5 text-[11px] font-semibold text-[var(--dim)]">
                        {t.ownerOnlyChip}
                      </span>
                    )}
                    {(f.cwe || f.owasp) && (
                      <span className="font-mono text-[11px] text-[var(--dim)]">
                        {[f.cwe, f.owasp].filter(Boolean).join(" · ")}
                      </span>
                    )}
                  </p>
                  <p className="evidence-text max-w-[820px] pt-1.5 text-[13px] leading-relaxed text-[var(--dim)]">
                    <span className="font-semibold text-[var(--text)]">{t.evidenceLabel}: </span>
                    {pickText(f.evidence, lang)}
                  </p>
                  <p className="evidence-text max-w-[820px] pt-1 text-[13px] leading-relaxed text-[var(--dim)]">
                    <span className="font-semibold text-[var(--text)]">{t.remediationLabel}: </span>
                    {pickText(f.remediation, lang)}
                  </p>
                </article>
              ))}
            </div>
          </div>
        ))}
      </div>
    </>
  );
}

/* Stack inventory: the at-a-glance answer to "what does this domain
   run" — every detected piece of software by layer, with version and
   evidence. Same scan data; empty layers are not shown. */
function StackInventoryPanel({ result }: { result: ScanResult }) {
  const { lang, t } = useLang();
  const inventory = useMemo(() => buildStackInventory(result, lang), [result, lang]);
  return (
    <>
      <SectionHeading
        aside={
          inventory.total > 0 ? (
            <span className="text-[13px] text-[var(--dim)]">
              {t.inventoryAside(inventory.total, inventory.versioned)}
              {inventory.unverified > 0 && (
                <span className={`font-semibold ${verdictClass("possible")}`}>
                  {t.inventoryUnverified(inventory.unverified)}
                </span>
              )}
            </span>
          ) : undefined
        }
      >
        {t.stackHeading}
      </SectionHeading>
      {inventory.total === 0 ? (
        <p className="py-4 text-[var(--dim)]">
          {t.stackEmpty}
        </p>
      ) : (
        <>
          <p className="pt-2.5 text-[13px] leading-relaxed text-[var(--dim)]">
            {t.inventoryIntro}
          </p>
          {inventory.layers.map((layer) => (
            <section key={layer.key} aria-label={t.inventoryLayerAria(layer.label)} className="pt-7">
              <h3 className="flex items-baseline gap-2.5 text-[13px] font-bold">
                {layer.label}
                <span className="font-medium text-[var(--dim)]">{layer.rows.length}</span>
              </h3>
              <ul>
                {layer.rows.map((row) => (
                  <InventoryRowItem key={`${layer.key}-${row.name}`} row={row} />
                ))}
              </ul>
            </section>
          ))}
        </>
      )}
    </>
  );
}

function InventoryRowItem({ row }: { row: InventoryRow }) {
  const { lang, t } = useLang();
  return (
    <li className="-mx-3 border-b border-[var(--border)] px-3 py-3.5 transition-colors duration-300 last:border-b-0 hover:bg-[var(--inset)] sm:-mx-4 sm:px-4">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1.5">
        <span className="min-w-0 font-semibold">{row.name}</span>
        {row.version ? (
          <span className="rounded-full bg-[var(--surface-2)] px-2.5 py-0.5 font-mono text-[12px] font-semibold">
            {row.version}
          </span>
        ) : (
          <span className="text-[12px] text-[var(--dim)]">{t.versionNotExposed}</span>
        )}
        <span
          className={`ml-auto inline-flex shrink-0 items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-semibold ${verdictClass(row.status)}`}
          style={{ background: STATUS_BG[row.status] }}
        >
          <span aria-hidden>{STATUS_SHAPE[row.status]}</span>
          {t.statusWord[row.status]}
        </span>
      </div>
      <p className="evidence-text pt-1 font-mono text-xs leading-relaxed text-[var(--dim)]">{row.evidence}</p>
      <p className="flex flex-wrap gap-x-2 pt-1 text-xs leading-relaxed text-[var(--dim)]">
        {row.version && (
          <>
            <span>{inventoryConfidenceText(row, lang)}</span>
            <span aria-hidden>·</span>
          </>
        )}
        <span className={row.status === "danger" ? `font-semibold ${verdictClass("danger")}` : row.status === "possible" ? `font-semibold ${verdictClass("possible")}` : ""}>
          {inventoryStatusText(row, lang)}
        </span>
      </p>
      {row.eol && <p className={`pt-0.5 text-xs font-medium leading-relaxed ${verdictClass("possible")}`}>{row.eol}</p>}
      {row.note && <p className="pt-0.5 text-xs leading-relaxed text-[var(--dim)]">{row.note}</p>}
    </li>
  );
}

function SurfaceSection({ result }: { result: ScanResult }) {
  const { lang, t } = useLang();
  const isHttps = result.finalUrl.startsWith("https:");
  const headers = result.securityHeaders;
  const presentCount = headers.filter((h) => h.present).length;
  return (
    <>
      <SectionHeading
        aside={
          headers.length > 0 ? (
            <span className="text-[13px] text-[var(--dim)]">
              {t.secHeadersAside(presentCount, headers.length)}
              {presentCount < headers.length ? (
                <span className={`font-semibold ${verdictClass("possible")}`}>{t.secHeadersMissing(headers.length - presentCount)}</span>
              ) : (
                <span className={`font-semibold ${verdictClass("safe")}`}>{t.secHeadersComplete}</span>
              )}
            </span>
          ) : undefined
        }
      >
        {t.surfaceHeading}
      </SectionHeading>
      <div className="pb-2">
        <DetailItem label={t.tlsLabel}>
          {!isHttps ? (
            <span className={`font-semibold ${verdictClass("danger")}`}>{t.tlsNone}</span>
          ) : result.tls ? (
            <>
              {result.tls.issuer ?? t.issuerUnreadable}
              {result.tls.protocol ? ` · ${result.tls.protocol}` : ""}
              {result.tls.validTo && (
                <>
                  {" "}· {t.expiresOn(formatDate(result.tls.validTo, lang))}
                  {result.tls.daysLeft !== null && (
                    <span className={result.tls.daysLeft < 30 ? `font-semibold ${verdictClass("possible")}` : ""}>
                      {" "}({t.daysLeft(result.tls.daysLeft)})
                    </span>
                  )}
                </>
              )}
              {result.tls.cipher && (
                <span className="block pt-0.5 font-mono text-xs text-[var(--dim)]">{result.tls.cipher}</span>
              )}
              {result.tls.san && result.tls.san.length > 0 && (
                <span className="evidence-text block pt-0.5 font-mono text-xs text-[var(--dim)]">
                  SAN: {result.tls.san.join(", ")}
                </span>
              )}
              {result.tls.daysLeft !== null && result.tls.daysLeft < 0 && (
                <span className={`block font-semibold ${verdictClass("danger")}`}>
                  {t.certExpiredAgo(-result.tls.daysLeft)}
                </span>
              )}
              {result.tls.daysLeft !== null && result.tls.daysLeft >= 0 && result.tls.daysLeft < 30 && (
                <span className={`block font-semibold ${verdictClass("possible")}`}>
                  {t.certExpiringSoon(result.tls.daysLeft)}
                </span>
              )}
              {!result.tls.authorized && (
                <span className={`block font-semibold ${verdictClass("danger")}`}>{t.chainUnverified}</span>
              )}
            </>
          ) : t.tlsUnavailable}
        </DetailItem>

        {headers.length > 0 && (
          <DetailItem label={t.secHeadersLabel(presentCount, headers.length)}>
            <span className="flex flex-col gap-1.5">
              {headers.map((h) => (
                <span key={h.name}>
                  <span
                    className={`mr-2.5 inline-block rounded-full px-3 py-1 text-[11px] font-semibold ${h.present ? "text-[var(--safe)]" : "text-[var(--warning)]"}`}
                    style={{ background: h.present ? "var(--safe-bg)" : "var(--warning-bg)" }}
                  >
                    {h.present ? t.presentChip : t.absentChip}
                  </span>
                  {HEADER_LABEL[h.name] ?? h.name}
                  {h.present && h.value && (
                    <span className="evidence-text block pt-0.5 font-mono text-xs text-[var(--dim)]">{h.value}</span>
                  )}
                </span>
              ))}
            </span>
          </DetailItem>
        )}

        {result.cdnWaf.length > 0 && (
          <DetailItem label="CDN/WAF">
            <span className="flex flex-col gap-1.5">
              {result.cdnWaf.map((c) => (
                <span key={c.name}>
                  <span className="font-semibold">{c.name}</span>
                  <span className="evidence-text block pt-0.5 font-mono text-xs text-[var(--dim)]">{pickText(c.evidence, lang)}</span>
                </span>
              ))}
              <span className="text-[var(--dim)]">{t.cdnOriginNote}</span>
            </span>
          </DetailItem>
        )}

        <DetailItem label={t.dnsEmailLabel}>
          {result.dns === null ? t.dnsUnreadable : (
            <span className="flex flex-col gap-1.5">
              <span className="evidence-text font-mono text-xs">
                {result.dns.host}
                {result.dns.a.length > 0 && <> · A {result.dns.a.join(", ")}</>}
                {result.dns.aaaa.length > 0 && <> · AAAA {result.dns.aaaa.join(", ")}</>}
                {result.dns.cname.length > 0 && <> · CNAME {result.dns.cname.join(", ")}</>}
              </span>
              <span>
                MX{" "}
                {result.dns.mx.length > 0
                  ? result.dns.mx.map((m) => `${m.priority} ${m.exchange}`).join(", ")
                  : <span className="text-[var(--dim)]">{t.mxNone(result.dns.domain)}</span>}
              </span>
              <span>
                SPF{" "}
                {result.dns.spf ? (
                  <>
                    <span className="font-semibold">{result.dns.spfAll ?? "?"}all</span>
                    <span className="evidence-text block pt-0.5 font-mono text-xs text-[var(--dim)]">{result.dns.spf}</span>
                  </>
                ) : (
                  <span className={`font-medium ${verdictClass("possible")}`}>{t.spfNone}</span>
                )}
              </span>
              <span>
                DMARC{" "}
                {result.dns.dmarc ? (
                  <>
                    {t.dmarcPolicyWord} <span className="font-semibold">p={result.dns.dmarcPolicy ?? "?"}</span>
                    {result.dns.dmarcPct !== null && <> · pct={result.dns.dmarcPct}</>}
                    {result.dns.dmarcPolicy === "none" && (
                      <span className={`font-medium ${verdictClass("possible")}`}>{t.dmarcNoneMode}</span>
                    )}
                    <span className="evidence-text block pt-0.5 font-mono text-xs text-[var(--dim)]">{result.dns.dmarc}</span>
                  </>
                ) : (
                  <span className={`font-medium ${verdictClass("possible")}`}>{t.dmarcNone(result.dns.domain)}</span>
                )}
              </span>
              <span>
                CAA{" "}
                {result.dns.caa.length > 0 ? (
                  <span className="evidence-text font-mono text-xs">{result.dns.caa.join("; ")}</span>
                ) : (
                  <span className="text-[var(--dim)]">{t.caaNone}</span>
                )}
              </span>
              <span>
                DNSSEC{" "}
                {result.dns.dnssec === null ? (
                  <span className="text-[var(--dim)]">{t.dnssecUnreadable}</span>
                ) : result.dns.dnssec ? (
                  <span className={`font-semibold ${verdictClass("safe")}`}>{t.dnssecActive}</span>
                ) : (
                  <span className={`font-medium ${verdictClass("possible")}`}>{t.dnssecInactive}</span>
                )}
                {pickText(result.dns.dnssecNote, lang) && (
                  <span className="block pt-0.5 text-xs text-[var(--dim)]">{pickText(result.dns.dnssecNote, lang)}</span>
                )}
              </span>
              <span className="text-xs text-[var(--dim)]">
                {t.txtRecords(result.dns.txtCount, result.dns.domain)}
              </span>
            </span>
          )}
        </DetailItem>

        <DetailItem label={t.cookieLabel}>
          {result.cookies.length === 0 ? t.cookieNone : (
            <span className="flex flex-col gap-1.5">
              {result.cookies.map((c) => (
                <span key={c.name}>
                  <span className="font-mono font-semibold">{c.name}</span>
                  <span className="text-[var(--dim)]">
                    {" "}· Secure {c.secure ? "✓" : "—"} · HttpOnly {c.httpOnly ? "✓" : "—"} · SameSite {c.sameSite ?? "—"}
                  </span>
                  {isHttps && !c.secure && (
                    <span className={`font-medium ${verdictClass("possible")}`}>{t.cookieNoSecure}</span>
                  )}
                </span>
              ))}
              <span className="text-xs text-[var(--dim)]">{t.cookieNote}</span>
            </span>
          )}
        </DetailItem>

        <DetailItem label={t.corsLabel}>
          {result.cors === null ? t.corsNotChecked : result.cors.problem ? (
            <span className={`font-semibold ${verdictClass("danger")}`}>{pickText(result.cors.note, lang)}</span>
          ) : (
            <span className={result.cors.checked ? "" : "text-[var(--dim)]"}>{pickText(result.cors.note, lang)}</span>
          )}
        </DetailItem>

        <DetailItem label={t.mixedLabel}>
          {result.mixedContent === null
            ? result.partialReport
              ? t.mixedPartial
              : t.notRecordedReport
            : result.mixedContent.count === 0 ? (
                <span className={`font-semibold ${verdictClass("safe")}`}>{t.mixedNone}</span>
              ) : (
                <span className="flex flex-col gap-1">
                  <span className={`font-semibold ${verdictClass("danger")}`}>
                    {t.mixedCount(result.mixedContent.count)}
                  </span>
                  {result.mixedContent.examples.map((ex) => (
                    <span key={ex} className="evidence-text font-mono text-xs text-[var(--dim)]">{ex}</span>
                  ))}
                </span>
              )}
        </DetailItem>

        <DetailItem label={t.securityTxtLabel}>
          {result.securityTxt === null ? t.notRecordedReport : result.securityTxt.present ? (
            <>
              <span className={`font-semibold ${verdictClass("safe")}`}>{t.presentCapital}</span>
              {result.securityTxt.contact && (
                <> · {t.contactWord} <span className="evidence-text font-mono">{result.securityTxt.contact}</span></>
              )}
              {result.securityTxt.expires && <> · {t.expiresWord} {result.securityTxt.expires}</>}
              {result.securityTxt.url && (
                <span className="evidence-text block pt-0.5 font-mono text-xs text-[var(--dim)]">{result.securityTxt.url}</span>
              )}
            </>
          ) : (
            <span className={`font-medium ${verdictClass("possible")}`}>
              {t.securityTxtNotFound}
            </span>
          )}
        </DetailItem>

        <DetailItem label={t.sitemapLabel}>
          {result.sitemap === null ? t.notRecordedReport : result.sitemap.present ? (
            <>
              <span className="evidence-text font-mono text-xs">{result.sitemap.url}</span>
              <span className="block pt-0.5">
                {result.sitemap.pagesChecked.length > 0
                  ? t.sitemapPages(result.sitemap.pagesChecked.length, result.sitemap.pagesChecked.join(", "))
                  : t.sitemapNoPages}
              </span>
            </>
          ) : t.sitemapNotFound}
        </DetailItem>

        <DetailItem label={t.redirectLabel}>
          {result.redirectChain.length <= 1 ? t.noRedirect : (
            <span className="flex flex-col gap-1 font-mono text-xs">
              {result.redirectChain.map((hop, i) => (
                <span key={`${hop.url}-${i}`} className="evidence-text">{hop.status} · {hop.url}</span>
              ))}
            </span>
          )}
        </DetailItem>

        <DetailItem label={t.renderLabel}>
          {result.render?.rendered ? (
            <>
              {t.renderRead(result.render.requests, result.render.blockedRequests, result.render.runtimeAssets)}
              <span className="block pt-0.5 text-xs text-[var(--dim)]">{t.renderNote}</span>
            </>
          ) : (
            t.renderFallback(pickText(result.render?.note, lang) || null)
          )}
        </DetailItem>

        <DetailItem label={t.bundleLabel}>
          {result.bundleAnalysis === null ? (
            result.partialReport ? t.bundlePartial : t.notRecordedReport
          ) : result.bundleAnalysis.bundlesChecked === 0 && result.bundleAnalysis.inlineChecked === 0 ? (
            t.bundleNone
          ) : (
            <>
              {t.bundleRead(
                result.bundleAnalysis.bundlesChecked,
                result.bundleAnalysis.inlineChecked,
                result.bundleAnalysis.sourceMapsChecked,
              )}
              <span className="block pt-0.5 text-xs text-[var(--dim)]">{t.bundleNote}</span>
            </>
          )}
        </DetailItem>

        <DetailItem label={t.thirdPartyLabel}>
          {result.thirdPartyScripts.length === 0 ? t.noneDetected : (
            <span className="flex flex-col gap-1.5">
              <span className="text-[var(--dim)]">
                {t.thirdPartyTotal(
                  result.thirdPartyScripts.reduce((n, s) => n + s.count, 0),
                  result.thirdPartyScripts.length,
                  result.thirdPartyScripts.reduce((n, s) => n + s.sriCount, 0),
                  result.thirdPartyScripts.reduce((n, s) => n + s.count, 0),
                )}
              </span>
              {result.thirdPartyScripts.map((s) => (
                <span key={s.host}>
                  <span className="font-mono font-semibold">{s.host}</span> · {t.scriptsCount(s.count)} · SRI {s.sriCount}/{s.count}
                  {s.sriCount < s.count && (
                    <span className={`font-medium ${verdictClass("possible")}`}>{t.sriMissing}</span>
                  )}
                </span>
              ))}
            </span>
          )}
        </DetailItem>
      </div>
    </>
  );
}

// API & public file surface: robots/manifest/service worker/favicon
// hash/source maps + API references the site itself points to. Endpoints
// are never called from this panel.
function PublicSurfaceSection({ result }: { result: ScanResult }) {
  const { lang, t } = useLang();
  const surface = result.publicSurface;
  if (!surface) return null;
  return (
    <>
      <SectionHeading>{t.publicSurfaceHeading}</SectionHeading>
      <p className="pt-1 text-[13px] leading-relaxed text-[var(--dim)]">{t.publicSurfaceIntro}</p>
      <div className="pb-2">
        <DetailItem label={t.robotsLabel}>
          {surface.robots?.present
            ? t.robotsPresent(surface.robots.sitemaps.length, surface.robots.disallowCount, surface.robots.allowCount)
            : t.robotsAbsent}
          {surface.robots?.crawlDelay && (
            <span className="block pt-0.5 text-xs text-[var(--dim)]">Crawl-delay: {surface.robots.crawlDelay}</span>
          )}
        </DetailItem>
        <DetailItem label={t.manifestLabel}>
          {surface.manifest?.present
            ? t.manifestPresent(surface.manifest.name ?? surface.manifest.shortName ?? "—", surface.manifest.iconCount)
            : t.manifestAbsent}
          {surface.manifest?.present && surface.manifest.display && (
            <span className="block pt-0.5 text-xs text-[var(--dim)]">display: {surface.manifest.display}</span>
          )}
        </DetailItem>
        <DetailItem label={t.serviceWorkerLabel}>
          {surface.serviceWorker?.present ? (
            <>
              {t.serviceWorkerPresent}
              <span className="evidence-text block pt-0.5 font-mono text-xs text-[var(--dim)]">{surface.serviceWorker.url}</span>
            </>
          ) : t.serviceWorkerAbsent}
        </DetailItem>
        {surface.faviconHash && (
          <DetailItem label={t.faviconHashLabel}>
            <span className="evidence-text font-mono text-xs">
              sha256:{surface.faviconHash.hash.slice(0, 32)}… · {surface.faviconHash.bytes} B · {surface.faviconHash.contentType}
            </span>
          </DetailItem>
        )}
        <DetailItem label={t.sourceMapsLabel}>
          {t.sourceMapsValue(surface.sourceMaps.count)}
          {surface.sourceMaps.examples.map((ex) => (
            <span key={ex} className="evidence-text block pt-0.5 font-mono text-xs text-[var(--dim)]">{ex}</span>
          ))}
        </DetailItem>
        <DetailItem label={t.apiRefsLabel}>
          {surface.apiReferences.length === 0 ? t.apiRefsNone : (
            <span className="flex flex-col gap-1.5">
              {surface.apiReferences.map((ref) => (
                <span key={`${ref.kind}-${ref.method ?? ""}-${ref.url}`} className="evidence-text font-mono text-xs">
                  <span className="font-semibold">{ref.kind.toUpperCase()}{ref.method ? ` ${ref.method}` : ""}</span>
                  {" "}{ref.url}
                  <span className="text-[var(--dim)]"> · {pickText(ref.source, lang)}</span>
                </span>
              ))}
              <span className="text-xs text-[var(--dim)]">{t.apiRefsNote}</span>
            </span>
          )}
        </DetailItem>
      </div>
    </>
  );
}

// Subdomain surface from the CT log: names only from public
// certificates ever issued (crt.sh), light checks on the top 20 at
// most. No subdomain CVE is claimed here; a full scan per subdomain
// is what proves one.
function SubdomainSection({
  result,
  onScanSubdomain,
}: {
  result: ScanResult;
  onScanSubdomain: (name: string) => void;
}) {
  const { lang, t } = useLang();
  const subs = result.subdomains;
  return (
    <>
      <SectionHeading
        aside={
          subs && !subs.error ? (
            <span className="text-[13px] text-[var(--dim)]">
              {t.subdomainsAside(subs.totalFound, subs.checkedCount, subs.fromCache)}
            </span>
          ) : undefined
        }
      >
        {t.subdomainsHeading}
      </SectionHeading>
      <div className="pb-2">
        {subs === null ? (
          <p className="border-t border-[var(--border)] py-3.5 text-sm text-[var(--dim)]">
            {t.subdomainsNotRecorded}
          </p>
        ) : subs.error ? (
          <p className="border-t border-[var(--border)] py-3.5 text-sm">
            <span className={`font-medium ${verdictClass("possible")}`}>{t.ctUnreadable}</span>{" "}
            <span className="text-[var(--dim)]">{pickText(subs.error, lang)}</span>
          </p>
        ) : subs.entries.length === 0 ? (
          <p className="border-t border-[var(--border)] py-3.5 text-sm text-[var(--dim)]">
            {t.subdomainsNone(subs.domain, subs.totalFound)}
          </p>
        ) : (
          <>
            <p className="pt-1 text-[13px] leading-relaxed text-[var(--dim)]">
              {t.subdomainsIntro(subs.domain, subs.checkedCount)}
            </p>
            <div>
              {subs.entries.map((entry) => (
                <div
                  key={entry.name}
                  className="flex flex-wrap items-baseline gap-x-4 gap-y-1.5 border-t border-[var(--border)] py-3.5"
                >
                  <span className="evidence-text min-w-0 font-mono text-sm font-semibold">{entry.name}</span>
                  {entry.interesting && (
                    <span className="rounded-full px-3 py-1 text-[11px] font-semibold text-[var(--warning)]" style={{ background: "var(--warning-bg)" }}>
                      {t.interestingBadge}
                    </span>
                  )}
                  {entry.checked ? (
                    entry.status === null ? (
                      <span
                        className="rounded-full px-3 py-1 text-[11px] font-semibold text-[var(--dim)]"
                        style={{ background: "var(--unknown-bg)" }}
                      >
                        {t.notConnected}
                      </span>
                    ) : (
                      <span
                        className={`rounded-full px-3 py-1 text-[11px] font-semibold ${
                          entry.status < 400
                            ? "text-[var(--safe)]"
                            : entry.status === 403 || entry.status === 401
                              ? "text-[var(--warning)]"
                              : "text-[var(--dim)]"
                        }`}
                        style={{
                          background:
                            entry.status < 400
                              ? "var(--safe-bg)"
                              : entry.status === 403 || entry.status === 401
                                ? "var(--warning-bg)"
                                : "var(--unknown-bg)",
                        }}
                      >
                        HTTP {entry.status}
                      </span>
                    )
                  ) : (
                    <span
                      className="rounded-full px-3 py-1 text-[11px] font-semibold text-[var(--dim)]"
                      style={{ background: "var(--unknown-bg)" }}
                    >
                      {t.ctRecorded}
                    </span>
                  )}
                  <span className="min-w-0 flex-1 text-sm text-[var(--dim)]">
                    {entry.title && <span className="text-[var(--text)]">{entry.title}</span>}
                    {entry.stack.length > 0 && (
                      <span className="block pt-0.5">{entry.stack.join(" · ")}</span>
                    )}
                    {(entry.server || entry.cdnWaf.length > 0) && (
                      <span className="evidence-text block pt-0.5 font-mono text-xs">
                        {[entry.server, ...entry.cdnWaf].filter(Boolean).join(" · ")}
                      </span>
                    )}
                    {entry.interestReasons && entry.interestReasons.length > 0 && (
                      <span className="block pt-0.5 text-xs">{entry.interestReasons.map((r) => pickText(r, lang)).join(" · ")}</span>
                    )}
                    {pickText(entry.note, lang) && <span className="block pt-0.5 text-xs">{pickText(entry.note, lang)}</span>}
                  </span>
                  <button
                    type="button"
                    onClick={() => onScanSubdomain(entry.name)}
                    aria-label={t.scanFullAria(entry.name)}
                    className="shrink-0 rounded-full bg-[var(--surface-2)] px-4 py-2 text-[13px] font-semibold transition-transform duration-300 hover:-translate-y-0.5"
                  >
                    {t.scanFull}
                  </button>
                </div>
              ))}
            </div>
            {subs.totalFound > subs.entries.length && (
              <p className="pt-3 text-[13px] text-[var(--dim)]">
                {t.showingSubdomains(subs.entries.length, subs.totalFound)}
              </p>
            )}
          </>
        )}
      </div>
    </>
  );
}
