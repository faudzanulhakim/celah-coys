import { useEffect, useMemo, useState, type CSSProperties, type FormEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { SafeAreaTopScrim } from "@hatch/space-sdk/client";
import { actionFields } from "@hatch/space-sdk/fields" with { type: "macro" };
import type { Actions } from "../../server/src/actions";
import { api, type ApiResponse } from "./api";

const FIELDS = actionFields<typeof Actions>();

type ScanResult = NonNullable<ApiResponse<typeof api, "scanFinish">["result"]>;
type Finding = ScanResult["findings"][number];
type Component = ScanResult["components"][number];
type HistoryRow = ApiResponse<typeof api, "listScans">["scans"][number];
type Verdict = ScanResult["verdict"];

const STAGES = [
  "Mengambil halaman utama dan header",
  "Memeriksa bukti versi aset yang terekspos",
  "Mencocokkan CVE dari OSV, CISA KEV, dan FIRST EPSS",
];
const EXAMPLES = ["getbootstrap.com/docs/3.4/", "wordpress.org", "example.com"];
const KIND_LABEL: Record<Component["kind"], string> = {
  server: "Server", runtime: "Runtime", cms: "CMS", plugin: "Plugin",
  theme: "Theme", library: "Library JS", script: "Script pihak ketiga", framework: "Framework",
  build: "Build tool",
};
const KIND_RANK: Record<Component["kind"], number> = {
  framework: 0, cms: 1, plugin: 2, theme: 3, library: 4, build: 5, runtime: 6, server: 7, script: 8,
};
const HEADER_LABEL: Record<string, string> = {
  "strict-transport-security": "HSTS",
  "content-security-policy": "Content-Security-Policy",
  "x-content-type-options": "X-Content-Type-Options",
  "x-frame-options": "X-Frame-Options",
  "referrer-policy": "Referrer-Policy",
  "permissions-policy": "Permissions-Policy",
};

function verdictWord(v: Verdict): string {
  return v === "bahaya" ? "Bahaya" : v === "kemungkinan" ? "Kemungkinan" : v === "belum" ? "Belum terverifikasi" : "Aman";
}
function threatLevel(v: Verdict): number {
  return v === "bahaya" ? 4 : v === "kemungkinan" ? 3 : v === "belum" ? 2 : 1;
}
function formatTime(iso: string): string {
  return new Intl.DateTimeFormat("id-ID", {
    day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit",
  }).format(new Date(iso));
}
function formatDate(iso: string): string {
  return new Intl.DateTimeFormat("id-ID", { day: "numeric", month: "short", year: "numeric" }).format(new Date(iso));
}
function formatDuration(ms: number | null): string {
  if (ms === null) return "tidak tercatat";
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1).replace(".", ",")} detik`;
}

type ComponentStatus = "bahaya" | "kemungkinan" | "belum" | "aman";
function componentStatus(c: Component, findings: Finding[]): ComponentStatus {
  const mine = findings.filter((f) => f.component === c.name);
  if (mine.some((f) => f.confidence === "terkonfirmasi")) return "bahaya";
  if (mine.length > 0) return "kemungkinan";
  return c.checkedCve ? "aman" : "belum";
}
const STATUS_WORD: Record<ComponentStatus, string> = {
  bahaya: "Bahaya", kemungkinan: "Kemungkinan", belum: "Belum terverifikasi", aman: "Tidak terdampak",
};
const STATUS_SHAPE: Record<ComponentStatus, string> = {
  bahaya: "▲", kemungkinan: "◆", belum: "○", aman: "✓",
};
const STATUS_RANK: Record<ComponentStatus, number> = { bahaya: 0, kemungkinan: 1, belum: 2, aman: 3 };
const STATUS_COLOR: Record<ComponentStatus, string> = {
  bahaya: "var(--danger)", kemungkinan: "var(--warning)", belum: "var(--dim)", aman: "var(--safe)",
};
const STATUS_BG: Record<ComponentStatus, string> = {
  bahaya: "var(--danger-bg)", kemungkinan: "var(--warning-bg)", belum: "var(--unknown-bg)", aman: "var(--safe-bg)",
};
const PANE_STATUS: Record<Verdict, string> = {
  bahaya: "#ff4a33", kemungkinan: "#f5a623", belum: "#9aa4ad", aman: "#2fbf8f",
};

/* Geometri fraktur: cabang diturunkan dari data nyata. */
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
/* Titik fraktur yang sama, digambar sebagai kurva organik halus
   (Catmull-Rom → Bézier) agar retakan mengalir, bukan patah kaku. */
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
function buildBranches(result: ScanResult | null, scanning: boolean, stage: number): Branch[] {
  if (scanning) {
    return Array.from({ length: 3 + stage * 3 }, (_, i) => {
      const angle = (i / (3 + stage * 3)) * Math.PI * 2 + 0.4;
      const { points, end } = jaggedPath(angle, 150 + stage * 110 + hashSeed(`scan${i}`) * 90, i * 13);
      return { points, end, width: 2, color: "rgba(242,243,240,0.75)", label: null, sub: null, findingIndex: null, kev: false };
    });
  }
  if (!result) return [];
  if (result.findings.length > 0) {
    const n = result.findings.length;
    return result.findings.map((f, i) => {
      const t = n === 1 ? 0.5 : i / (n - 1);
      const angle = ((150 - t * 225) * Math.PI) / 180 + (hashSeed(f.cveId) - 0.5) * 0.18;
      const length = 160 + (f.cvss ?? 4) * 40;
      const { points, end } = jaggedPath(angle, length, Math.round(hashSeed(f.cveId) * 997));
      return {
        points, end,
        width: 1.6 + (f.epss ?? 0.08) * 5.2,
        color: f.kev ? "#ff3524" : f.confidence === "terkonfirmasi" ? "#ff7a4d" : "#f5a623",
        label: f.cveId,
        sub: `${f.component} ${f.version}${f.kev ? " · KEV" : ""}`,
        findingIndex: i,
        kev: f.kev,
      };
    });
  }
  const unverified = result.components.filter((c) => componentStatus(c, result.findings) === "belum");
  return unverified.slice(0, 9).map((c, i, arr) => {
    const t = arr.length === 1 ? 0.5 : i / (arr.length - 1);
    const angle = ((160 - t * 220) * Math.PI) / 180;
    const { points, end } = jaggedPath(angle, 150 + hashSeed(c.name) * 130, i * 31);
    return {
      points, end, width: 1.4, color: "rgba(154,164,173,0.8)",
      label: c.name, sub: c.version ? `v${c.version} · belum tercocokkan` : "belum tercocokkan",
      findingIndex: null, kev: false,
    };
  });
}

function useClock(): string {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const t = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(t);
  }, []);
  return new Intl.DateTimeFormat("id-ID", { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(now);
}

export function App() {
  const queryClient = useQueryClient();
  const [target, setTarget] = useState("");
  const [inputError, setInputError] = useState("");
  const [stage, setStage] = useState(0);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [scanTarget, setScanTarget] = useState("");
  const clock = useClock();
  const history = useQuery({ queryKey: ["scans"], queryFn: () => api.listScans({ limit: 15 }) });

  const scan = useMutation({
    mutationFn: async (value: string): Promise<ScanResult> => {
      setStage(1);
      const start = await api.scanStart({ target: value });
      if (!start.ok || start.scanId === null) throw new Error(start.error ?? "Scan gagal dimulai.");
      setStage(2);
      const assets = await api.scanAssets({ scanId: start.scanId });
      if (!assets.ok) throw new Error(assets.error ?? "Pemeriksaan aset gagal.");
      setStage(3);
      const finish = await api.scanFinish({ scanId: start.scanId });
      if (!finish.ok || !finish.result) throw new Error(finish.error ?? "Pencocokan CVE gagal.");
      return finish.result;
    },
    onSuccess: (data) => {
      setResult(data);
      setInputError("");
      void queryClient.invalidateQueries({ queryKey: ["scans"] });
    },
    onError: (error) => setInputError(error instanceof Error ? error.message : "Scan gagal. Coba lagi."),
    onSettled: () => setStage(0),
  });

  const openHistory = useMutation({
    mutationFn: async (scanId: number) => {
      const data = await api.getScan({ scanId });
      if (!data.result) throw new Error("Laporan itu sudah tidak ada.");
      return data.result;
    },
    onSuccess: (data) => {
      setResult(data);
      setInputError("");
      window.scrollTo({ top: 0, behavior: "smooth" });
    },
    onError: (error) => setInputError(error instanceof Error ? error.message : "Laporan gagal dibuka."),
  });

  const removeHistory = useMutation({
    mutationFn: async (scanId: number) => api.deleteScan({ scanId }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["scans"] }),
    onError: () => setInputError("Riwayat gagal dihapus."),
  });

  function runScan(value: string) {
    const v = value.trim();
    if (!v) {
      setInputError("Isi domain atau URL dulu, misalnya example.com.");
      return;
    }
    setInputError("");
    setScanTarget(v);
    scan.mutate(v);
  }
  function onSubmit(event: FormEvent) {
    event.preventDefault();
    runScan(target);
  }

  const scanning = stage > 0;
  const statusWord = scanning ? "MEMINDAI" : result ? verdictWord(result.verdict).toUpperCase() : "SIAGA";
  const statusColor = scanning ? "#f5a623" : result ? PANE_STATUS[result.verdict] : "#2fbf8f";

  return (
    <div className="min-h-screen bg-[var(--ground)] text-[var(--text)]">
      <SafeAreaTopScrim backgroundColor="var(--ground)" />
      <div className="mx-auto max-w-[1560px] px-3 pb-12 pt-4 sm:px-6 sm:pt-6">
        {/* Kepala halaman yang bernapas */}
        <header className="flex flex-wrap items-end justify-between gap-x-8 gap-y-3 px-1 pb-6 pt-1 sm:px-2">
          <div className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
            <h1 className="font-display text-[38px] font-bold leading-none sm:text-[46px]">
              CELAH<span className="text-[var(--accent)]">.</span>
            </h1>
            <p className="max-w-[320px] text-[14px] leading-snug text-[var(--dim)]">
              Temukan celah CVE di domain publikmu, lengkap dengan buktinya.
            </p>
          </div>
          <div className="flex items-center gap-4 text-[13px]">
            <span className="hidden text-[var(--dim)] lg:inline">OSV · CISA KEV · FIRST EPSS</span>
            <span className="font-mono tabular-nums text-[var(--dim)]" aria-label="Jam pantau">{clock}</span>
            <span
              role="status"
              aria-label={`Status: ${statusWord}`}
              className="inline-flex items-center gap-2 rounded-full bg-[var(--surface)] px-3.5 py-1.5 font-semibold shadow-[var(--shadow-soft)] transition-colors duration-500"
              style={{ color: statusColor === "#9aa4ad" ? "var(--dim)" : statusColor }}
            >
              <span aria-hidden className={`h-2 w-2 rounded-full ${scanning || result?.verdict === "bahaya" ? "alarm-pulse" : ""}`} style={{ background: statusColor }} />
              {statusWord}
            </span>
          </div>
        </header>

        <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_400px]">
          <GlassPane
            result={result}
            scanning={scanning}
            stage={stage}
            scanTarget={scanTarget}
            target={target}
            setTarget={setTarget}
            onSubmit={onSubmit}
            runScan={runScan}
            inputError={inputError}
          />
          <aside className="min-w-0">
            {result && !scanning && <VerdictRail result={result} />}
            <HistoryRail
              history={history}
              onOpen={(id) => openHistory.mutate(id)}
              onDelete={(id) => removeHistory.mutate(id)}
            />
          </aside>
        </div>

        {result && !scanning && <Ledger result={result} />}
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
}) {
  const { result, scanning, stage } = props;
  const branches = useMemo(
    () => buildBranches(result, scanning, stage),
    [result, scanning, stage],
  );
  const verdict = result?.verdict;
  const impactColor = scanning ? "#f5a623" : verdict ? PANE_STATUS[verdict] : "rgba(242,243,240,0.55)";
  const ringCount = scanning ? stage + 1 : verdict ? threatLevel(verdict) + 1 : 2;

  function jumpToFinding(i: number) {
    document.getElementById(`temuan-${i}`)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  const paneGlow = scanning
    ? "rgba(245,166,35,0.14)"
    : verdict === "bahaya"
      ? "rgba(255,53,36,0.16)"
      : verdict === "kemungkinan"
        ? "rgba(245,166,35,0.13)"
        : verdict === "aman"
          ? "rgba(47,191,143,0.12)"
          : "rgba(255,255,255,0.07)";

  return (
    <section
      className="glass-pane h-[620px] sm:h-[660px] xl:h-[calc(100vh-168px)] xl:min-h-[660px]"
      style={{ "--pane-glow": paneGlow } as CSSProperties}
      aria-label="Bidang permukaan publik target"
    >
      {/* Fraktur yang mengalir */}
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
        <circle cx={IMPACT.x} cy={IMPACT.y} r={6.5} fill={impactColor} className={verdict === "bahaya" || scanning ? "alarm-pulse" : undefined} />
      </svg>

      {scanning && (
        <div aria-hidden className="scan-sweep pointer-events-none absolute inset-y-0 left-0 w-36 bg-gradient-to-r from-transparent via-white/[0.09] to-transparent" />
      )}

      {/* Label cabang melayang di ujung retakan */}
      {branches.map((b, i) =>
        b.label ? (
          <button
            key={`label-${i}`}
            type="button"
            disabled={b.findingIndex === null}
            onClick={() => b.findingIndex !== null && jumpToFinding(b.findingIndex)}
            aria-label={b.findingIndex !== null ? `Lihat detail ${b.label}` : b.label}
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

      {/* Lapisan yang diperiksa, melayang halus di kaca */}
      {!result && !scanning && (
        <div aria-hidden className="pointer-events-none absolute inset-0 z-10 hidden sm:block">
          {[
            ["Server & runtime", "header, bukan vonis", "left-10 top-[47%]"],
            ["CMS, plugin, theme", "path aset + readme", "left-10 top-[63%]"],
            ["Library JS", "banner berkas → OSV", "right-10 top-[47%] text-right"],
            ["Script pihak ketiga", "host + SRI", "right-10 top-[63%] text-right"],
          ].map(([name, note, pos]) => (
            <span key={name} className={`absolute ${pos}`}>
              <span className="block text-[13px] font-medium text-white/60">{name}</span>
              <span className="block text-[12px] text-[var(--pane-dim)]/75">{note}</span>
            </span>
          ))}
        </div>
      )}

      {/* Kepala bidang: vonis / keadaan */}
      <div className="absolute left-6 top-6 z-20 max-w-[78%] sm:left-10 sm:top-10">
        {scanning ? (
          <>
            <p className="text-[13px] font-medium text-[var(--pane-dim)]">Target terkunci</p>
            <p className="evidence-text pt-1 font-mono text-lg font-semibold sm:text-xl">{props.scanTarget}</p>
            <p className="font-display pt-4 text-[44px] font-bold leading-none sm:text-[60px]">Memindai<span className="text-[#f5a623]">…</span></p>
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
              style={{ color: PANE_STATUS[result.verdict], textShadow: `0 0 44px ${PANE_STATUS[result.verdict]}55` }}
            >
              {verdictWord(result.verdict)}
            </p>
            <p className="pt-3 text-[13px] text-[var(--pane-dim)]">
              Tingkat ancaman {threatLevel(result.verdict)}/4 · {formatTime(result.scannedAt)}
            </p>
          </>
        ) : (
          <>
            <p className="text-[13px] font-medium text-[var(--pane-dim)]">Permukaan publik targetmu</p>
            <p className="font-display pt-4 text-[38px] font-bold leading-[1.04] sm:text-[62px]">
              Kaca masih<br />utuh<span className="text-[var(--accent)]">.</span>
            </p>
            <p className="max-w-[280px] pt-4 text-[14px] leading-relaxed text-[var(--pane-dim)] sm:max-w-[350px] sm:text-[15px]">
              Masukkan satu domain di bawah. Retakan yang muncul adalah CVE
              nyata — panjangnya CVSS, tebalnya EPSS, merahnya KEV.
            </p>
          </>
        )}
      </div>

      {/* Skala ancaman */}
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
        <p className="pt-2 text-right text-[11px] text-[var(--pane-dim)]">ancaman</p>
      </div>

      {/* Tahap scan di bidang */}
      {scanning && (
        <ol className="absolute bottom-60 left-6 z-20 space-y-2 sm:bottom-48 sm:left-10" aria-label={`Tahap ${stage} dari 3`}>
          {STAGES.map((label, i) => {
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

      {/* Form melayang di dasar kaca */}
      <div className="absolute inset-x-4 bottom-4 z-20 rounded-[24px] bg-black/35 px-5 pb-4 pt-4 shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_18px_36px_-16px_rgba(0,0,0,0.6)] backdrop-blur-xl sm:inset-x-6 sm:bottom-6 sm:px-6">
        <form onSubmit={props.onSubmit}>
          <label htmlFor="celah-target" className="text-[13px] font-medium text-[var(--pane-dim)]">
            Domain atau URL publik
          </label>
          <div className="mt-2.5 flex gap-2.5">
            <input
              {...FIELDS.scanStart.target}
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
              {scanning ? "Memindai…" : "Scan"}
            </button>
          </div>
        </form>
        {props.inputError && (
          <p role="alert" className="rise-in mt-3 rounded-2xl bg-[#3a1d18]/85 px-4 py-3 text-sm leading-relaxed text-[#ffb4a2] ring-1 ring-[#ff7a6e]/30">
            {props.inputError}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-1.5 pt-3" role="group" aria-label="Target contoh">
          <span className="pr-1 text-[12px] text-[var(--pane-dim)]">Coba:</span>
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

function VerdictRail({ result }: { result: ScanResult }) {
  const [copied, setCopied] = useState(false);
  const confirmed = result.findings.filter((f) => f.confidence === "terkonfirmasi").length;
  const possible = result.findings.length - confirmed;
  const kevCount = result.findings.filter((f) => f.kev).length;
  const counts: Record<ComponentStatus, number> = { bahaya: 0, kemungkinan: 0, belum: 0, aman: 0 };
  for (const c of result.components) counts[componentStatus(c, result.findings)] += 1;

  const summary =
    result.verdict === "belum"
      ? "Tidak ada CVE cocok dari yang berhasil diperiksa, tetapi ada komponen yang belum bisa dicocokkan ke data CVE, jadi belum bisa dinyatakan aman."
      : result.findings.length === 0
        ? "Tidak ada CVE yang cocok dengan komponen berversi yang berhasil diperiksa."
        : `${confirmed} CVE terkonfirmasi, ${possible} kemungkinan terdampak${kevCount ? `, ${kevCount} di antaranya dieksploitasi aktif` : ""}.`;

  async function copySummary() {
    const lines = [
      `CELAH — ${result.target}: ${verdictWord(result.verdict)}`,
      summary,
      ...result.findings.map(
        (f) =>
          `- [${f.confidence}] ${f.component} ${f.version} · ${f.cveId}${f.cvss !== null ? ` · CVSS ${f.cvss.toFixed(1)}` : ""}${f.kev ? " · KEV" : ""}${f.fixedVersion ? ` · perbaiki ke ${f.fixedVersion}+` : ""}`,
      ),
      `Di-scan ${formatTime(result.scannedAt)} · ${result.finalUrl}`,
    ];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }
  function downloadJson() {
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `celah-${result.target}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const metrics: { label: string; value: number; cls: string }[] = [
    { label: "Bahaya", value: counts.bahaya, cls: counts.bahaya ? "verdict-bahaya" : "" },
    { label: "Kemungkinan", value: counts.kemungkinan, cls: counts.kemungkinan ? "verdict-kemungkinan" : "" },
    { label: "Belum terverifikasi", value: counts.belum, cls: "" },
    { label: "Tidak terdampak", value: counts.aman, cls: "" },
    { label: "CVE terkonfirmasi", value: confirmed, cls: confirmed ? "verdict-bahaya" : "" },
    { label: "KEV aktif", value: kevCount, cls: kevCount ? "verdict-bahaya" : "" },
  ];
  const meta: [string, string][] = [
    ["URL final", result.finalUrl],
    ["Status HTTP", String(result.httpStatus)],
    ["Waktu scan", formatTime(result.scannedAt)],
    ["Durasi", formatDuration(result.durationMs)],
    ["Server", result.serverHeader ?? "tidak diumumkan"],
    ["Aset dirujuk", result.assetCount ? `${result.assetCount} aset` : "tidak tercatat"],
    ["Bukti aset diperiksa", result.assetChecksCount ? `${result.assetChecksCount} berkas` : "tidak ada"],
    ["Komponen terdeteksi", (() => {
      const fw = result.components.filter((c) => c.kind === "framework").length;
      const lib = result.components.filter((c) => c.kind === "library").length;
      const parts = [`${result.components.length} komponen`];
      if (fw) parts.push(`${fw} framework`);
      if (lib) parts.push(`${lib} library`);
      return parts.join(" · ");
    })()],
  ];

  return (
    <section className="soft-surface rise-in px-6 py-6" aria-label={`Ringkasan ${result.target}`}>
      <RailHeading aside={<span className="text-[12px] text-[var(--dim)]">laporan insiden</span>}>
        Vonis
      </RailHeading>
      <p className="pt-3 text-[15px] leading-relaxed">{summary}</p>
      {kevCount > 0 && (
        <p role="alert" className="mt-4 rounded-2xl bg-[var(--danger-bg)] px-4.5 py-3.5 text-[14px] leading-relaxed ring-1 ring-[var(--danger)]/25">
          <span className="font-bold verdict-bahaya">{kevCount} CVE dieksploitasi aktif (CISA KEV).</span>{" "}
          Sudah dipakai penyerang di dunia nyata — prioritaskan perbaikannya hari ini.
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
      <dl className="mt-5 rounded-2xl bg-[var(--inset)] px-4.5 py-2">
        {meta.map(([k, v]) => (
          <div key={k} className="flex items-baseline justify-between gap-4 border-b border-[var(--border)] py-2.5 last:border-b-0">
            <dt className="shrink-0 text-[12px] text-[var(--dim)]">{k}</dt>
            <dd className="evidence-text text-right font-mono text-[12px] font-semibold">{v}</dd>
          </div>
        ))}
      </dl>
      <div className="flex gap-2.5 pt-5">
        <button
          type="button"
          onClick={copySummary}
          className="flex-1 rounded-2xl bg-[var(--text)] px-4 py-3 text-sm font-semibold text-[var(--surface)] transition-all duration-300 hover:-translate-y-0.5 hover:shadow-[var(--shadow-lift)] active:translate-y-0"
        >
          {copied ? "Tersalin ✓" : "Salin ringkasan"}
        </button>
        <button
          type="button"
          onClick={downloadJson}
          className="flex-1 rounded-2xl bg-[var(--surface-2)] px-4 py-3 text-sm font-semibold transition-all duration-300 hover:-translate-y-0.5 hover:shadow-[var(--shadow-soft)] active:translate-y-0"
        >
          Unduh JSON
        </button>
      </div>
    </section>
  );
}

function HistoryRail(props: {
  history: ReturnType<typeof useQuery<ApiResponse<typeof api, "listScans">>>;
  onOpen: (id: number) => void;
  onDelete: (id: number) => void;
}) {
  const { history } = props;
  return (
    <section className="soft-surface mt-5 px-6 py-6" aria-label="Riwayat scan">
      <RailHeading
        aside={
          history.data && history.data.scans.length > 0 ? (
            <span className="text-[12px] text-[var(--dim)]">
              {history.data.scans.length} laporan
              {history.data.scans.some((s) => s.kevCount > 0)
                ? ` · ${history.data.scans.reduce((n, s) => n + s.kevCount, 0)} KEV`
                : ""}
            </span>
          ) : undefined
        }
      >
        Arsip insiden
      </RailHeading>
      {history.isPending && <p className="py-4 text-sm text-[var(--dim)]">Memuat riwayat…</p>}
      {history.error && <p className="py-4 text-sm text-[var(--dim)]">Riwayat tidak bisa dimuat.</p>}
      {history.data && history.data.scans.length === 0 && (
        <p className="py-4 text-sm leading-relaxed text-[var(--dim)]">
          Belum ada scan. Hasil scan pertamamu tersimpan di sini.
        </p>
      )}
      {history.data && history.data.scans.length > 0 && (
        <ul className="pt-2">
          {history.data.scans.map((row) => (
            <HistoryItem key={row.id} row={row} onOpen={() => props.onOpen(row.id)} onDelete={() => props.onDelete(row.id)} />
          ))}
        </ul>
      )}
      <p className="mt-4 border-t border-[var(--border)] pt-4 text-[12px] leading-relaxed text-[var(--dim)]">
        CVE dicocokkan untuk framework dan library berpaket npm yang versinya
        terbukti (OSV). Komponen lain terdeteksi beserta buktinya, statusnya
        belum terverifikasi — bukan aman.
      </p>
    </section>
  );
}

function HistoryItem({ row, onOpen, onDelete }: { row: HistoryRow; onOpen: () => void; onDelete: () => void }) {
  const verdict = row.verdict ?? "aman";
  const parts = [
    row.dangerCount + row.possibleCount === 0 ? "tanpa CVE cocok" : `${row.dangerCount + row.possibleCount} CVE`,
    row.kevCount > 0 ? `${row.kevCount} KEV` : null,
    formatTime(row.createdAt),
  ].filter(Boolean);
  return (
    <li className="-mx-3 flex items-center gap-3 rounded-2xl px-3 py-3 transition-colors duration-300 hover:bg-[var(--inset)]">
      <span aria-hidden className="h-9 w-1 shrink-0 rounded-full" style={{ background: STATUS_COLOR[verdict] }} />
      <Favicon url={row.faviconUrl} target={row.target} small />
      <button type="button" onClick={onOpen} className="min-w-0 flex-1 text-left" aria-label={`Buka laporan ${row.target}`}>
        <span className="block truncate font-mono text-[13px] font-semibold">{row.target}</span>
        <span className="block pt-0.5 text-xs text-[var(--dim)]">
          <span className={`verdict-${verdict} font-semibold`}>{verdictWord(verdict)}</span>
          {" · "}{parts.join(" · ")}
        </span>
      </button>
      <button
        type="button"
        onClick={onDelete}
        aria-label={`Hapus riwayat ${row.target}`}
        className="shrink-0 rounded-full px-2.5 py-1 text-xs text-[var(--dim)] transition-colors duration-300 hover:bg-[var(--danger-bg)] hover:text-[var(--danger)]"
      >
        Hapus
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

/* Ledger bukti: satu permukaan di bawah bidang kaca. */
function Ledger({ result }: { result: ScanResult }) {
  const kevCount = result.findings.filter((f) => f.kev).length;
  return (
    <main className="soft-surface rise-in mt-5 px-6 py-7 sm:px-9 sm:py-8" aria-label={`Laporan ${result.target}`}>
      {result.findings.length > 0 && (
        <section aria-label="Temuan CVE">
          <div className="flex flex-wrap items-baseline justify-between gap-3">
            <h2 className="font-display text-[24px] font-bold">
              Cabang retak — temuan CVE
            </h2>
            <span className="text-[13px] text-[var(--dim)]">
              {result.findings.length} temuan
              {kevCount > 0 && <span className="font-semibold verdict-bahaya"> · {kevCount} KEV aktif</span>}
            </span>
          </div>
          <p className="pt-2.5 text-[13px] leading-relaxed text-[var(--dim)]">
            <span className="font-semibold text-[var(--text)]">Terkonfirmasi</span> versi terbukti dari berkas nyata ·{" "}
            <span className="font-semibold text-[var(--text)]">Kemungkinan</span> versi dari nama file/path ·{" "}
            <span className="font-semibold text-[var(--text)]">Belum terverifikasi</span> belum bisa dicocokkan ke CVE ·{" "}
            <span className="font-semibold text-[var(--text)]">Tidak terdampak</span> sudah diperiksa, tidak ada CVE cocok.
          </p>
          <div>
            {result.findings.map((f, i) => (
              <FindingRow key={`${f.component}-${f.cveId}`} finding={f} defaultOpen={i === 0} priority={i + 1} index={i} />
            ))}
          </div>
        </section>
      )}
      <StackTable result={result} />
      <SurfaceSection result={result} />
      {result.notes.map((note) => (
        <p key={note} className="pt-4 text-sm text-[var(--dim)]">{note}</p>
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
  const confirmed = f.confidence === "terkonfirmasi";
  const actNow = f.kev || (priority === 1 && confirmed);
  const branchColor = f.kev ? "#ff3524" : confirmed ? "#ff7a4d" : "#f5a623";
  return (
    <article id={`temuan-${index}`} className="-mx-3 scroll-mt-4 rounded-3xl px-3 transition-colors duration-300 hover:bg-[var(--inset)] sm:-mx-4 sm:px-4">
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
              <span className={`font-display text-[36px] font-bold leading-none ${confirmed ? "verdict-bahaya" : "verdict-kemungkinan"}`}>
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
                  className={`rounded-full px-3 py-1 text-[11px] font-semibold ${confirmed ? "verdict-bahaya" : "verdict-kemungkinan"}`}
                  style={{ background: confirmed ? "var(--danger-bg)" : "var(--warning-bg)" }}
                >
                  {confirmed ? "▲ Terkonfirmasi" : "◆ Kemungkinan"}
                </span>
                {f.kev && (
                  <span className="rounded-full bg-[var(--danger)] px-3 py-1 text-[11px] font-bold text-white shadow-[0_8px_16px_-8px_rgba(217,45,32,0.7)]">
                    KEV · dieksploitasi aktif
                  </span>
                )}
                {actNow && <span className="text-[12px] font-bold verdict-bahaya">Prioritas {priority}</span>}
                <span className="ml-auto rounded-full bg-[var(--surface-2)] px-3 py-1 text-[12px] font-medium text-[var(--dim)] transition-colors group-hover:text-[var(--text)] group-open:hidden">Detail +</span>
                <span className="ml-auto hidden rounded-full bg-[var(--surface-2)] px-3 py-1 text-[12px] font-medium text-[var(--dim)] group-open:inline">Tutup −</span>
              </span>
              <span className="block max-w-[760px] pt-2 leading-relaxed">{f.summary}</span>
              <span className="flex flex-wrap items-baseline gap-x-5 gap-y-1 pt-3 text-sm text-[var(--dim)]">
                <span className="font-mono font-semibold text-[var(--text)]">{f.cveId}</span>
                {f.severityLabel && <span>{f.severityLabel}</span>}
                {f.epss !== null && (
                  <span>EPSS <span className="font-mono font-semibold text-[var(--text)]">{f.epss.toFixed(2)}</span></span>
                )}
                {f.fixedVersion && (
                  <span>Perbaiki ke <span className="font-mono font-semibold text-[var(--safe)]">{f.fixedVersion}+</span></span>
                )}
              </span>
            </span>
          </span>
        </summary>
        <div className="detail-body pb-5 pl-0 sm:pl-[100px]">
          <DetailItem label="Bukti versi"><span className="font-mono">{f.evidence}</span></DetailItem>
          <DetailItem label="Rentang terdampak">
            {f.affectedRange ? <span className="font-mono">{f.affectedRange}</span> : "tidak disediakan sumber data"}
          </DetailItem>
          <DetailItem label="CVSS">
            {f.cvss !== null ? (
              <>
                <span className="font-semibold">{f.cvss.toFixed(1)}</span>
                {f.severityLabel ? ` (${f.severityLabel})` : ""}
                {f.cvssVector && <span className="block font-mono text-[var(--dim)]">{f.cvssVector}</span>}
              </>
            ) : "skor tidak tersedia"}
          </DetailItem>
          <DetailItem label="EPSS">
            {f.epss !== null ? (
              <>
                {f.epss.toFixed(3)} probabilitas eksploitasi 30 hari
                {f.epssPercentile !== null && <> · persentil {(f.epssPercentile * 100).toFixed(1).replace(".", ",")}</>}
              </>
            ) : "tidak tersedia"}
          </DetailItem>
          <DetailItem label="CISA KEV">
            {f.kev ? (
              <span className="font-semibold verdict-bahaya">
                Terdaftar, dieksploitasi aktif{f.kevDateAdded ? ` sejak ${formatDate(f.kevDateAdded)}` : ""}
              </span>
            ) : "tidak terdaftar"}
          </DetailItem>
          <DetailItem label="Perbaikan">
            {f.fixedVersion ? (
              <>
                Update {f.component} ke <span className="font-mono font-semibold">{f.fixedVersion}</span> atau
                lebih baru, lalu scan ulang untuk memastikan versi barunya terbaca.
                {f.kev && " Karena CVE ini dieksploitasi aktif, prioritaskan hari ini juga."}
              </>
            ) : (
              <>Update {f.component} ke versi terbaru yang tersedia, lalu scan ulang untuk verifikasi.</>
            )}
            {!confirmed && (
              <span className="block pt-1 text-[var(--dim)]">
                Versi berasal dari bukti sedang (nama file/path), belum dikuatkan banner file — perlakukan
                sebagai kemungkinan, bukan vonis.
              </span>
            )}
          </DetailItem>
          {f.references.length > 0 && (
            <DetailItem label="Referensi advisory">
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

type SortMode = "risiko" | "nama" | "lapisan";
function StackTable({ result }: { result: ScanResult }) {
  const [sort, setSort] = useState<SortMode>("risiko");
  const rows = useMemo(() => {
    const list = result.components.map((c) => ({ c, status: componentStatus(c, result.findings) }));
    if (sort === "nama") list.sort((a, b) => a.c.name.localeCompare(b.c.name));
    else if (sort === "lapisan") list.sort((a, b) => KIND_RANK[a.c.kind] - KIND_RANK[b.c.kind] || a.c.name.localeCompare(b.c.name));
    else list.sort((a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status] || a.c.name.localeCompare(b.c.name));
    return list;
  }, [result, sort]);

  return (
    <>
      <SectionHeading
        aside={
          <div className="flex rounded-full bg-[var(--surface-2)] p-1" role="group" aria-label="Urutkan stack">
            {(["risiko", "nama", "lapisan"] as SortMode[]).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => setSort(mode)}
                aria-pressed={sort === mode}
                className={`rounded-full px-4 py-1.5 text-[13px] font-semibold capitalize transition-all duration-300 ${
                  sort === mode ? "bg-[var(--surface)] text-[var(--text)] shadow-[var(--shadow-soft)]" : "text-[var(--dim)] hover:text-[var(--text)]"
                }`}
              >
                {mode}
              </button>
            ))}
          </div>
        }
      >
        Stack terekspos
      </SectionHeading>
      {rows.length === 0 ? (
        <p className="py-4 text-[var(--dim)]">
          Tidak ada teknologi yang bisa diidentifikasi dari permukaan publik halaman ini.
        </p>
      ) : (
        <table className="w-full table-fixed border-collapse text-left sm:table-auto">
          <colgroup>
            <col className="w-[50%] sm:w-auto" />
            <col className="hidden sm:table-column" />
            <col className="w-[20%] sm:w-auto" />
            <col className="hidden md:table-column" />
            <col className="w-[30%] sm:w-auto" />
          </colgroup>
          <thead>
            <tr className="border-b border-[var(--border)] text-[12px] text-[var(--dim)]">
              <th scope="col" className="py-3.5 pr-3 font-medium">Komponen</th>
              <th scope="col" className="hidden py-3.5 pr-3 font-medium sm:table-cell">Lapisan</th>
              <th scope="col" className="py-3.5 pr-3 font-medium">Versi</th>
              <th scope="col" className="hidden py-3.5 pr-3 font-medium md:table-cell">Keyakinan</th>
              <th scope="col" className="py-3.5 font-medium">Status CVE</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ c, status }) => (
              <tr key={`${c.kind}-${c.name}`} className="border-b border-[var(--border)] align-top transition-colors hover:bg-[var(--inset)]">
                <td className="py-3.5 pr-3">
                  <span className="font-semibold">{c.name}</span>
                  <span className="evidence-text block pt-0.5 font-mono text-xs leading-relaxed text-[var(--dim)]">{c.evidence}</span>
                  {c.note && <span className="block pt-0.5 text-xs leading-relaxed text-[var(--dim)]">{c.note}</span>}
                  <span className="block pt-0.5 text-xs text-[var(--dim)] sm:hidden">
                    {KIND_LABEL[c.kind]} · bukti {c.versionConfidence}
                  </span>
                </td>
                <td className="hidden py-3.5 pr-3 text-sm text-[var(--dim)] sm:table-cell">{KIND_LABEL[c.kind]}</td>
                <td className="py-3.5 pr-3 font-mono text-sm font-semibold">{c.version ?? "—"}</td>
                <td className="hidden py-3.5 pr-3 text-sm capitalize text-[var(--dim)] md:table-cell">{c.versionConfidence}</td>
                <td className="py-3.5">
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-semibold verdict-${status}`}
                    style={{ background: STATUS_BG[status] }}
                  >
                    <span aria-hidden>{STATUS_SHAPE[status]}</span>
                    {STATUS_WORD[status]}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

function SurfaceSection({ result }: { result: ScanResult }) {
  const isHttps = result.finalUrl.startsWith("https:");
  const headers = result.securityHeaders;
  const presentCount = headers.filter((h) => h.present).length;
  return (
    <>
      <SectionHeading
        aside={
          headers.length > 0 ? (
            <span className="text-[13px] text-[var(--dim)]">
              Header keamanan {presentCount}/{headers.length}
              {presentCount < headers.length ? (
                <span className="font-semibold verdict-kemungkinan"> · {headers.length - presentCount} belum ada</span>
              ) : (
                <span className="font-semibold verdict-aman"> · lengkap</span>
              )}
            </span>
          ) : undefined
        }
      >
        Permukaan publik
      </SectionHeading>
      <div className="pb-2">
        <DetailItem label="Sertifikat TLS">
          {!isHttps ? (
            <span className="font-semibold verdict-bahaya">Tidak ada — halaman dilayani lewat HTTP</span>
          ) : result.tls ? (
            <>
              {result.tls.issuer ?? "issuer tidak terbaca"}
              {result.tls.protocol ? ` · ${result.tls.protocol}` : ""}
              {result.tls.validTo && (
                <>
                  {" "}· kedaluwarsa {formatDate(result.tls.validTo)}
                  {result.tls.daysLeft !== null && (
                    <span className={result.tls.daysLeft < 30 ? "font-semibold verdict-kemungkinan" : ""}>
                      {" "}({result.tls.daysLeft >= 0 ? `sisa ${result.tls.daysLeft} hari` : `lewat ${-result.tls.daysLeft} hari`})
                    </span>
                  )}
                </>
              )}
              {!result.tls.authorized && (
                <span className="block font-semibold verdict-bahaya">Rantai sertifikat tidak terverifikasi</span>
              )}
            </>
          ) : "tidak bisa diambil saat scan ini"}
        </DetailItem>

        {headers.length > 0 && (
          <DetailItem label={`Header keamanan (${presentCount}/${headers.length})`}>
            <span className="flex flex-col gap-1.5">
              {headers.map((h) => (
                <span key={h.name}>
                  <span
                    className={`mr-2.5 inline-block rounded-full px-3 py-1 text-[11px] font-semibold ${h.present ? "text-[var(--safe)]" : "text-[var(--warning)]"}`}
                    style={{ background: h.present ? "var(--safe-bg)" : "var(--warning-bg)" }}
                  >
                    {h.present ? "✓ Ada" : "◆ Tidak ada"}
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

        <DetailItem label="Redirect">
          {result.redirectChain.length <= 1 ? "tidak ada redirect" : (
            <span className="flex flex-col gap-1 font-mono text-xs">
              {result.redirectChain.map((hop, i) => (
                <span key={`${hop.url}-${i}`} className="evidence-text">{hop.status} · {hop.url}</span>
              ))}
            </span>
          )}
        </DetailItem>

        <DetailItem label="Script pihak ketiga">
          {result.thirdPartyScripts.length === 0 ? "tidak ada yang terdeteksi" : (
            <span className="flex flex-col gap-1.5">
              {result.thirdPartyScripts.map((s) => (
                <span key={s.host}>
                  <span className="font-mono font-semibold">{s.host}</span> · {s.count} script · SRI {s.sriCount}/{s.count}
                  {s.sriCount < s.count && (
                    <span className="font-medium verdict-kemungkinan"> — sebagian tanpa Subresource Integrity</span>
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
