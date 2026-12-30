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
  "Mengunci target dan mengambil permukaan publiknya",
  "Menginterogasi bukti versi tiap aset yang terekspos",
  "Mencocokkan ke intelijen CVE — OSV, CISA KEV, FIRST EPSS",
];

const EXAMPLES = ["getbootstrap.com/docs/3.4/", "wordpress.org", "example.com"];

const KIND_LABEL: Record<Component["kind"], string> = {
  server: "Server",
  runtime: "Runtime",
  cms: "CMS",
  plugin: "Plugin",
  theme: "Theme",
  library: "Library JS",
  script: "Script pihak ketiga",
  framework: "Framework",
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
  bahaya: "var(--danger)", kemungkinan: "var(--warning)", belum: "var(--border)", aman: "var(--safe)",
};

/* Jurang patahan mengkodekan vonis: lebar dan warna dari hasil nyata. */
const FAULT: Record<Verdict | "kosong" | "scan", { width: number; color: string }> = {
  kosong: { width: 15, color: "var(--accent)" },
  scan: { width: 26, color: "var(--accent)" },
  bahaya: { width: 42, color: "var(--danger)" },
  kemungkinan: { width: 30, color: "var(--warning)" },
  belum: { width: 19, color: "var(--dim)" },
  aman: { width: 8, color: "var(--safe)" },
};

/* Tingkat kewaspadaan global — selalu diturunkan dari keadaan nyata:
   belum ada target = SIAGA, memindai = MEMINDAI, lalu mengikuti vonis. */
type AlertLevel = "siaga" | "memindai" | "aman" | "periksa" | "bahaya";
const ALERT: Record<AlertLevel, { word: string; color: string; bg: string; level: number }> = {
  siaga: { word: "SIAGA", color: "var(--warning)", bg: "var(--warning-bg)", level: 2 },
  memindai: { word: "MEMINDAI", color: "var(--accent)", bg: "var(--warning-bg)", level: 3 },
  aman: { word: "AMAN", color: "var(--safe)", bg: "var(--safe-bg)", level: 1 },
  periksa: { word: "PERIKSA", color: "var(--warning)", bg: "var(--warning-bg)", level: 3 },
  bahaya: { word: "BAHAYA", color: "var(--danger)", bg: "var(--danger-bg)", level: 4 },
};
function alertOf(scanning: boolean, result: ScanResult | null): AlertLevel {
  if (scanning) return "memindai";
  if (!result) return "siaga";
  return result.verdict === "bahaya" ? "bahaya" : result.verdict === "aman" ? "aman" : "periksa";
}

/* Sudut kunci target — bingkai reticle pada objek yang diawasi. */
function LockCorners({ color = "var(--alert, var(--accent))" }: { color?: string }) {
  const base = "pointer-events-none absolute h-4 w-4 transition-colors duration-500";
  const line = `2px solid ${color}`;
  return (
    <span aria-hidden className="pointer-events-none absolute -inset-2">
      <span className={`${base} left-0 top-0 rounded-tl-lg`} style={{ borderTop: line, borderLeft: line }} />
      <span className={`${base} right-0 top-0 rounded-tr-lg`} style={{ borderTop: line, borderRight: line }} />
      <span className={`${base} bottom-0 left-0 rounded-bl-lg`} style={{ borderBottom: line, borderLeft: line }} />
      <span className={`${base} bottom-0 right-0 rounded-br-lg`} style={{ borderBottom: line, borderRight: line }} />
    </span>
  );
}

function BeaconDot({ level, size = "h-3 w-3" }: { level: AlertLevel; size?: string }) {
  const a = ALERT[level];
  const urgent = level === "bahaya" || level === "memindai";
  return (
    <span aria-hidden className={`relative inline-flex shrink-0 ${size}`}>
      <span
        className={`absolute inset-0 rounded-full ${urgent ? "beacon-ping" : "beacon-ping-slow"}`}
        style={{ background: a.color }}
      />
      <span
        className="relative inline-flex h-full w-full rounded-full"
        style={{ background: a.color, boxShadow: `0 0 12px ${a.color}` }}
      />
    </span>
  );
}

/* Skala ancaman 4 tingkat; segmen aktif menyala sesuai vonis nyata. */
function ThreatScale({ level }: { level: AlertLevel }) {
  const a = ALERT[level];
  const labels = ["Aman", "Siaga", "Periksa", "Bahaya"];
  return (
    <div role="img" aria-label={`Tingkat ancaman ${a.word}, level ${a.level} dari 4`}>
      <div className="flex gap-1.5" aria-hidden>
        {labels.map((label, i) => {
          const n = i + 1;
          const active = n === a.level;
          const passed = n < a.level;
          const segColor = n === 4 ? "var(--danger)" : n === 3 ? "var(--warning)" : n === 2 ? "var(--accent)" : "var(--safe)";
          return (
            <span key={label} className="flex-1">
              <span
                className="block h-2 rounded-full transition-all duration-700"
                style={{
                  background: active || passed ? segColor : "var(--unknown-bg)",
                  opacity: passed ? 0.45 : 1,
                  boxShadow: active ? `0 0 14px ${segColor}` : undefined,
                }}
              />
              <span
                className={`block pt-1.5 text-center font-mono text-[11px] uppercase tracking-wide ${active ? "font-bold" : "text-[var(--dim)]"}`}
                style={active ? { color: segColor } : undefined}
              >
                {label}
              </span>
            </span>
          );
        })}
      </div>
    </div>
  );
}

function FaultGutter({ state, scanning }: { state: Verdict | "kosong" | "scan"; scanning: boolean }) {
  const fault = FAULT[state];
  return (
    <div aria-hidden className="relative shrink-0 self-stretch">
      {/* Desktop: retakan bercahaya membelah konsol dan laporan */}
      <div
        className="relative hidden h-full transition-[width] duration-700 lg:block"
        style={{ width: fault.width + 26 }}
      >
        <svg viewBox="0 0 60 1000" preserveAspectRatio="none" className="absolute inset-0 h-full w-full">
          <defs>
            <linearGradient id="celah-crack-grad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--accent-2)" />
              <stop offset="45%" stopColor={fault.color} />
              <stop offset="100%" stopColor="var(--accent)" />
            </linearGradient>
          </defs>
          <path
            d="M32 0 L24 110 L38 230 L22 360 L36 480 L24 610 L38 730 L26 860 L34 1000"
            fill="none" stroke={fault.color} strokeWidth={fault.width * 0.55}
            strokeLinejoin="round" strokeLinecap="round" opacity={0.28}
            className={state === "bahaya" ? "crack-alarm" : "crack-breathe"} style={{ transition: "stroke 0.7s, stroke-width 0.7s" }}
          />
          <path
            d="M32 0 L24 110 L38 230 L22 360 L36 480 L24 610 L38 730 L26 860 L34 1000"
            fill="none" stroke="url(#celah-crack-grad)" strokeWidth={Math.max(2.5, fault.width * 0.22)}
            strokeLinejoin="round" strokeLinecap="round"
            className={scanning ? "crack-flow" : undefined}
            style={{ filter: `drop-shadow(0 0 7px ${fault.color})`, transition: "stroke-width 0.7s" }}
          />
          <path d="M38 230 L54 268 M22 360 L6 398 M36 480 L54 516 M24 610 L7 646 M38 730 L55 764"
            fill="none" stroke={fault.color} strokeWidth={1.6} strokeLinecap="round" opacity={0.55}
            style={{ transition: "stroke 0.7s" }} />
        </svg>
        {scanning && (
          <span className="celah-probe absolute left-1/2 h-3.5 w-3.5 -translate-x-1/2 rotate-45 rounded-[3px] bg-[var(--on-accent)] shadow-[0_0_18px_var(--accent)]" />
        )}
      </div>
      {/* Ponsel: retakan horizontal */}
      <div className="relative w-full lg:hidden" style={{ height: Math.max(22, fault.width + 10) }}>
        <svg viewBox="0 0 1000 44" preserveAspectRatio="none" className="absolute inset-0 h-full w-full">
          <path
            d="M0 22 L130 12 L270 30 L420 14 L570 32 L720 15 L860 29 L1000 18"
            fill="none" stroke={fault.color} strokeWidth={Math.max(2.5, fault.width * 0.22)}
            strokeLinejoin="round" strokeLinecap="round"
            className={scanning ? "crack-flow" : undefined}
            style={{ filter: `drop-shadow(0 0 7px ${fault.color})`, transition: "stroke 0.7s" }}
          />
          <path d="M270 30 L310 42 M570 32 L612 43 M720 15 L758 3"
            fill="none" stroke={fault.color} strokeWidth={1.5} strokeLinecap="round" opacity={0.55} />
        </svg>
      </div>
    </div>
  );
}

/* Cabang retak per temuan: panjang ∝ CVSS, tebal ∝ EPSS, merah bila KEV.
   Bentuk diturunkan dari ID CVE — tiap temuan retaknya sendiri. */
function FindingBranch({ finding: f }: { finding: Finding }) {
  let seed = 0;
  for (const ch of f.cveId) seed = (seed * 31 + ch.charCodeAt(0)) % 997;
  const len = 26 + (f.cvss ?? 4) * 9;
  const thick = 1.4 + (f.epss ?? 0.08) * 4.2;
  const color = f.kev ? "var(--danger)" : f.confidence === "terkonfirmasi" ? "var(--accent)" : "var(--warning)";
  const mid1 = 8 + (seed % 13) - 6;
  const mid2 = 16 + ((seed >> 3) % 15) - 7;
  const end = 12 + ((seed >> 5) % 17) - 8;
  return (
    <svg
      viewBox={`0 0 ${len} 26`}
      aria-hidden
      className="h-[26px] shrink-0"
      style={{ width: len }}
    >
      <path
        d={`M0 13 L${len * 0.34} ${mid1} L${len * 0.66} ${mid2} L${len} ${end}`}
        fill="none" stroke={color} strokeWidth={thick} strokeLinejoin="round" strokeLinecap="round"
        className="branch-draw" style={{ filter: `drop-shadow(0 0 4px ${color})` }}
      />
      <path
        d={`M${len * 0.66} ${mid2} L${len * 0.8} ${mid2 + (seed % 2 ? 8 : -8)}`}
        fill="none" stroke={color} strokeWidth={thick * 0.55} strokeLinecap="round" opacity={0.6}
      />
    </svg>
  );
}

function SectionHeading({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 pb-4 pt-14">
      <h2 className="font-display flex items-center gap-3 text-3xl font-bold leading-none">
        <span aria-hidden className="inline-block h-8 w-1.5 -skew-x-12 rounded-full bg-gradient-to-b from-[var(--accent-2)] to-[var(--accent)]" />
        {children}
      </h2>
      {aside}
    </div>
  );
}

export function App() {
  const queryClient = useQueryClient();
  const [target, setTarget] = useState("");
  const [inputError, setInputError] = useState("");
  const [stage, setStage] = useState(0);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [scanTarget, setScanTarget] = useState("");
  const [clock, setClock] = useState(() => new Date());
  useEffect(() => {
    const t = window.setInterval(() => setClock(new Date()), 1000);
    return () => window.clearInterval(t);
  }, []);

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
  const faultState: Verdict | "kosong" | "scan" = scanning ? "scan" : result ? result.verdict : "kosong";
  const alert = alertOf(scanning, result);
  const alertMeta = ALERT[alert];
  const clockText = new Intl.DateTimeFormat("id-ID", {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false,
  }).format(clock);
  const beaconNote = scanning
    ? `target terkunci · ${scanTarget}`
    : result
      ? `target terakhir · ${result.target}`
      : "menunggu target perimeter";

  return (
    <div
      className="celah-backdrop relative min-h-screen overflow-x-clip text-[var(--text)]"
      style={{ "--alert": alertMeta.color } as CSSProperties}
    >
      <SafeAreaTopScrim backgroundColor="var(--ground)" />
      {/* Retakan latar: pecahan kaca besar di belakang komposisi */}
      <svg aria-hidden viewBox="0 0 1440 700" preserveAspectRatio="xMidYMin slice" className="pointer-events-none absolute inset-x-0 top-0 h-[700px] w-full opacity-50">
        <path d="M1010 -20 L940 150 L1030 300 L950 470 L1020 640" fill="none" stroke="var(--accent-2)" strokeWidth="1.5" opacity="0.5" />
        <path d="M1030 300 L1180 360 L1330 330 M950 470 L800 540 L640 520 M940 150 L790 210 L660 180" fill="none" stroke="var(--accent)" strokeWidth="1.2" opacity="0.4" />
        <path d="M1180 360 L1240 500 M800 540 L760 680" fill="none" stroke="var(--accent-2)" strokeWidth="1" opacity="0.35" />
      </svg>
      <div className="relative mx-auto flex max-w-[1460px] flex-col px-4 pb-10 pt-5 sm:px-6 lg:flex-row lg:items-stretch lg:px-8 lg:pt-8">
        {/* KONSOL — instrumen kaca gelap melayang */}
        <aside className="console-panel console-scroll relative shrink-0 overflow-hidden rounded-[30px] text-[var(--rail-ink)] lg:sticky lg:top-8 lg:max-h-[calc(100vh-4rem)] lg:w-[392px] lg:overflow-y-auto">
          <div className="relative px-7 pb-8 pt-8 lg:px-8">
            <div
              className={`relative rounded-2xl border px-4 py-3.5 transition-colors duration-500 ${alert === "bahaya" ? "alarm-glow" : ""}`}
              style={{
                borderColor: `color-mix(in srgb, ${alertMeta.color} 55%, transparent)`,
                background: `color-mix(in srgb, ${alertMeta.color} 12%, transparent)`,
              }}
              role="status"
              aria-label={`Status kewaspadaan ${alertMeta.word}. ${beaconNote}`}
            >
              <p className="flex items-center gap-2.5">
                <BeaconDot level={alert} />
                <span className="font-mono text-xs uppercase tracking-[0.18em] text-[var(--rail-dim)]">
                  Tingkat ancaman
                </span>
                <span
                  className="font-display ml-auto text-xl font-extrabold tracking-wide transition-colors duration-500"
                  style={{ color: alertMeta.color }}
                >
                  {alertMeta.word}
                </span>
              </p>
              <p className="evidence-text flex flex-wrap items-baseline gap-x-3 pt-1.5 font-mono text-xs text-[var(--rail-dim)]">
                <span className="min-w-0 truncate">{beaconNote}</span>
                <span className="ml-auto tabular-nums" aria-hidden>
                  pantau {clockText}
                </span>
              </p>
            </div>
            <p className="pt-4 font-mono text-xs tracking-wide text-[var(--rail-dim)]">
              INTELIJEN · OSV · CISA KEV · FIRST EPSS
            </p>
            <h1 aria-label="CELAH" className="font-display relative pt-4 text-[68px] font-extrabold leading-none">
              CEL<span className="ember-text">A</span>H
              <svg aria-hidden viewBox="0 0 300 18" className="absolute -bottom-3 left-0 w-[240px]">
                <path d="M2 10 L52 4 L96 13 L142 5 L188 12 L236 4 L298 9" fill="none" stroke="var(--accent)" strokeWidth="2.5" strokeLinecap="round" style={{ filter: "drop-shadow(0 0 6px var(--accent))" }} />
                <path d="M142 5 L158 16 M236 4 L250 15" fill="none" stroke="var(--accent-2)" strokeWidth="1.6" strokeLinecap="round" />
              </svg>
            </h1>
            <p className="max-w-[300px] pt-6 text-[17px] leading-snug text-[var(--rail-dim)]">
              Temukan celah CVE di domain publikmu, lengkap dengan buktinya.
            </p>

            <form onSubmit={onSubmit} className="pt-9">
              <label htmlFor="celah-target" className="text-sm font-semibold text-[var(--rail-dim)]">
                Target perimeter publik
              </label>
              <div className="relative mt-2.5">
                {(target.trim() || scanning) && <LockCorners />}
                <input
                {...FIELDS.scanStart.target}
                id="celah-target"
                type="text"
                inputMode="url"
                autoCapitalize="none"
                autoCorrect="off"
                spellCheck={false}
                placeholder="example.com"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                disabled={scanning}
                className="w-full rounded-2xl border border-[var(--rail-line)] bg-white/[0.08] px-5 py-4 font-mono text-base text-[var(--rail-ink)] shadow-[inset_0_2px_10px_rgba(0,0,0,0.35)] outline-none transition placeholder:text-[var(--rail-dim)] focus:border-[var(--accent)] focus:bg-white/[0.12] focus:shadow-[0_0_0_4px_color-mix(in_srgb,var(--accent)_25%,transparent)] disabled:opacity-60"
                />
              </div>
              <button
                type="submit"
                disabled={scanning}
                className="scan-button font-display mt-3.5 flex w-full items-center justify-center gap-2.5 rounded-2xl px-6 py-4 text-lg font-bold text-[var(--on-accent)] disabled:opacity-60"
              >
                {scanning ? "Memindai perimeter…" : "Mulai pemindaian"}
                <span aria-hidden className="text-xl leading-none">→</span>
              </button>
            </form>

            {inputError && (
              <p role="alert" className="celah-rise mt-4 rounded-2xl border border-[var(--danger)]/60 bg-[var(--danger)]/15 px-4 py-3.5 text-sm font-semibold leading-relaxed text-[var(--rail-ink)]">
                {inputError}
              </p>
            )}

            <div className="pt-8">
              <p className="text-sm font-semibold text-[var(--rail-dim)]">Spesimen uji perimeter</p>
              <ul className="space-y-2 pt-3">
                {EXAMPLES.map((ex) => (
                  <li key={ex}>
                    <button
                      type="button"
                      disabled={scanning}
                      onClick={() => { setTarget(ex); runScan(ex); }}
                      className="lift-hover group flex w-full items-center justify-between gap-3 rounded-2xl border border-[var(--rail-line)] bg-white/[0.06] px-4 py-3 text-left font-mono text-sm text-[var(--rail-ink)] hover:bg-white/[0.11] disabled:opacity-60"
                    >
                      <span className="truncate">
                        <span className="pr-2 text-[11px] uppercase tracking-widest text-[var(--rail-dim)]">uji</span>
                        {ex}
                      </span>
                      <span aria-hidden className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-white/10 text-[var(--rail-dim)] transition group-hover:bg-[var(--accent)] group-hover:text-[var(--on-accent)]">→</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            <section aria-label="Arsip insiden" className="pt-9">
              <h2 className="flex items-baseline justify-between text-sm font-semibold text-[var(--rail-dim)]">
                Arsip insiden
                {history.data && history.data.scans.length > 0 && (
                  <span className="font-mono text-xs font-normal">
                    {history.data.scans.length} laporan
                    {history.data.scans.some((s) => s.kevCount > 0)
                      ? ` · ${history.data.scans.reduce((n, s) => n + s.kevCount, 0)} KEV`
                      : ""}
                  </span>
                )}
              </h2>
              {history.isPending && <p className="py-3 text-sm text-[var(--rail-dim)]">Memuat arsip…</p>}
              {history.error && <p className="py-3 text-sm text-[var(--rail-dim)]">Arsip tidak bisa dimuat.</p>}
              {history.data && history.data.scans.length === 0 && (
                <p className="py-3 text-sm leading-relaxed text-[var(--rail-dim)]">
                  Belum ada scan. Hasil scan pertamamu tersimpan di sini.
                </p>
              )}
              {history.data && history.data.scans.length > 0 && (
                <ul className="space-y-1 pt-2">
                  {history.data.scans.map((row) => (
                    <HistoryItem
                      key={row.id}
                      row={row}
                      onOpen={() => openHistory.mutate(row.id)}
                      onDelete={() => removeHistory.mutate(row.id)}
                    />
                  ))}
                </ul>
              )}
            </section>

            <footer className="mt-9 border-t border-[var(--rail-line)] pt-5 text-xs leading-relaxed text-[var(--rail-dim)]">
              <p>
                Hanya permukaan publik yang diambil — tanpa brute force, tanpa payload.
                CVE yang dicocokkan baru library JS (OSV); WordPress, PHP, dan server
                terdeteksi beserta buktinya, statusnya belum terverifikasi — bukan aman.
              </p>
            </footer>
          </div>
        </aside>

        <FaultGutter state={faultState} scanning={scanning} />

        {/* LEMBAR LAPORAN — kaca frosted di seberang retakan */}
        <main className="glass-panel relative min-w-0 flex-1 overflow-hidden rounded-[32px]">
          <div aria-hidden className="warning-edge absolute inset-x-0 top-0 h-[5px] opacity-70 transition-opacity duration-500" />
          <div className="px-6 py-9 sm:px-10 lg:px-12 lg:py-12">
            {scanning && <ScanProgress stage={stage} target={scanTarget} />}
            {!scanning && result && <Report result={result} />}
            {!scanning && !result && <EmptySheet />}
          </div>
        </main>
      </div>
    </div>
  );
}

function EmptySheet() {
  const strata: [string, string, string][] = [
    ["Server & runtime", "header Server, X-Powered-By — dicatat, tidak pernah jadi vonis", "01"],
    ["CMS, plugin, theme", "path aset, meta generator, readme plugin", "02"],
    ["Library JS", "banner versi di berkas nyata, lalu dicocokkan ke CVE OSV", "03"],
    ["Script pihak ketiga", "host asal dan Subresource Integrity", "04"],
  ];
  return (
    <section className="celah-rise relative" aria-label="Konsol siaga, penampang yang diperiksa">
      {/* Radar siaga: sapuan lambat di belakang kepala lembar */}
      <div aria-hidden className="pointer-events-none absolute -right-10 -top-8 hidden h-72 w-72 opacity-60 sm:block">
        <span className="absolute inset-0 rounded-full border border-[var(--border)]" />
        <span className="absolute inset-10 rounded-full border border-[var(--border)]" />
        <span className="absolute inset-20 rounded-full border border-[var(--border)]" />
        <span className="celah-radar absolute inset-0 rounded-full" style={{ background: "conic-gradient(from 0deg, color-mix(in srgb, var(--accent) 26%, transparent), transparent 22%)" }} />
        <span className="absolute left-1/2 top-1/2 h-2 w-2 -translate-x-1/2 -translate-y-1/2 rounded-full bg-[var(--accent)] shadow-[0_0_12px_var(--accent)]" />
      </div>
      <p className="relative flex items-center gap-2.5 font-mono text-sm text-[var(--dim)]">
        <BeaconDot level="siaga" size="h-2.5 w-2.5" />
        KONSOL SIAGA · belum ada target terkunci
      </p>
      <h2 className="font-display relative max-w-[640px] pt-3 text-5xl font-extrabold leading-[1.04] sm:text-6xl">
        Lihat <span className="ember-text">retakannya</span> sebelum penyerang.
      </h2>
      <p className="relative max-w-[560px] pt-5 text-lg leading-relaxed text-[var(--dim)]">
        Kunci satu domain di konsol, lalu lembar ini terisi vonis ancaman, jalur intrusi
        CVE, dan bukti forensik versi tiap lapisan yang terekspos ke publik.
      </p>
      <div className="space-y-3 pt-11">
        {strata.map(([name, note, num], i) => (
          <div
            key={name}
            className="lift-hover group flex flex-wrap items-center gap-x-5 gap-y-1 rounded-3xl border border-[var(--border)] bg-[var(--surface-2)] px-6 py-5"
            style={{ marginLeft: i % 2 ? 28 : 0, marginRight: i % 2 ? 0 : 28 }}
          >
            <span className="font-mono text-sm font-semibold text-[var(--accent)]">{num}</span>
            <span className="font-display text-2xl font-bold">{name}</span>
            <span className="flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-widest text-[var(--warning)]">
              <span aria-hidden className="celah-stage-active inline-block h-1.5 w-1.5 rounded-full bg-[var(--warning)]" />
              diawasi
            </span>
            <span className="w-full font-mono text-xs leading-relaxed text-[var(--dim)] sm:w-auto sm:flex-1 sm:text-right">{note}</span>
          </div>
        ))}
      </div>
      <p className="pt-8 font-mono text-xs leading-relaxed text-[var(--dim)]">
        tanpa brute force · tanpa payload · hanya permukaan publik
      </p>
    </section>
  );
}

function ScanProgress({ stage, target }: { stage: number; target: string }) {
  return (
    <section className="celah-rise relative overflow-hidden" aria-label="Pemindaian perimeter berlangsung">
      {/* Sapuan pemindaian menyusuri lembar laporan */}
      <span
        aria-hidden
        className="celah-sweep pointer-events-none absolute inset-x-0 z-10 h-16"
        style={{ background: "linear-gradient(to bottom, transparent, color-mix(in srgb, var(--accent) 16%, transparent) 78%, var(--accent))" }}
      />
      <p className="flex items-center gap-2.5 font-mono text-sm text-[var(--dim)]">
        <BeaconDot level="memindai" size="h-2.5 w-2.5" />
        PEMINDAIAN PERIMETER · probe menyusuri retakan
      </p>
      <h2 className="font-display pt-3 text-5xl font-extrabold leading-none sm:text-6xl">
        Memindai <span className="ember-text">celah</span>
      </h2>
      {target && (
        <p className="relative mt-7 inline-block max-w-full rounded-2xl border border-[var(--border)] bg-[var(--surface-2)] px-5 py-3.5">
          <LockCorners />
          <span className="block font-mono text-[11px] uppercase tracking-[0.18em] text-[var(--dim)]">
            Target terkunci · objek diawasi
          </span>
          <span className="evidence-text block pt-0.5 font-mono text-lg font-bold">{target}</span>
        </p>
      )}
      <div className="mt-9 h-2.5 overflow-hidden rounded-full bg-[var(--unknown-bg)]" role="img" aria-label={`Tahap ${stage} dari 3`}>
        <div
          className="h-full rounded-full bg-gradient-to-r from-[var(--accent-2)] via-[var(--accent)] to-[#ff9a3d] transition-[width] duration-700"
          style={{ width: `${(stage / 3) * 100}%` }}
        />
      </div>
      <ol className="space-y-3 pt-8">
        {STAGES.map((label, i) => {
          const n = i + 1;
          const state = n < stage ? "done" : n === stage ? "active" : "waiting";
          return (
            <li
              key={label}
              className={`flex items-center gap-4 rounded-3xl border px-6 py-5 transition ${
                state === "active"
                  ? "border-[var(--accent)]/50 bg-[var(--surface-2)] shadow-[var(--shadow-lift)]"
                  : "border-[var(--border)] bg-[var(--surface-2)]/60"
              }`}
            >
              <span
                aria-hidden
                className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-full font-mono text-sm font-bold ${
                  state === "active"
                    ? "celah-stage-active bg-[var(--accent)] text-[var(--on-accent)] shadow-[0_0_18px_var(--accent)]"
                    : state === "done"
                      ? "bg-[var(--safe)] text-white"
                      : "bg-[var(--unknown-bg)] text-[var(--dim)]"
                }`}
              >
                {state === "done" ? "✓" : n}
              </span>
              <span className={`text-lg ${state === "waiting" ? "text-[var(--dim)]" : "font-semibold"}`}>
                {label}{state === "active" ? "…" : ""}
              </span>
              <span className="ml-auto font-mono text-sm text-[var(--dim)]">{n}/3</span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

function HistoryItem({ row, onOpen, onDelete }: { row: HistoryRow; onOpen: () => void; onDelete: () => void }) {
  const verdict = row.verdict ?? "aman";
  const parts = [
    row.dangerCount + row.possibleCount === 0
      ? "tanpa CVE cocok"
      : `${row.dangerCount + row.possibleCount} CVE`,
    row.kevCount > 0 ? `${row.kevCount} KEV` : null,
    formatTime(row.createdAt),
  ].filter(Boolean);
  const sevColor =
    verdict === "bahaya" ? "var(--danger)" : verdict === "aman" ? "var(--safe)" : "var(--warning)";
  return (
    <li className="group relative flex items-center gap-3 rounded-2xl px-3 py-2.5 transition hover:bg-white/[0.07]">
      <span
        aria-hidden
        className="absolute bottom-2 left-0 top-2 w-[3px] rounded-full"
        style={{ background: sevColor, boxShadow: row.kevCount > 0 ? `0 0 10px ${sevColor}` : undefined }}
      />
      <Favicon url={row.faviconUrl} target={row.target} small />
      <button type="button" onClick={onOpen} className="min-w-0 flex-1 text-left" aria-label={`Buka laporan ${row.target}`}>
        <span className="block truncate font-mono text-sm font-semibold text-[var(--rail-ink)]">{row.target}</span>
        <span className="block text-xs text-[var(--rail-dim)]">
          <span className={`verdict-${verdict} font-bold`}>{verdictWord(verdict)}</span>
          {" · "}{parts.join(" · ")}
        </span>
      </button>
      <button
        type="button"
        onClick={onDelete}
        aria-label={`Hapus riwayat ${row.target}`}
        className="shrink-0 rounded-full px-2 text-xs text-[var(--rail-dim)] opacity-70 transition hover:text-[var(--danger)] hover:opacity-100"
      >
        Hapus
      </button>
    </li>
  );
}

function Favicon({ url, target, small = false }: { url: string | null; target: string; small?: boolean }) {
  const [failed, setFailed] = useState(false);
  const size = small ? "h-7 w-7 text-xs" : "h-10 w-10 text-base";
  if (!url || failed) {
    return (
      <span aria-hidden className={`font-display flex shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-[var(--accent-2)] to-[var(--accent)] font-bold text-white shadow-[var(--shadow-lift)] ${size}`}>
        {target.charAt(0).toUpperCase()}
      </span>
    );
  }
  return (
    <img
      src={url}
      alt=""
      width={small ? 28 : 40}
      height={small ? 28 : 40}
      className={`shrink-0 rounded-xl bg-[var(--inset)] object-contain p-1 shadow-[var(--shadow-lift)] ${size}`}
      onError={() => setFailed(true)}
      aria-label={`Favicon ${target}`}
    />
  );
}

function Report({ result }: { result: ScanResult }) {
  const [copied, setCopied] = useState(false);
  const confirmed = result.findings.filter((f) => f.confidence === "terkonfirmasi").length;
  const possible = result.findings.length - confirmed;
  const kevCount = result.findings.filter((f) => f.kev).length;
  const counts: Record<ComponentStatus, number> = { bahaya: 0, kemungkinan: 0, belum: 0, aman: 0 };
  for (const c of result.components) counts[componentStatus(c, result.findings)] += 1;
  const totalComponents = Math.max(1, result.components.length);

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

  const strip: { label: string; value: number; cls: string }[] = [
    { label: "Bahaya", value: counts.bahaya, cls: "verdict-bahaya" },
    { label: "Kemungkinan", value: counts.kemungkinan, cls: "verdict-kemungkinan" },
    { label: "Belum terverifikasi", value: counts.belum, cls: "verdict-belum" },
    { label: "Tidak terdampak", value: counts.aman, cls: "verdict-aman" },
    { label: "CVE terkonfirmasi", value: confirmed, cls: "" },
    { label: "Dieksploitasi (KEV)", value: kevCount, cls: kevCount ? "verdict-bahaya" : "" },
  ];

  const alert = alertOf(false, result);
  return (
    <section className="celah-rise" aria-label={`Laporan insiden ${result.target}`}>
      <p className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs uppercase tracking-[0.16em] text-[var(--dim)]">
        <BeaconDot level={alert} size="h-2.5 w-2.5" />
        <span>Laporan insiden · perimeter publik</span>
        <span className="tabular-nums normal-case tracking-normal">{formatTime(result.scannedAt)}</span>
        <span
          className="ml-auto rounded-full px-3 py-1 font-bold tracking-widest"
          style={{ color: ALERT[alert].color, background: ALERT[alert].bg }}
        >
          Ancaman {ALERT[alert].word}
        </span>
      </p>
      <div className="relative mt-6 inline-block max-w-full">
        <LockCorners color={ALERT[alert].color} />
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-2xl border border-[var(--border)] bg-[var(--surface-2)] px-4 py-3">
          <Favicon url={result.faviconUrl} target={result.target} />
          <span className="min-w-0">
            <span className="block font-mono text-[11px] uppercase tracking-[0.18em] text-[var(--dim)]">
              Target terkunci
            </span>
            <span className="evidence-text block font-mono text-xl font-bold leading-tight">{result.target}</span>
          </span>
          {result.pageTitle && <span className="text-[var(--dim)]">{result.pageTitle}</span>}
        </div>
      </div>
      <p className={`celah-stamp font-display pt-6 text-6xl font-extrabold leading-[0.95] sm:text-7xl verdict-${result.verdict}`} style={{ textShadow: "0 18px 44px color-mix(in srgb, currentColor 28%, transparent)" }}>
        {verdictWord(result.verdict)}
      </p>
      <p className="max-w-[640px] pt-4 text-lg leading-relaxed text-[var(--dim)]">{summary}</p>
      <div className="max-w-[520px] pt-7">
        <ThreatScale level={alert} />
      </div>
      {kevCount > 0 && (
        <p
          role="alert"
          className="alarm-glow mt-8 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-2xl bg-gradient-to-r from-[var(--danger)] to-[var(--accent)] px-5 py-4 font-semibold text-white"
        >
          <svg aria-hidden viewBox="0 0 24 24" className="h-6 w-6 shrink-0" fill="none">
            <path d="M12 3 L22 20 H2 Z" fill="rgba(255,255,255,0.18)" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
            <path d="M12 10 V14.5" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" />
            <circle cx="12" cy="17.4" r="1.3" fill="currentColor" />
          </svg>
          <span>
            {kevCount} CVE dieksploitasi aktif di dunia nyata (CISA KEV) — penyerang sudah
            memakai celah ini. Tindak hari ini juga.
          </span>
        </p>
      )}

      {/* Bar proporsi tersegmentasi dari hitungan komponen nyata */}
      <div
        className="relative mt-9 flex h-3.5 w-full overflow-hidden rounded-full bg-[var(--unknown-bg)] shadow-[inset_0_1px_4px_rgba(0,0,0,0.18)]"
        role="img"
        aria-label={`Proporsi komponen: ${counts.bahaya} bahaya, ${counts.kemungkinan} kemungkinan, ${counts.belum} belum terverifikasi, ${counts.aman} tidak terdampak`}
      >
        {(Object.keys(counts) as ComponentStatus[]).map((key) =>
          counts[key] > 0 ? (
            <span
              key={key}
              style={{ width: `${(counts[key] / totalComponents) * 100}%`, background: STATUS_COLOR[key] }}
              className="h-full transition-[width] duration-700"
            />
          ) : null,
        )}
      </div>
      <dl className="mt-6 grid grid-cols-3 gap-x-4 gap-y-6 rounded-3xl border border-[var(--border)] bg-[var(--surface-2)] px-6 py-6 sm:grid-cols-6">
        {strip.map((item) => (
          <div key={item.label}>
            <dd className={`font-display text-4xl font-extrabold tabular-nums leading-none ${item.cls}`}>{item.value}</dd>
            <dt className="pt-1 text-xs leading-tight text-[var(--dim)] sm:text-sm">{item.label}</dt>
          </div>
        ))}
      </dl>

      <dl className="grid grid-cols-2 gap-x-8 gap-y-5 pt-8 sm:grid-cols-4">
        {[
          ["URL final", result.finalUrl],
          ["Status HTTP", String(result.httpStatus)],
          ["Waktu scan", formatTime(result.scannedAt)],
          ["Durasi", formatDuration(result.durationMs)],
          ["Server", result.serverHeader ?? "tidak diumumkan"],
          ["Aset dirujuk", result.assetCount ? `${result.assetCount} aset` : "tidak tercatat"],
          ["Bukti aset diperiksa", result.assetChecksCount ? `${result.assetChecksCount} berkas` : "tidak ada"],
          ["Komponen terdeteksi", `${result.components.length} komponen`],
        ].map(([k, v]) => (
          <div key={k} className="min-w-0">
            <dt className="text-sm text-[var(--dim)]">{k}</dt>
            <dd className="evidence-text pt-0.5 font-mono text-sm font-semibold">{v}</dd>
          </div>
        ))}
      </dl>
      <div className="flex flex-wrap gap-3 pt-7">
        <button
          type="button"
          onClick={copySummary}
          className="lift-hover rounded-full border border-[var(--border)] bg-[var(--surface-2)] px-5 py-2.5 text-sm font-semibold hover:border-[var(--accent)]/50 hover:text-[var(--accent)]"
        >
          {copied ? "Ringkasan tersalin ✓" : "Salin ringkasan"}
        </button>
        <button
          type="button"
          onClick={downloadJson}
          className="lift-hover rounded-full border border-[var(--border)] bg-[var(--surface-2)] px-5 py-2.5 text-sm font-semibold hover:border-[var(--accent)]/50 hover:text-[var(--accent)]"
        >
          Unduh JSON
        </button>
      </div>

      {result.findings.length > 0 && (
        <>
          <SectionHeading
            aside={
              <span className="font-mono text-sm text-[var(--dim)]">
                {result.findings.length} jalur intrusi
                {kevCount > 0 ? <span className="verdict-bahaya font-bold"> · {kevCount} KEV aktif</span> : ""}
              </span>
            }
          >
            Temuan CVE
          </SectionHeading>
          <div className="space-y-4">
            {result.findings.map((f, i) => (
              <FindingRow key={`${f.component}-${f.cveId}`} finding={f} defaultOpen={i === 0} priority={i + 1} />
            ))}
          </div>
        </>
      )}

      <StackTable result={result} />
      <SurfaceSection result={result} />

      {result.notes.map((note) => (
        <p key={note} className="pt-4 text-sm text-[var(--dim)]">{note}</p>
      ))}
    </section>
  );
}

function DetailItem({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-3 border-t border-[var(--border)] py-3 first:border-t-0">
      <span className="w-28 shrink-0 text-sm text-[var(--dim)] sm:w-44">{label}</span>
      <span className="evidence-text min-w-0 flex-1 text-sm">{children}</span>
    </div>
  );
}

function CvssMeter({ value }: { value: number }) {
  const filled = Math.round(value);
  // Zona bahaya terbaca dari posisi segmen: 1-3 aman, 4-6 waspada, 7-8 tinggi, 9-10 kritis.
  const zone = (i: number) =>
    i >= 8 ? "var(--danger)" : i >= 6 ? "var(--accent)" : i >= 3 ? "var(--warning)" : "var(--safe)";
  return (
    <span className="flex items-center gap-2" role="img" aria-label={`CVSS ${value.toFixed(1)} dari 10${value >= 9 ? ", zona kritis" : value >= 7 ? ", zona tinggi" : ""}`}>
      <span className="flex gap-[2px]" aria-hidden>
        {Array.from({ length: 10 }, (_, i) => (
          <span
            key={i}
            className="w-[6px] rounded-full"
            style={{
              height: 6 + i * 1.1,
              background: zone(i),
              opacity: i < filled ? 1 : 0.18,
              boxShadow: i < filled && i >= 6 ? `0 0 6px ${zone(i)}` : undefined,
              alignSelf: "flex-end",
            }}
          />
        ))}
      </span>
      <span className="font-mono text-sm font-semibold">{value.toFixed(1)}</span>
      {value >= 9 && <span className="verdict-bahaya font-mono text-[11px] font-bold uppercase tracking-widest">kritis</span>}
    </span>
  );
}

function EpssMeter({ value }: { value: number }) {
  const color = value >= 0.5 ? "var(--danger)" : value >= 0.1 ? "var(--accent)" : "var(--warning)";
  return (
    <span className="flex items-center gap-2" role="img" aria-label={`EPSS ${value.toFixed(2)}${value >= 0.5 ? ", zona bahaya eksploitasi" : ""}`}>
      <span className="relative h-2 w-24 rounded-full bg-[var(--unknown-bg)]" aria-hidden>
        {/* Zona bahaya EPSS >= 0,50 ditandai garis batas */}
        <span className="absolute bottom-0 right-0 top-0 w-1/2 rounded-r-full bg-[var(--danger)] opacity-15" />
        <span className="absolute -bottom-[3px] -top-[3px] left-1/2 w-[2px] rounded bg-[var(--danger)] opacity-70" />
        <span className="relative block h-full rounded-full transition-[width] duration-700" style={{ width: `${Math.max(2, value * 100)}%`, background: color, boxShadow: `0 0 8px ${color}` }} />
      </span>
      <span className="font-mono text-sm font-semibold">{value.toFixed(2)}</span>
    </span>
  );
}

function FindingRow({ finding: f, defaultOpen, priority }: { finding: Finding; defaultOpen: boolean; priority: number }) {
  const confirmed = f.confidence === "terkonfirmasi";
  const actNow = f.kev || (priority === 1 && confirmed);
  return (
    <article
      className={`lift-hover overflow-hidden rounded-3xl border bg-[var(--surface-2)] ${f.kev ? "alarm-glow border-[var(--danger)]/50" : "border-[var(--border)]"}`}
    >
      <details open={defaultOpen} className="group">
        <summary className="cursor-pointer list-none px-6 py-6 transition-colors hover:bg-[var(--surface)] [&::-webkit-details-marker]:hidden">
          <span className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <FindingBranch finding={f} />
            {actNow && (
              <span className="rounded-md bg-[var(--danger)] px-2.5 py-1 font-mono text-[11px] font-bold uppercase tracking-widest text-white">
                Prioritas {String(priority).padStart(2, "0")} · tindak sekarang
              </span>
            )}
            <span className={`rounded-full px-3 py-1 text-xs font-bold uppercase tracking-wider ${confirmed ? "bg-[var(--danger-bg)] verdict-bahaya" : "bg-[var(--warning-bg)] verdict-kemungkinan"}`}>
              {confirmed ? "▲ Terkonfirmasi" : "◆ Kemungkinan"}
            </span>
            <span className="text-lg font-bold">
              {f.component} <span className="font-mono text-base font-semibold">{f.version}</span>
            </span>
            {f.kev && (
              <span className="rounded-full bg-gradient-to-r from-[var(--danger)] to-[var(--accent)] px-3 py-1 text-xs font-bold uppercase tracking-wider text-white shadow-[0_8px_20px_-8px_var(--danger)]">
                KEV · dieksploitasi aktif
              </span>
            )}
            <span className="ml-auto text-sm font-medium text-[var(--dim)] group-open:hidden">Detail +</span>
            <span className="ml-auto hidden text-sm font-medium text-[var(--dim)] group-open:inline">Tutup −</span>
          </span>
          <span className="block max-w-[760px] pt-2 text-base leading-relaxed">{f.summary}</span>
          <span className="flex flex-wrap items-center gap-x-6 gap-y-2 pt-3">
            <span className="font-mono text-sm font-semibold">{f.cveId}</span>
            {f.cvss !== null && (
              <span className="flex items-center gap-2 text-sm text-[var(--dim)]">
                CVSS{f.severityLabel ? ` ${f.severityLabel}` : ""} <CvssMeter value={f.cvss} />
              </span>
            )}
            {f.epss !== null && (
              <span className="flex items-center gap-2 text-sm text-[var(--dim)]">
                EPSS <EpssMeter value={f.epss} />
              </span>
            )}
            {f.fixedVersion && (
              <span className="text-sm">
                Perbaiki ke <span className="font-mono font-semibold text-[var(--safe)]">{f.fixedVersion}+</span>
              </span>
            )}
          </span>
        </summary>
        <div className="mx-4 mb-4 rounded-2xl border border-[var(--border)] bg-[var(--surface)] px-5 py-2 sm:mx-6 sm:mb-6">
          <DetailItem label="Bukti forensik">
            <span className="font-mono">{f.evidence}</span>
          </DetailItem>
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
            ) : (
              "skor tidak tersedia"
            )}
          </DetailItem>
          <DetailItem label="EPSS">
            {f.epss !== null ? (
              <>
                {f.epss.toFixed(3)} probabilitas eksploitasi 30 hari
                {f.epssPercentile !== null && <> · persentil {(f.epssPercentile * 100).toFixed(1).replace(".", ",")}</>}
              </>
            ) : (
              "tidak tersedia"
            )}
          </DetailItem>
          <DetailItem label="CISA KEV">
            {f.kev ? (
              <span className="verdict-bahaya font-semibold">
                Terdaftar, dieksploitasi aktif{f.kevDateAdded ? ` sejak ${formatDate(f.kevDateAdded)}` : ""}
              </span>
            ) : (
              "tidak terdaftar"
            )}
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
                    className="evidence-text font-mono text-[var(--accent)] underline decoration-[var(--border)] underline-offset-4"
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
    else if (sort === "lapisan") list.sort((a, b) => KIND_LABEL[a.c.kind].localeCompare(KIND_LABEL[b.c.kind]) || a.c.name.localeCompare(b.c.name));
    else list.sort((a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status] || a.c.name.localeCompare(b.c.name));
    return list;
  }, [result, sort]);

  return (
    <>
      <SectionHeading
        aside={
          <div className="flex gap-1.5 rounded-full border border-[var(--border)] bg-[var(--surface-2)] p-1.5" role="group" aria-label="Urutkan stack">
            {(["risiko", "nama", "lapisan"] as SortMode[]).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => setSort(mode)}
                aria-pressed={sort === mode}
                className={`rounded-full px-4 py-1.5 text-sm font-semibold capitalize transition ${
                  sort === mode
                    ? "bg-[var(--text)] text-[var(--ground)] shadow-[var(--shadow-lift)]"
                    : "text-[var(--dim)] hover:text-[var(--accent)]"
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
        <p className="py-6 text-[var(--dim)]">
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
            <tr className="text-sm text-[var(--dim)]">
              <th scope="col" className="py-3 pr-3 font-semibold">Komponen</th>
              <th scope="col" className="hidden py-3 pr-3 font-semibold sm:table-cell">Lapisan</th>
              <th scope="col" className="py-3 pr-3 font-semibold">Versi</th>
              <th scope="col" className="hidden py-3 pr-3 font-semibold md:table-cell">Keyakinan</th>
              <th scope="col" className="py-3 font-semibold">Status CVE</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ c, status }) => (
              <tr key={`${c.kind}-${c.name}`} className="border-t border-[var(--border)] align-top transition-colors hover:bg-[var(--surface-2)]">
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
                  <span className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-bold verdict-${status}`} style={{ background: status === "bahaya" ? "var(--danger-bg)" : status === "kemungkinan" ? "var(--warning-bg)" : status === "aman" ? "var(--safe-bg)" : "var(--unknown-bg)" }}>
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
            <span className="font-mono text-sm text-[var(--dim)]">
              header pertahanan {presentCount}/{headers.length}
              {presentCount < headers.length ? (
                <span className="verdict-kemungkinan font-bold"> · {headers.length - presentCount} celah</span>
              ) : (
                <span className="verdict-aman font-bold"> · lengkap</span>
              )}
            </span>
          ) : undefined
        }
      >
        Permukaan publik
      </SectionHeading>
      <div className="rounded-3xl border border-[var(--border)] bg-[var(--surface-2)] px-6 py-3">
        <DetailItem label="Sertifikat TLS">
          {!isHttps ? (
            <span className="verdict-bahaya font-semibold">Tidak ada — halaman dilayani lewat HTTP</span>
          ) : result.tls ? (
            <>
              {result.tls.issuer ?? "issuer tidak terbaca"}
              {result.tls.protocol ? ` · ${result.tls.protocol}` : ""}
              {result.tls.validTo && (
                <>
                  {" "}· kedaluwarsa {formatDate(result.tls.validTo)}
                  {result.tls.daysLeft !== null && (
                    <span className={result.tls.daysLeft < 30 ? "verdict-kemungkinan font-semibold" : ""}>
                      {" "}({result.tls.daysLeft >= 0 ? `sisa ${result.tls.daysLeft} hari` : `lewat ${-result.tls.daysLeft} hari`})
                    </span>
                  )}
                </>
              )}
              {!result.tls.authorized && (
                <span className="verdict-bahaya block font-semibold">Rantai sertifikat tidak terverifikasi</span>
              )}
            </>
          ) : (
            "tidak bisa diambil saat scan ini"
          )}
        </DetailItem>

        {headers.length > 0 && (
          <DetailItem label={`Header keamanan (${presentCount}/${headers.length})`}>
            <span className="flex flex-col gap-1.5">
              {headers.map((h) => (
                <span key={h.name}>
                  <span className={`mr-2 inline-block rounded-full px-2.5 py-0.5 text-xs font-bold ${h.present ? "bg-[var(--safe-bg)] text-[var(--safe)]" : "bg-[var(--warning-bg)] text-[var(--warning)]"}`}>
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
          {result.redirectChain.length <= 1 ? (
            "tidak ada redirect"
          ) : (
            <span className="flex flex-col gap-1 font-mono text-xs">
              {result.redirectChain.map((hop, i) => (
                <span key={`${hop.url}-${i}`} className="evidence-text">
                  {hop.status} · {hop.url}
                </span>
              ))}
            </span>
          )}
        </DetailItem>

        <DetailItem label="Script pihak ketiga">
          {result.thirdPartyScripts.length === 0 ? (
            "tidak ada yang terdeteksi"
          ) : (
            <span className="flex flex-col gap-1.5">
              {result.thirdPartyScripts.map((s) => (
                <span key={s.host}>
                  <span className="font-mono font-semibold">{s.host}</span> · {s.count} script · SRI {s.sriCount}/{s.count}
                  {s.sriCount < s.count && (
                    <span className="verdict-kemungkinan font-medium"> — sebagian tanpa Subresource Integrity</span>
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
