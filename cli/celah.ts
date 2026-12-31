#!/usr/bin/env bun
// CELAH CLI: thin client for a CELAH server, built for CI/CD gates.
// Usage: celah scan <domain> [--api URL] [--json] [--fail-on-kev] [--fail-on-cve]
// Exit codes: 0 = ok, 1 = threshold exceeded, 2 = usage/network error.

interface Finding {
  cveId: string;
  component: string;
  version: string;
  confidence: string;
  kev: boolean;
  cvss: number | null;
  fixedVersion: string | null;
}

interface ScanResponse {
  ok: boolean;
  // API errors are bilingual { id, en }; the CLI prints English.
  error?: string | { id: string; en: string };
  shareToken?: string | null;
  result?: {
    target: string;
    finalUrl: string;
    verdict: string;
    findings: Finding[];
    components: { name: string; version: string | null }[];
  };
}

const HELP = `CELAH CLI — scan a public domain for known CVEs

Usage:
  celah scan <domain> [--api URL] [--json] [--fail-on-kev] [--fail-on-cve]

Options:
  --api URL       CELAH server base URL (default: $CELAH_API or http://localhost:3000)
  --json          Print the full JSON report
  --fail-on-kev   Exit 1 if any finding is in CISA KEV (actively exploited)
  --fail-on-cve   Exit 1 if any confirmed/possible CVE finding exists
  -h, --help      Show this help

Exit codes: 0 ok, 1 threshold exceeded, 2 usage/network error.`;

function fail(message: string): never {
  console.error(`celah: ${message}`);
  process.exit(2);
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
  console.log(HELP);
  process.exit(args.length === 0 ? 2 : 0);
}
if (args[0] !== "scan") fail(`unknown command "${args[0]}". Try: celah scan <domain>`);

let target = "";
let api = process.env.CELAH_API ?? "http://localhost:3000";
let json = false;
let failOnKev = false;
let failOnCve = false;
for (let i = 1; i < args.length; i++) {
  const a = args[i]!;
  if (a === "--json") json = true;
  else if (a === "--fail-on-kev") failOnKev = true;
  else if (a === "--fail-on-cve") failOnCve = true;
  else if (a === "--api") {
    const next = args[++i];
    if (!next) fail("--api needs a URL");
    api = next;
  } else if (a.startsWith("--api=")) api = a.slice("--api=".length);
  else if (a.startsWith("-")) fail(`unknown option "${a}"`);
  else if (!target) target = a;
  else fail(`unexpected argument "${a}"`);
}
if (!target) fail("missing domain. Try: celah scan example.com");

const base = api.replace(/\/+$/, "");
let data: ScanResponse;
try {
  const res = await fetch(`${base}/api/scan`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ target }),
    signal: AbortSignal.timeout(180_000),
  });
  data = (await res.json().catch(() => ({}))) as ScanResponse;
  if (!res.ok || !data.ok || !data.result) {
    const serverError =
      typeof data.error === "string" ? data.error : (data.error?.en ?? data.error?.id);
    fail(serverError ?? `server replied HTTP ${res.status}`);
  }
} catch (e) {
  if (e instanceof Error && e.message.startsWith("celah:")) throw e;
  fail(`cannot reach CELAH server at ${base} (${e instanceof Error ? e.message : e})`);
}

const result = data!.result!;
const findings = result.findings ?? [];
const kevCount = findings.filter((f) => f.kev).length;

if (json) {
  console.log(JSON.stringify(data, null, 2));
} else {
  const verdictLabel: Record<string, string> = {
    danger: "DANGER",
    possible: "POSSIBLY AFFECTED",
    safe: "SAFE",
    unverified: "UNVERIFIED",
  };
  console.log(`CELAH scan: ${result.finalUrl}`);
  console.log(`Verdict: ${verdictLabel[result.verdict] ?? result.verdict}`);
  console.log(
    `Components: ${result.components.length} · Findings: ${findings.length} · KEV: ${kevCount}`,
  );
  for (const f of findings) {
    console.log(
      `  ${f.cveId}  ${f.component} ${f.version}` +
        `${f.cvss !== null ? `  CVSS ${f.cvss}` : ""}` +
        `${f.kev ? "  [KEV]" : ""}` +
        `${f.fixedVersion ? `  fixed in ${f.fixedVersion}` : ""}` +
        `  (${f.confidence === "confirmed" ? "confirmed" : "possible"})`,
    );
  }
  if (data!.shareToken) {
    console.log(`Report: ${base}/?report=${data!.shareToken} (temporary)`);
  }
}

if (failOnKev && kevCount > 0) process.exit(1);
if (failOnCve && findings.length > 0) process.exit(1);
process.exit(0);
