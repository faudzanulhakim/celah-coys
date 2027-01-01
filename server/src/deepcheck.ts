// CELAH deep check: the pentest-starter layer on top of CVE fingerprinting.
//
// Public mode reads only the public or site-referenced surface that the
// scan already fetched (plus one same-host http:// redirect probe). No
// WAF bypass, no impersonation, no brute force, no directory enumeration,
// no exploitation payloads, no port scan. Every finding carries severity,
// confidence, evidence, remediation, and a CWE and/or OWASP mapping, with
// bilingual server text { id, en } like the rest of the engine.
//
// Owner-only checks (exposed-file signatures, OPTIONS on referenced API
// endpoints) are gated by ownerChecksAllowed() and never run in public
// mode. Exposed-file results are redacted: existence + signature only,
// never file contents or secrets.

export interface LocalizedText {
  id: string;
  en: string;
}

function tx(id: string, en: string): LocalizedText {
  return { id, en };
}

export type PostureSeverity = "critical" | "high" | "medium" | "low" | "info";
export type PostureConfidence = "confirmed" | "possible" | "candidate";

export interface PostureFinding {
  id: string;
  category:
    | "https-tls"
    | "headers"
    | "cookies"
    | "cors"
    | "content"
    | "disclosure"
    | "secrets"
    | "dns-email"
    | "api-surface"
    | "owner-exposed"
    | "owner-api";
  severity: PostureSeverity;
  confidence: PostureConfidence;
  title: LocalizedText;
  evidence: LocalizedText;
  remediation: LocalizedText;
  cwe: string | null;
  owasp: string | null;
  // True only for findings produced by verified-owner checks.
  ownerOnly: boolean;
}

export interface PriorityItem {
  rank: number;
  kind: "cve" | "posture" | "subdomain";
  title: LocalizedText;
  reason: LocalizedText;
  severity: PostureSeverity;
  refId: string;
}

export interface DeepCheck {
  findings: PostureFinding[];
  priorityQueue: PriorityItem[];
  counts: Record<PostureSeverity, number>;
}

// Signals read from the homepage HTML the scan already fetched.
export interface PageSignals {
  forms: { action: string; method: string; hasPassword: boolean }[];
  blankLinksTotal: number;
  blankLinksUnsafe: number;
  thirdPartyStyles: { count: number; sriCount: number; hosts: string[] };
  disclosureMarkers: string[];
}

export interface SecretHit {
  kind: string;
  masked: string;
  source: LocalizedText;
  confidence: PostureConfidence;
}

export interface HttpRedirectInfo {
  checked: boolean;
  status: number | null;
  location: string | null;
  redirectsToHttps: boolean;
}

// Structural input: the scanner passes its PartialScan/ScanResult fields
// as-is; this module stays decoupled from scanner.ts types.
export interface DeepCheckInput {
  finalUrl: string;
  httpStatus: number;
  partialReport: boolean;
  securityHeaders: { name: string; present: boolean; value: string | null }[];
  tls: { daysLeft: number | null; authorized: boolean; protocol: string | null } | null;
  dns: {
    host: string;
    cname: string[];
    a: string[];
    aaaa: string[];
    mx: { exchange: string; priority: number }[];
    spf: string | null;
    spfAll: string | null;
    dmarc: string | null;
    dmarcPolicy: string | null;
    dmarcPct: number | null;
    caa: string[];
    dnssec: boolean | null;
  } | null;
  cookies: {
    name: string;
    secure: boolean;
    httpOnly: boolean;
    sameSite: string | null;
    path?: string | null;
    domain?: string | null;
  }[];
  cors: { checked: boolean; problem: boolean; allowOrigin: string | null; allowCredentials: boolean; note: LocalizedText } | null;
  mixedContent: { count: number; examples: string[] } | null;
  thirdPartyScripts: { host: string; count: number; sriCount: number; example: string }[];
  components: { name: string; kind: string; version: string | null; evidence: LocalizedText }[];
  serverHeader: string | null;
  xPoweredBy: string | null;
  publicSurface: {
    sourceMaps: { count: number; examples: string[] };
    apiReferences: { kind: string; method: string | null; url: string }[];
  } | null;
  pageSignals: PageSignals | null;
  secretHits: SecretHit[];
  httpRedirect: HttpRedirectInfo | null;
  // Findings already produced by verified-owner checks (empty in public mode).
  ownerFindings: PostureFinding[];
}

const SEVERITY_RANK: Record<PostureSeverity, number> = {
  critical: 5, high: 4, medium: 3, low: 2, info: 1,
};

function finding(
  partial: Omit<PostureFinding, "ownerOnly"> & { ownerOnly?: boolean },
): PostureFinding {
  return { ownerOnly: false, ...partial };
}

function headerValue(input: DeepCheckInput, name: string): string | null {
  const h = input.securityHeaders.find((x) => x.name === name);
  return h?.present ? (h.value ?? "") : null;
}

// ---------- Secret-pattern scan of already-fetched bundles ----------
// Distinctive shapes only. Full secrets are never stored or displayed:
// hits are masked to the first/last few characters. Public keys are not
// secrets: Stripe publishable keys (pk_live/pk_test) and Firebase web
// config apiKeys are deliberately not flagged.

export function maskSecret(value: string): string {
  if (value.length <= 8) return `${value.slice(0, 2)}…`;
  return `${value.slice(0, 4)}…${value.slice(-4)}`;
}

const SECRET_PATTERNS: {
  kind: string;
  rx: RegExp;
  confidence: PostureConfidence;
  skipIfContext?: RegExp;
}[] = [
  { kind: "private-key", rx: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g, confidence: "confirmed" },
  { kind: "aws-access-key-id", rx: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, confidence: "possible" },
  { kind: "stripe-secret-key", rx: /\b[rs]k_live_[0-9A-Za-z]{16,}\b/g, confidence: "confirmed" },
  { kind: "github-token", rx: /\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,}\b|\bgithub_pat_[0-9A-Za-z_]{40,}\b/g, confidence: "confirmed" },
  { kind: "slack-token", rx: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, confidence: "confirmed" },
  {
    kind: "google-api-key",
    rx: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    confidence: "candidate",
    // A Firebase web config apiKey is a public identifier, not a secret.
    skipIfContext: /apiKey\s*[:=]\s*['"]$/i,
  },
  { kind: "jwt", rx: /\beyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\b/g, confidence: "candidate" },
];

export function scanSecrets(text: string, source: LocalizedText): SecretHit[] {
  const hits: SecretHit[] = [];
  const seen = new Set<string>();
  for (const pattern of SECRET_PATTERNS) {
    pattern.rx.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = pattern.rx.exec(text)) !== null && hits.length < 20) {
      const value = m[0];
      if (pattern.skipIfContext) {
        const context = text.slice(Math.max(0, m.index - 80), m.index);
        if (pattern.skipIfContext.test(context)) continue;
      }
      const masked = pattern.kind === "private-key" ? "-----BEGIN … PRIVATE KEY-----" : maskSecret(value);
      const key = `${pattern.kind}|${masked}|${source.en}`;
      if (seen.has(key)) continue;
      seen.add(key);
      hits.push({ kind: pattern.kind, masked, source, confidence: pattern.confidence });
    }
  }
  return hits;
}

const SECRET_TITLES: Record<string, { title: LocalizedText; remediation: LocalizedText; severity: PostureSeverity }> = {
  "private-key": {
    severity: "critical",
    title: tx("Private key tertanam di bundle publik", "Private key embedded in a public bundle"),
    remediation: tx("Cabut dan rotasi key ini sekarang; private key tidak boleh pernah sampai ke browser. Pindahkan operasi penandatanganan ke server.", "Revoke and rotate this key now; a private key must never reach the browser. Move signing operations to the server."),
  },
  "aws-access-key-id": {
    severity: "high",
    title: tx("AWS access key ID di bundle publik", "AWS access key ID in a public bundle"),
    remediation: tx("Periksa apakah pasangan secret-nya ikut terekspos, rotasi kredensialnya, dan pindahkan panggilan AWS ke backend dengan IAM role.", "Check whether its secret pair is also exposed, rotate the credential, and move AWS calls to a backend with an IAM role."),
  },
  "stripe-secret-key": {
    severity: "critical",
    title: tx("Stripe secret key di bundle publik", "Stripe secret key in a public bundle"),
    remediation: tx("Roll secret key di dashboard Stripe sekarang. Di browser hanya publishable key (pk_) yang boleh ada.", "Roll the secret key in the Stripe dashboard now. Only the publishable key (pk_) may exist in the browser."),
  },
  "github-token": {
    severity: "critical",
    title: tx("Token GitHub di bundle publik", "GitHub token in a public bundle"),
    remediation: tx("Cabut token ini di GitHub sekarang dan audit aktivitasnya; token tidak boleh dikirim ke browser.", "Revoke this token on GitHub now and audit its activity; tokens must not ship to the browser."),
  },
  "slack-token": {
    severity: "high",
    title: tx("Token Slack di bundle publik", "Slack token in a public bundle"),
    remediation: tx("Cabut token ini di Slack dan rotasi; pindahkan integrasi Slack ke backend.", "Revoke this token in Slack and rotate it; move the Slack integration to a backend."),
  },
  "google-api-key": {
    severity: "medium",
    title: tx("Google API key di bundle publik (kandidat)", "Google API key in a public bundle (candidate)"),
    remediation: tx("Batasi key ini di Google Cloud Console: application restriction ke domainmu dan API restriction seminimal mungkin. Key Firebase web config adalah identifier publik dan tidak ditandai.", "Restrict this key in Google Cloud Console: an application restriction to your domain and the smallest possible API restriction. A Firebase web config key is a public identifier and is not flagged."),
  },
  "jwt": {
    severity: "medium",
    title: tx("JWT tertanam di bundle publik (kandidat)", "JWT embedded in a public bundle (candidate)"),
    remediation: tx("Periksa isi dan masa berlaku token ini. JWT sesi/akses tidak boleh ditanam statis di bundle; token publik jangka pendek harus dibatasi scope-nya.", "Inspect this token's claims and expiry. Session/access JWTs must not be baked into a bundle; short-lived public tokens must be narrowly scoped."),
  },
};

// ---------- Dangling-CNAME takeover candidates ----------
// A CNAME to a claimable third-party service with no A/AAAA answer is a
// takeover candidate, never a confirmed takeover: the service-side claim
// state cannot be proven from DNS alone.

const TAKEOVER_SUFFIXES = [
  "github.io", "herokuapp.com", "herokudns.com", "s3.amazonaws.com",
  "s3-website", "azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net",
  "cloudfront.net", "pantheonsite.io", "bitbucket.io", "ghost.io",
  "surge.sh", "netlify.app", "vercel.app", "fly.dev", "readthedocs.io",
  "zendesk.com", "freshdesk.com", "myshopify.com", "wpengine.com",
  "fastly.net", "azureedge.net", "blob.core.windows.net",
];

export function danglingCnameCandidate(
  cname: string[],
  a: string[],
  aaaa: string[],
): string | null {
  if (a.length > 0 || aaaa.length > 0) return null;
  for (const target of cname) {
    const host = target.replace(/\.$/, "").toLowerCase();
    if (TAKEOVER_SUFFIXES.some((s) => host === s || host.endsWith(`.${s}`) || host.includes(s))) {
      return host;
    }
  }
  return null;
}

// ---------- Verified-owner exposed-file signatures ----------
// Curated short list, checked only with owner authorization. A hit needs
// a content signature, so an SPA fallback (HTML 200 for every path) is
// not a false positive. Results are redacted by construction.

export interface ExposedFileCheck {
  path: string;
  label: LocalizedText;
  severity: PostureSeverity;
  signature: (body: string, bytes: Uint8Array) => boolean;
}

const notHtml = (body: string) => !/^\s*(?:<!doctype\s+html|<html[\s>])/i.test(body);

export const EXPOSED_FILE_CHECKS: ExposedFileCheck[] = [
  {
    path: "/.git/HEAD",
    label: tx("Repositori .git terekspos", "Exposed .git repository"),
    severity: "critical",
    signature: (body) => /^ref:\s+refs\//.test(body.trim()),
  },
  {
    path: "/.env",
    label: tx("File .env terekspos", "Exposed .env file"),
    severity: "critical",
    signature: (body) => notHtml(body) && /^[A-Z][A-Z0-9_]{1,60}\s*=\s*\S/m.test(body),
  },
  {
    path: "/.svn/entries",
    label: tx("Metadata .svn terekspos", "Exposed .svn metadata"),
    severity: "high",
    signature: (body) => notHtml(body) && /^\d+\s*\n/.test(body) && body.includes("dir"),
  },
  {
    path: "/.DS_Store",
    label: tx("File .DS_Store terekspos", "Exposed .DS_Store file"),
    severity: "medium",
    signature: (_body, bytes) =>
      bytes.length > 8 && bytes[4] === 0x42 && bytes[5] === 0x75 && bytes[6] === 0x64 && bytes[7] === 0x31, // "Bud1"
  },
  {
    path: "/backup.zip",
    label: tx("Arsip backup terekspos", "Exposed backup archive"),
    severity: "critical",
    signature: (_body, bytes) => bytes.length > 4 && bytes[0] === 0x50 && bytes[1] === 0x4b, // "PK"
  },
  {
    path: "/backup.sql",
    label: tx("Dump database terekspos", "Exposed database dump"),
    severity: "critical",
    signature: (body) => notHtml(body) && /(?:CREATE TABLE|INSERT INTO|-- (?:MySQL|PostgreSQL) dump)/i.test(body),
  },
  {
    path: "/config.php.bak",
    label: tx("Backup file konfigurasi terekspos", "Exposed config file backup"),
    severity: "critical",
    signature: (body) => body.includes("<?php"),
  },
  {
    path: "/wp-config.php.bak",
    label: tx("Backup wp-config terekspos", "Exposed wp-config backup"),
    severity: "critical",
    signature: (body) => body.includes("<?php") && /DB_(?:NAME|USER|PASSWORD)/.test(body),
  },
  {
    path: "/phpinfo.php",
    label: tx("Halaman phpinfo terekspos", "Exposed phpinfo page"),
    severity: "high",
    signature: (body) => /phpinfo\(\)|PHP Version \d/i.test(body) && /<title>phpinfo/i.test(body),
  },
  {
    path: "/server-status",
    label: tx("Halaman server-status terekspos", "Exposed server-status page"),
    severity: "medium",
    signature: (body) => /Apache Server Status/i.test(body),
  },
];

// The single gate for every owner-only check. Public mode never passes.
export function ownerChecksAllowed(partial: {
  deepScan?: boolean;
  ownerVerified?: unknown;
  partialReport?: boolean;
}): boolean {
  return Boolean(partial.deepScan && partial.ownerVerified && !partial.partialReport);
}

// ---------- Posture findings engine ----------

const SESSION_COOKIE_RX = /(?:sess|session|auth|token|login|sid|jwt|connect\.sid|laravel_session|PHPSESSID|JSESSIONID|ASP\.NET_SessionId)/i;

export function computePostureFindings(input: DeepCheckInput): PostureFinding[] {
  const out: PostureFinding[] = [];
  const finalUrl = (() => {
    try { return new URL(input.finalUrl); } catch { return null; }
  })();
  const isHttps = finalUrl?.protocol === "https:";
  const readable = !input.partialReport;

  // ----- HTTPS / TLS -----
  if (finalUrl && !isHttps) {
    out.push(finding({
      id: "https-served-over-http", category: "https-tls", severity: "high", confidence: "confirmed",
      title: tx("Halaman dilayani lewat HTTP", "Page served over HTTP"),
      evidence: tx(`URL akhir ${input.finalUrl} memakai http://`, `Final URL ${input.finalUrl} uses http://`),
      remediation: tx("Sajikan situs lewat HTTPS dan redirect permanen semua HTTP ke HTTPS.", "Serve the site over HTTPS and permanently redirect all HTTP to HTTPS."),
      cwe: "CWE-319", owasp: "A02:2021 Cryptographic Failures",
    }));
  } else if (input.httpRedirect?.checked && !input.httpRedirect.redirectsToHttps) {
    out.push(finding({
      id: "https-no-http-redirect", category: "https-tls", severity: "medium", confidence: "confirmed",
      title: tx("HTTP tidak redirect ke HTTPS", "HTTP does not redirect to HTTPS"),
      evidence: tx(
        `http://${finalUrl?.hostname}/ membalas HTTP ${input.httpRedirect.status ?? "?"}${input.httpRedirect.location ? ` ke ${input.httpRedirect.location}` : " tanpa redirect"}`,
        `http://${finalUrl?.hostname}/ answered HTTP ${input.httpRedirect.status ?? "?"}${input.httpRedirect.location ? ` to ${input.httpRedirect.location}` : " with no redirect"}`,
      ),
      remediation: tx("Redirect permanen (301/308) semua request HTTP ke HTTPS pada host yang sama.", "Permanently redirect (301/308) every HTTP request to HTTPS on the same host."),
      cwe: "CWE-319", owasp: "A02:2021 Cryptographic Failures",
    }));
  }
  if (isHttps) {
    const hsts = headerValue(input, "strict-transport-security");
    if (hsts === null) {
      out.push(finding({
        id: "https-hsts-missing", category: "https-tls", severity: "medium", confidence: "confirmed",
        title: tx("Header HSTS tidak ada", "HSTS header missing"),
        evidence: tx("Respons halaman utama tidak membawa Strict-Transport-Security", "The homepage response carries no Strict-Transport-Security"),
        remediation: tx("Tambahkan Strict-Transport-Security: max-age=31536000; includeSubDomains (preload setelah yakin semua subdomain HTTPS).", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains (preload only once every subdomain is HTTPS)."),
        cwe: "CWE-319", owasp: "A05:2021 Security Misconfiguration",
      }));
    } else {
      const maxAge = Number(hsts.match(/max-age\s*=\s*(\d+)/i)?.[1] ?? 0);
      const weak = maxAge < 15_552_000 || !/includeSubDomains/i.test(hsts);
      if (weak) {
        out.push(finding({
          id: "https-hsts-weak", category: "https-tls", severity: "low", confidence: "confirmed",
          title: tx("HSTS lemah", "Weak HSTS"),
          evidence: tx(`Strict-Transport-Security: ${hsts.slice(0, 160)}`, `Strict-Transport-Security: ${hsts.slice(0, 160)}`),
          remediation: tx("Naikkan max-age ke minimal 15552000 (180 hari) dan tambahkan includeSubDomains.", "Raise max-age to at least 15552000 (180 days) and add includeSubDomains."),
          cwe: "CWE-319", owasp: "A05:2021 Security Misconfiguration",
        }));
      }
    }
    if (input.tls) {
      if (input.tls.daysLeft !== null && input.tls.daysLeft < 0) {
        out.push(finding({
          id: "tls-cert-expired", category: "https-tls", severity: "critical", confidence: "confirmed",
          title: tx("Sertifikat TLS kedaluwarsa", "TLS certificate expired"),
          evidence: tx(`Sertifikat kedaluwarsa ${-input.tls.daysLeft} hari lalu`, `Certificate expired ${-input.tls.daysLeft} days ago`),
          remediation: tx("Perbarui sertifikat sekarang dan otomasi perpanjangan (ACME) dengan alert sebelum kedaluwarsa.", "Renew the certificate now and automate renewal (ACME) with pre-expiry alerts."),
          cwe: "CWE-295", owasp: "A02:2021 Cryptographic Failures",
        }));
      } else if (input.tls.daysLeft !== null && input.tls.daysLeft < 30) {
        out.push(finding({
          id: "tls-cert-expiring", category: "https-tls",
          severity: input.tls.daysLeft < 7 ? "high" : "medium", confidence: "confirmed",
          title: tx("Sertifikat TLS segera kedaluwarsa", "TLS certificate expiring soon"),
          evidence: tx(`Sisa masa sertifikat ${input.tls.daysLeft} hari`, `Certificate has ${input.tls.daysLeft} days left`),
          remediation: tx("Perbarui sertifikat dan pastikan perpanjangan otomatis berjalan.", "Renew the certificate and make sure automated renewal works."),
          cwe: "CWE-295", owasp: "A02:2021 Cryptographic Failures",
        }));
      }
      if (!input.tls.authorized && !(input.tls.daysLeft !== null && input.tls.daysLeft < 0)) {
        out.push(finding({
          id: "tls-cert-unverified", category: "https-tls", severity: "high", confidence: "possible",
          title: tx("Rantai sertifikat TLS tidak terverifikasi", "TLS certificate chain not verified"),
          evidence: tx("Probe TLS tidak bisa memverifikasi rantai sertifikat terhadap trust store", "The TLS probe could not verify the certificate chain against the trust store"),
          remediation: tx("Sajikan rantai sertifikat lengkap (leaf + intermediate) dari CA tepercaya.", "Serve the complete certificate chain (leaf + intermediates) from a trusted CA."),
          cwe: "CWE-295", owasp: "A02:2021 Cryptographic Failures",
        }));
      }
    }
    if (input.mixedContent && input.mixedContent.count > 0) {
      out.push(finding({
        id: "https-mixed-content", category: "https-tls", severity: "medium", confidence: "confirmed",
        title: tx("Mixed content di halaman HTTPS", "Mixed content on the HTTPS page"),
        evidence: tx(
          `${input.mixedContent.count} subresource http://, mis. ${input.mixedContent.examples[0] ?? ""}`,
          `${input.mixedContent.count} http:// subresources, e.g. ${input.mixedContent.examples[0] ?? ""}`,
        ),
        remediation: tx("Muat semua subresource lewat HTTPS; tambahkan Content-Security-Policy: upgrade-insecure-requests sebagai jaring pengaman.", "Load every subresource over HTTPS; add Content-Security-Policy: upgrade-insecure-requests as a safety net."),
        cwe: "CWE-319", owasp: "A02:2021 Cryptographic Failures",
      }));
    }
  }

  // ----- Security headers -----
  if (input.securityHeaders.length > 0) {
    const csp = headerValue(input, "content-security-policy");
    if (csp === null) {
      out.push(finding({
        id: "headers-csp-missing", category: "headers", severity: "medium", confidence: "confirmed",
        title: tx("Content-Security-Policy tidak ada", "Content-Security-Policy missing"),
        evidence: tx("Respons halaman utama tidak membawa Content-Security-Policy", "The homepage response carries no Content-Security-Policy"),
        remediation: tx("Mulai dari Content-Security-Policy-Report-Only, lalu tegakkan default-src 'self' dengan pengecualian seperlunya.", "Start with Content-Security-Policy-Report-Only, then enforce default-src 'self' with only the exceptions you need."),
        cwe: "CWE-693", owasp: "A05:2021 Security Misconfiguration",
      }));
    } else {
      const directives = new Map<string, string>();
      for (const part of csp.split(";")) {
        const [name, ...rest] = part.trim().split(/\s+/);
        if (name) directives.set(name.toLowerCase(), rest.join(" "));
      }
      const scriptSrc = directives.get("script-src") ?? directives.get("default-src") ?? "";
      if (/'unsafe-inline'/.test(scriptSrc)) {
        out.push(finding({
          id: "headers-csp-unsafe-inline", category: "headers", severity: "medium", confidence: "confirmed",
          title: tx("CSP mengizinkan script inline", "CSP allows inline scripts"),
          evidence: tx(`script-src/default-src memuat 'unsafe-inline': ${scriptSrc.slice(0, 160)}`, `script-src/default-src contains 'unsafe-inline': ${scriptSrc.slice(0, 160)}`),
          remediation: tx("Pindahkan script inline ke file eksternal atau pakai nonce/hash per respons; hapus 'unsafe-inline'.", "Move inline scripts to external files or use per-response nonces/hashes; drop 'unsafe-inline'."),
          cwe: "CWE-79", owasp: "A03:2021 Injection",
        }));
      }
      if (/'unsafe-eval'/.test(scriptSrc)) {
        out.push(finding({
          id: "headers-csp-unsafe-eval", category: "headers", severity: "medium", confidence: "confirmed",
          title: tx("CSP mengizinkan eval", "CSP allows eval"),
          evidence: tx(`script-src/default-src memuat 'unsafe-eval': ${scriptSrc.slice(0, 160)}`, `script-src/default-src contains 'unsafe-eval': ${scriptSrc.slice(0, 160)}`),
          remediation: tx("Hapus 'unsafe-eval'; ganti eval/new Function dengan parser atau bundel yang dikompilasi di build.", "Remove 'unsafe-eval'; replace eval/new Function with parsers or build-time compilation."),
          cwe: "CWE-95", owasp: "A03:2021 Injection",
        }));
      }
      if (/(?:^|\s)\*(?:\s|$)/.test(scriptSrc) || /(?:^|\s)https?:(?:\s|$)/.test(scriptSrc)) {
        out.push(finding({
          id: "headers-csp-wildcard", category: "headers", severity: "medium", confidence: "confirmed",
          title: tx("CSP script-src terlalu longgar", "CSP script-src is too permissive"),
          evidence: tx(`script-src/default-src: ${scriptSrc.slice(0, 160)}`, `script-src/default-src: ${scriptSrc.slice(0, 160)}`),
          remediation: tx("Sebutkan host script secara eksplisit; wildcard/scheme-source meniadakan perlindungan CSP.", "Name script hosts explicitly; wildcard/scheme sources nullify CSP protection."),
          cwe: "CWE-693", owasp: "A05:2021 Security Misconfiguration",
        }));
      }
      if (!directives.has("object-src") && !directives.has("default-src")) {
        out.push(finding({
          id: "headers-csp-no-object-src", category: "headers", severity: "low", confidence: "confirmed",
          title: tx("CSP tanpa object-src/default-src", "CSP without object-src/default-src"),
          evidence: tx("Kebijakan tidak membatasi plugin/object sama sekali", "The policy does not restrict plugins/objects at all"),
          remediation: tx("Tambahkan object-src 'none' dan base-uri 'self'.", "Add object-src 'none' and base-uri 'self'."),
          cwe: "CWE-693", owasp: "A05:2021 Security Misconfiguration",
        }));
      }
    }
    const xfo = headerValue(input, "x-frame-options");
    const frameAncestors = csp?.match(/frame-ancestors[^;]*/i)?.[0] ?? null;
    if (xfo === null && !frameAncestors) {
      out.push(finding({
        id: "headers-clickjacking", category: "headers", severity: "medium", confidence: "confirmed",
        title: tx("Tidak ada perlindungan clickjacking", "No clickjacking protection"),
        evidence: tx("Tidak ada X-Frame-Options maupun CSP frame-ancestors", "Neither X-Frame-Options nor CSP frame-ancestors is present"),
        remediation: tx("Tambahkan Content-Security-Policy: frame-ancestors 'self' (dan X-Frame-Options: SAMEORIGIN untuk browser lama).", "Add Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for older browsers)."),
        cwe: "CWE-1021", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    const nosniff = headerValue(input, "x-content-type-options");
    if (nosniff === null || !/nosniff/i.test(nosniff)) {
      out.push(finding({
        id: "headers-nosniff-missing", category: "headers", severity: "low", confidence: "confirmed",
        title: tx("X-Content-Type-Options: nosniff tidak ada", "X-Content-Type-Options: nosniff missing"),
        evidence: tx("Header tidak ada atau nilainya bukan nosniff", "The header is absent or its value is not nosniff"),
        remediation: tx("Tambahkan X-Content-Type-Options: nosniff di semua respons.", "Add X-Content-Type-Options: nosniff to every response."),
        cwe: "CWE-693", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    const referrer = headerValue(input, "referrer-policy");
    if (referrer === null) {
      out.push(finding({
        id: "headers-referrer-missing", category: "headers", severity: "low", confidence: "confirmed",
        title: tx("Referrer-Policy tidak ada", "Referrer-Policy missing"),
        evidence: tx("Respons halaman utama tidak membawa Referrer-Policy", "The homepage response carries no Referrer-Policy"),
        remediation: tx("Tambahkan Referrer-Policy: strict-origin-when-cross-origin.", "Add Referrer-Policy: strict-origin-when-cross-origin."),
        cwe: "CWE-200", owasp: "A05:2021 Security Misconfiguration",
      }));
    } else if (/unsafe-url/i.test(referrer)) {
      out.push(finding({
        id: "headers-referrer-unsafe", category: "headers", severity: "medium", confidence: "confirmed",
        title: tx("Referrer-Policy: unsafe-url", "Referrer-Policy: unsafe-url"),
        evidence: tx(`Referrer-Policy: ${referrer.slice(0, 120)}`, `Referrer-Policy: ${referrer.slice(0, 120)}`),
        remediation: tx("Ganti dengan strict-origin-when-cross-origin agar URL penuh (termasuk token di query) tidak bocor ke pihak ketiga.", "Switch to strict-origin-when-cross-origin so full URLs (including query tokens) do not leak to third parties."),
        cwe: "CWE-200", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    if (headerValue(input, "permissions-policy") === null) {
      out.push(finding({
        id: "headers-permissions-missing", category: "headers", severity: "info", confidence: "confirmed",
        title: tx("Permissions-Policy tidak ada", "Permissions-Policy missing"),
        evidence: tx("Respons halaman utama tidak membawa Permissions-Policy", "The homepage response carries no Permissions-Policy"),
        remediation: tx("Matikan fitur browser yang tidak dipakai, mis. Permissions-Policy: camera=(), microphone=(), geolocation=().", "Disable unused browser features, e.g. Permissions-Policy: camera=(), microphone=(), geolocation=()."),
        cwe: "CWE-693", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    if (headerValue(input, "cross-origin-opener-policy") === null) {
      out.push(finding({
        id: "headers-coop-missing", category: "headers", severity: "low", confidence: "confirmed",
        title: tx("Cross-Origin-Opener-Policy tidak ada", "Cross-Origin-Opener-Policy missing"),
        evidence: tx("Respons halaman utama tidak membawa Cross-Origin-Opener-Policy", "The homepage response carries no Cross-Origin-Opener-Policy"),
        remediation: tx("Tambahkan Cross-Origin-Opener-Policy: same-origin bila alur popup/OAuth memungkinkan.", "Add Cross-Origin-Opener-Policy: same-origin where popup/OAuth flows allow it."),
        cwe: "CWE-693", owasp: "A05:2021 Security Misconfiguration",
      }));
    } else if (headerValue(input, "cross-origin-embedder-policy") === null) {
      out.push(finding({
        id: "headers-coep-missing", category: "headers", severity: "info", confidence: "confirmed",
        title: tx("Cross-Origin-Embedder-Policy tidak ada", "Cross-Origin-Embedder-Policy missing"),
        evidence: tx("COOP terpasang tetapi COEP tidak; isolasi cross-origin belum penuh", "COOP is set but COEP is not; cross-origin isolation is incomplete"),
        remediation: tx("Tambahkan Cross-Origin-Embedder-Policy: require-corp atau credentialless bila aset pihak ketiga mendukung.", "Add Cross-Origin-Embedder-Policy: require-corp or credentialless where third-party assets allow it."),
        cwe: "CWE-693", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
  }

  // ----- Cookies -----
  for (const cookie of input.cookies) {
    const sessionLike = SESSION_COOKIE_RX.test(cookie.name);
    if (cookie.name.startsWith("__Host-") && (!cookie.secure || (cookie.path !== null && cookie.path !== undefined && cookie.path !== "/") || cookie.domain)) {
      out.push(finding({
        id: `cookies-host-prefix-${cookie.name}`, category: "cookies", severity: "medium", confidence: "confirmed",
        title: tx(`Cookie ${cookie.name} menyalahi prefix __Host-`, `Cookie ${cookie.name} violates the __Host- prefix`),
        evidence: tx(
          `__Host- mewajibkan Secure, Path=/, tanpa Domain; teramati Secure=${cookie.secure}, Path=${cookie.path ?? "?"}, Domain=${cookie.domain ?? "-"}`,
          `__Host- requires Secure, Path=/, and no Domain; observed Secure=${cookie.secure}, Path=${cookie.path ?? "?"}, Domain=${cookie.domain ?? "-"}`,
        ),
        remediation: tx("Perbaiki atributnya atau ganti nama cookie; browser menolak cookie __Host- yang tidak memenuhi syarat.", "Fix the attributes or rename the cookie; browsers reject non-conforming __Host- cookies."),
        cwe: "CWE-565", owasp: "A05:2021 Security Misconfiguration",
      }));
      continue;
    }
    if (cookie.name.startsWith("__Secure-") && !cookie.secure) {
      out.push(finding({
        id: `cookies-secure-prefix-${cookie.name}`, category: "cookies", severity: "medium", confidence: "confirmed",
        title: tx(`Cookie ${cookie.name} menyalahi prefix __Secure-`, `Cookie ${cookie.name} violates the __Secure- prefix`),
        evidence: tx("__Secure- mewajibkan flag Secure; flag tidak ada", "__Secure- requires the Secure flag; it is absent"),
        remediation: tx("Tambahkan flag Secure atau ganti nama cookie.", "Add the Secure flag or rename the cookie."),
        cwe: "CWE-565", owasp: "A05:2021 Security Misconfiguration",
      }));
      continue;
    }
    if (isHttps && !cookie.secure) {
      out.push(finding({
        id: `cookies-no-secure-${cookie.name}`, category: "cookies",
        severity: sessionLike ? "high" : "low", confidence: "confirmed",
        title: tx(`Cookie ${cookie.name} tanpa flag Secure`, `Cookie ${cookie.name} without the Secure flag`),
        evidence: tx(
          sessionLike ? "Cookie mirip sesi dikirim juga lewat HTTP" : "Cookie dikirim juga lewat HTTP",
          sessionLike ? "A session-like cookie is also sent over HTTP" : "The cookie is also sent over HTTP",
        ),
        remediation: tx("Tambahkan flag Secure pada cookie ini.", "Add the Secure flag to this cookie."),
        cwe: "CWE-614", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    if (sessionLike && !cookie.httpOnly) {
      out.push(finding({
        id: `cookies-no-httponly-${cookie.name}`, category: "cookies", severity: "medium", confidence: "confirmed",
        title: tx(`Cookie sesi ${cookie.name} tanpa HttpOnly`, `Session cookie ${cookie.name} without HttpOnly`),
        evidence: tx("Cookie mirip sesi bisa dibaca JavaScript halaman", "A session-like cookie is readable by page JavaScript"),
        remediation: tx("Tambahkan HttpOnly agar XSS tidak bisa mencuri cookie sesi.", "Add HttpOnly so XSS cannot steal the session cookie."),
        cwe: "CWE-1004", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    if (sessionLike && !cookie.sameSite) {
      out.push(finding({
        id: `cookies-no-samesite-${cookie.name}`, category: "cookies", severity: "low", confidence: "confirmed",
        title: tx(`Cookie sesi ${cookie.name} tanpa SameSite`, `Session cookie ${cookie.name} without SameSite`),
        evidence: tx("Tidak ada atribut SameSite pada cookie mirip sesi", "No SameSite attribute on a session-like cookie"),
        remediation: tx("Tetapkan SameSite=Lax (atau Strict bila alur memungkinkan) dan tetap pakai token anti-CSRF.", "Set SameSite=Lax (or Strict where flows allow) and keep anti-CSRF tokens."),
        cwe: "CWE-352", owasp: "A01:2021 Broken Access Control",
      }));
    }
    if (/^none$/i.test(cookie.sameSite ?? "") && !cookie.secure) {
      out.push(finding({
        id: `cookies-samesite-none-insecure-${cookie.name}`, category: "cookies", severity: "medium", confidence: "confirmed",
        title: tx(`Cookie ${cookie.name} SameSite=None tanpa Secure`, `Cookie ${cookie.name} SameSite=None without Secure`),
        evidence: tx("SameSite=None mewajibkan Secure; browser modern menolak kombinasi ini", "SameSite=None requires Secure; modern browsers reject this combination"),
        remediation: tx("Tambahkan Secure, atau turunkan SameSite ke Lax/Strict.", "Add Secure, or lower SameSite to Lax/Strict."),
        cwe: "CWE-565", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
  }

  // ----- CORS (homepage only in public mode) -----
  if (input.cors?.checked && input.cors.problem) {
    const reflected = input.cors.allowOrigin !== null && input.cors.allowOrigin !== "*";
    out.push(finding({
      id: "cors-unsafe", category: "cors",
      severity: input.cors.allowCredentials ? "high" : "medium", confidence: "confirmed",
      title: reflected
        ? tx("CORS memantulkan origin asing", "CORS reflects a foreign origin")
        : tx("CORS wildcard bersama kredensial", "CORS wildcard with credentials"),
      evidence: input.cors.note,
      remediation: tx("Izinkan hanya origin tepercaya secara eksplisit; jangan pantulkan Origin dan jangan gabungkan * dengan Allow-Credentials.", "Allow only explicitly trusted origins; never reflect Origin and never combine * with Allow-Credentials."),
      cwe: "CWE-942", owasp: "A05:2021 Security Misconfiguration",
    }));
  } else if (input.cors?.checked && input.cors.allowOrigin === "*") {
    out.push(finding({
      id: "cors-wildcard", category: "cors", severity: "info", confidence: "confirmed",
      title: tx("CORS wildcard di halaman utama", "CORS wildcard on the homepage"),
      evidence: tx("Access-Control-Allow-Origin: * tanpa kredensial", "Access-Control-Allow-Origin: * without credentials"),
      remediation: tx("Pastikan tidak ada data sensitif di respons ini; batasi origin bila ada.", "Make sure this response carries nothing sensitive; restrict origins if it does."),
      cwe: "CWE-942", owasp: "A05:2021 Security Misconfiguration",
    }));
  }

  // ----- Content / forms -----
  if (readable) {
    const scriptTotal = input.thirdPartyScripts.reduce((n, t) => n + t.count, 0);
    const scriptSri = input.thirdPartyScripts.reduce((n, t) => n + t.sriCount, 0);
    if (scriptTotal > scriptSri) {
      out.push(finding({
        id: "content-script-sri", category: "content", severity: "medium", confidence: "confirmed",
        title: tx("Script pihak ketiga tanpa SRI", "Third-party scripts without SRI"),
        evidence: tx(
          `SRI hanya pada ${scriptSri}/${scriptTotal} script pihak ketiga (${input.thirdPartyScripts.map((t) => t.host).slice(0, 4).join(", ")})`,
          `SRI on only ${scriptSri}/${scriptTotal} third-party scripts (${input.thirdPartyScripts.map((t) => t.host).slice(0, 4).join(", ")})`,
        ),
        remediation: tx("Tambahkan integrity + crossorigin pada script CDN, atau self-host asetnya.", "Add integrity + crossorigin to CDN scripts, or self-host the assets."),
        cwe: "CWE-353", owasp: "A08:2021 Software and Data Integrity Failures",
      }));
    }
    const styles = input.pageSignals?.thirdPartyStyles;
    if (styles && styles.count > styles.sriCount) {
      out.push(finding({
        id: "content-style-sri", category: "content", severity: "low", confidence: "confirmed",
        title: tx("Stylesheet pihak ketiga tanpa SRI", "Third-party stylesheets without SRI"),
        evidence: tx(
          `SRI hanya pada ${styles.sriCount}/${styles.count} stylesheet pihak ketiga (${styles.hosts.slice(0, 4).join(", ")})`,
          `SRI on only ${styles.sriCount}/${styles.count} third-party stylesheets (${styles.hosts.slice(0, 4).join(", ")})`,
        ),
        remediation: tx("Tambahkan integrity + crossorigin pada stylesheet CDN, atau self-host asetnya.", "Add integrity + crossorigin to CDN stylesheets, or self-host the assets."),
        cwe: "CWE-353", owasp: "A08:2021 Software and Data Integrity Failures",
      }));
    }
    const signals = input.pageSignals;
    if (signals && signals.blankLinksUnsafe > 0) {
      out.push(finding({
        id: "content-blank-noopener", category: "content", severity: "low", confidence: "confirmed",
        title: tx("target=_blank tanpa noopener", "target=_blank without noopener"),
        evidence: tx(
          `${signals.blankLinksUnsafe}/${signals.blankLinksTotal} tautan target=_blank tanpa rel=noopener`,
          `${signals.blankLinksUnsafe}/${signals.blankLinksTotal} target=_blank links without rel=noopener`,
        ),
        remediation: tx("Tambahkan rel=\"noopener noreferrer\" pada tautan target=_blank.", "Add rel=\"noopener noreferrer\" to target=_blank links."),
        cwe: "CWE-1022", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    for (const form of signals?.forms ?? []) {
      let actionUrl: URL | null = null;
      try { actionUrl = new URL(form.action, input.finalUrl); } catch { actionUrl = null; }
      if (form.hasPassword && /^get$/i.test(form.method)) {
        out.push(finding({
          id: `content-password-get-${form.action}`, category: "content", severity: "high", confidence: "confirmed",
          title: tx("Field password di form GET", "Password field in a GET form"),
          evidence: tx(`Form method=GET ke ${form.action} memuat field password`, `GET form to ${form.action} contains a password field`),
          remediation: tx("Ganti method form login menjadi POST lewat HTTPS; password di URL bocor ke log dan riwayat.", "Make the login form POST over HTTPS; passwords in URLs leak into logs and history."),
          cwe: "CWE-359", owasp: "A04:2021 Insecure Design",
        }));
      } else if (actionUrl?.protocol === "http:") {
        out.push(finding({
          id: `content-form-http-${form.action}`, category: "content",
          severity: form.hasPassword ? "high" : "medium", confidence: "confirmed",
          title: tx("Form mengirim ke HTTP", "Form posts over HTTP"),
          evidence: tx(`Form ${form.method.toUpperCase()} ke ${form.action}`, `Form ${form.method.toUpperCase()} to ${form.action}`),
          remediation: tx("Arahkan action form ke HTTPS.", "Point the form action at HTTPS."),
          cwe: "CWE-319", owasp: "A02:2021 Cryptographic Failures",
        }));
      } else if (actionUrl && finalUrl && actionUrl.hostname !== finalUrl.hostname) {
        out.push(finding({
          id: `content-form-external-${form.action}`, category: "content",
          severity: form.hasPassword ? "high" : "info", confidence: "confirmed",
          title: tx("Form mengirim ke host eksternal", "Form posts to an external host"),
          evidence: tx(`Form ${form.method.toUpperCase()} ke ${actionUrl.hostname}${form.hasPassword ? " memuat field password" : ""}`, `Form ${form.method.toUpperCase()} to ${actionUrl.hostname}${form.hasPassword ? " contains a password field" : ""}`),
          remediation: tx(
            form.hasPassword
              ? "Password tidak boleh dikirim ke host pihak ketiga; proses login di domain sendiri."
              : "Pastikan host tujuan memang penyedia formulir yang disengaja.",
            form.hasPassword
              ? "Passwords must not be sent to a third-party host; process logins on your own domain."
              : "Confirm the destination host is an intended form provider.",
          ),
          cwe: form.hasPassword ? "CWE-359" : "CWE-200", owasp: "A04:2021 Insecure Design",
        }));
      }
    }
  }

  // ----- Information disclosure -----
  if (input.serverHeader && /\d+\.\d+/.test(input.serverHeader)) {
    out.push(finding({
      id: "disclosure-server-banner", category: "disclosure", severity: "info", confidence: "confirmed",
      title: tx("Banner versi server terekspos", "Server version banner exposed"),
      evidence: tx(`Header Server: ${input.serverHeader}`, `Server header: ${input.serverHeader}`),
      remediation: tx("Sembunyikan versi dari banner (server_tokens off / ServerTokens Prod); ini mengurangi fingerprinting, bukan pengganti patch.", "Hide the version from the banner (server_tokens off / ServerTokens Prod); this reduces fingerprinting, it does not replace patching."),
      cwe: "CWE-200", owasp: "A05:2021 Security Misconfiguration",
    }));
  }
  if (input.xPoweredBy && /\d+\.\d+/.test(input.xPoweredBy)) {
    out.push(finding({
      id: "disclosure-powered-by", category: "disclosure", severity: "info", confidence: "confirmed",
      title: tx("X-Powered-By menyebut versi", "X-Powered-By states a version"),
      evidence: tx(`Header X-Powered-By: ${input.xPoweredBy}`, `X-Powered-By header: ${input.xPoweredBy}`),
      remediation: tx("Matikan header X-Powered-By (expose_php=Off / app.disable('x-powered-by')).", "Disable the X-Powered-By header (expose_php=Off / app.disable('x-powered-by'))."),
      cwe: "CWE-200", owasp: "A05:2021 Security Misconfiguration",
    }));
  }
  const sourceMaps = input.publicSurface?.sourceMaps;
  if (sourceMaps && sourceMaps.count > 0) {
    out.push(finding({
      id: "disclosure-source-maps", category: "disclosure", severity: "low", confidence: "confirmed",
      title: tx("Source map publik dirujuk bundle", "Public source maps referenced by bundles"),
      evidence: tx(
        `${sourceMaps.count} source map terbaca, mis. ${sourceMaps.examples[0] ?? ""}`,
        `${sourceMaps.count} readable source maps, e.g. ${sourceMaps.examples[0] ?? ""}`,
      ),
      remediation: tx("Jangan deploy source map produksi, atau batasi aksesnya; source asli memudahkan pemetaan logika dan endpoint.", "Do not deploy production source maps, or restrict access; original sources ease mapping logic and endpoints."),
      cwe: "CWE-540", owasp: "A05:2021 Security Misconfiguration",
    }));
  }
  for (const marker of input.pageSignals?.disclosureMarkers ?? []) {
    const known: Record<string, { title: LocalizedText; severity: PostureSeverity }> = {
      "directory-listing": {
        severity: "medium",
        title: tx("Marker directory listing di halaman terambil", "Directory-listing marker in a fetched page"),
      },
      "debug-error": {
        severity: "medium",
        title: tx("Marker error/debug di halaman terambil", "Debug/error marker in a fetched page"),
      },
    };
    const entry = known[marker];
    if (!entry) continue;
    out.push(finding({
      id: `disclosure-${marker}`, category: "disclosure", severity: entry.severity, confidence: "possible",
      title: entry.title,
      evidence: tx(
        "Pola khas terdeteksi di halaman yang sudah diambil scan ini; tidak ada path baru yang ditebak",
        "A characteristic pattern was detected in a page this scan already fetched; no new path was guessed",
      ),
      remediation: tx("Matikan directory listing dan mode debug/error verbose di produksi.", "Disable directory listing and verbose debug/error mode in production."),
      cwe: "CWE-548", owasp: "A05:2021 Security Misconfiguration",
    }));
  }

  // ----- Secret patterns in already-fetched bundles -----
  for (const hit of input.secretHits) {
    const meta = SECRET_TITLES[hit.kind];
    if (!meta) continue;
    out.push(finding({
      id: `secrets-${hit.kind}-${hit.masked}`, category: "secrets",
      severity: meta.severity, confidence: hit.confidence,
      title: meta.title,
      evidence: tx(
        `Pola ${hit.kind} di ${hit.source.id}: ${hit.masked} (diredaksi; nilai penuh tidak disimpan)`,
        `${hit.kind} pattern in ${hit.source.en}: ${hit.masked} (redacted; the full value is never stored)`,
      ),
      remediation: meta.remediation,
      cwe: "CWE-798", owasp: "A07:2021 Identification and Authentication Failures",
    }));
  }

  // ----- DNS / email posture -----
  const dns = input.dns;
  if (dns) {
    if (!dns.dmarc) {
      out.push(finding({
        id: "dns-dmarc-missing", category: "dns-email", severity: "medium", confidence: "confirmed",
        title: tx("DMARC tidak ada", "DMARC missing"),
        evidence: tx(`Tidak ada record DMARC untuk domain ini${dns.mx.length > 0 ? " padahal MX terpasang" : ""}`, `No DMARC record for this domain${dns.mx.length > 0 ? " although MX is present" : ""}`),
        remediation: tx("Terbitkan DMARC mulai p=none untuk monitoring, lalu naikkan ke quarantine/reject.", "Publish DMARC starting at p=none for monitoring, then raise it to quarantine/reject."),
        cwe: "CWE-290", owasp: "A05:2021 Security Misconfiguration",
      }));
    } else if (dns.dmarcPolicy === "none") {
      out.push(finding({
        id: "dns-dmarc-none", category: "dns-email", severity: "low", confidence: "confirmed",
        title: tx("DMARC masih p=none", "DMARC still p=none"),
        evidence: tx(`DMARC: ${dns.dmarc.slice(0, 160)}`, `DMARC: ${dns.dmarc.slice(0, 160)}`),
        remediation: tx("Setelah laporan DMARC bersih, naikkan policy ke quarantine lalu reject.", "Once DMARC reports are clean, raise the policy to quarantine then reject."),
        cwe: "CWE-290", owasp: "A05:2021 Security Misconfiguration",
      }));
    } else if (dns.dmarcPct !== null && dns.dmarcPct < 100) {
      out.push(finding({
        id: "dns-dmarc-pct", category: "dns-email", severity: "info", confidence: "confirmed",
        title: tx("DMARC pct di bawah 100", "DMARC pct below 100"),
        evidence: tx(`DMARC p=${dns.dmarcPolicy} pct=${dns.dmarcPct}`, `DMARC p=${dns.dmarcPolicy} pct=${dns.dmarcPct}`),
        remediation: tx("Naikkan pct ke 100 setelah rollout policy terbukti aman.", "Raise pct to 100 once the policy rollout is proven safe."),
        cwe: "CWE-290", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    if (!dns.spf) {
      out.push(finding({
        id: "dns-spf-missing", category: "dns-email", severity: "medium", confidence: "confirmed",
        title: tx("SPF tidak ada", "SPF missing"),
        evidence: tx("Tidak ada record SPF untuk domain ini", "No SPF record for this domain"),
        remediation: tx("Terbitkan SPF yang menyebut pengirim sah dan akhiri dengan -all (atau v=spf1 -all bila domain tidak mengirim email).", "Publish SPF naming legitimate senders and ending in -all (or v=spf1 -all if the domain sends no mail)."),
        cwe: "CWE-290", owasp: "A05:2021 Security Misconfiguration",
      }));
    } else if (dns.spfAll === "+") {
      out.push(finding({
        id: "dns-spf-plus-all", category: "dns-email", severity: "high", confidence: "confirmed",
        title: tx("SPF +all mengizinkan siapa pun", "SPF +all authorizes everyone"),
        evidence: tx(`SPF: ${dns.spf.slice(0, 160)}`, `SPF: ${dns.spf.slice(0, 160)}`),
        remediation: tx("Ganti +all dengan -all; +all meniadakan perlindungan SPF sepenuhnya.", "Replace +all with -all; +all nullifies SPF protection entirely."),
        cwe: "CWE-290", owasp: "A05:2021 Security Misconfiguration",
      }));
    } else if (dns.spfAll === "~" || dns.spfAll === "?") {
      out.push(finding({
        id: "dns-spf-softfail", category: "dns-email", severity: "low", confidence: "confirmed",
        title: tx(`SPF ${dns.spfAll}all belum tegas`, `SPF ${dns.spfAll}all is not strict`),
        evidence: tx(`SPF: ${dns.spf.slice(0, 160)}`, `SPF: ${dns.spf.slice(0, 160)}`),
        remediation: tx("Setelah semua pengirim sah terdaftar, akhiri SPF dengan -all.", "Once every legitimate sender is listed, end SPF with -all."),
        cwe: "CWE-290", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    if (dns.caa.length === 0) {
      out.push(finding({
        id: "dns-caa-missing", category: "dns-email", severity: "low", confidence: "confirmed",
        title: tx("Record CAA tidak ada", "CAA record missing"),
        evidence: tx("Tidak ada record CAA; CA mana pun boleh menerbitkan sertifikat untuk domain ini", "No CAA record; any CA may issue certificates for this domain"),
        remediation: tx("Terbitkan CAA yang membatasi penerbitan ke CA yang kamu pakai, plus iodef untuk laporan.", "Publish CAA restricting issuance to the CAs you use, plus an iodef contact."),
        cwe: "CWE-295", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    if (dns.dnssec === false) {
      out.push(finding({
        id: "dns-dnssec-off", category: "dns-email", severity: "info", confidence: "possible",
        title: tx("DNSSEC tidak terdeteksi aktif", "DNSSEC not detected as active"),
        evidence: tx("Resolver DoH tidak memvalidasi DNSSEC untuk domain ini", "The DoH resolver did not validate DNSSEC for this domain"),
        remediation: tx("Aktifkan DNSSEC di registrar/provider DNS bila didukung.", "Enable DNSSEC at the registrar/DNS provider where supported."),
        cwe: "CWE-350", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
    const dangling = danglingCnameCandidate(dns.cname, dns.a, dns.aaaa);
    if (dangling) {
      out.push(finding({
        id: "dns-dangling-cname", category: "dns-email", severity: "high", confidence: "candidate",
        title: tx("Kandidat dangling CNAME (takeover)", "Dangling CNAME candidate (takeover)"),
        evidence: tx(
          `${dns.host} CNAME ke ${dangling} tanpa jawaban A/AAAA. Ini kandidat, bukan takeover terkonfirmasi: status klaim di layanan tujuan tidak bisa dibuktikan dari DNS saja`,
          `${dns.host} CNAMEs to ${dangling} with no A/AAAA answer. This is a candidate, not a confirmed takeover: the claim state at the destination service cannot be proven from DNS alone`,
        ),
        remediation: tx("Periksa apakah resource di layanan tujuan masih milikmu; bila tidak, hapus record CNAME ini atau klaim ulang resourcenya.", "Check whether the destination resource is still yours; if not, delete this CNAME record or reclaim the resource."),
        cwe: "CWE-350", owasp: "A05:2021 Security Misconfiguration",
      }));
    }
  }

  // ----- API surface from references only -----
  const refs = input.publicSurface?.apiReferences ?? [];
  if (refs.length > 0) {
    const graphql = refs.filter((r) => r.kind === "graphql");
    const websocket = refs.filter((r) => r.kind === "websocket");
    const openapi = refs.filter((r) => /openapi|swagger/i.test(r.url));
    if (graphql.length > 0) {
      out.push(finding({
        id: "api-graphql-referenced", category: "api-surface", severity: "info", confidence: "confirmed",
        title: tx("Endpoint GraphQL dirujuk situs", "GraphQL endpoint referenced by the site"),
        evidence: tx(
          `${graphql.map((r) => r.url).slice(0, 3).join(", ")} — hanya dari referensi; endpoint tidak dipanggil dan introspeksi tidak dilakukan`,
          `${graphql.map((r) => r.url).slice(0, 3).join(", ")} — from references only; the endpoint was not called and no introspection was performed`,
        ),
        remediation: tx("Matikan introspeksi di produksi, batasi kedalaman/kompleksitas query, dan otorisasi per field.", "Disable introspection in production, limit query depth/complexity, and authorize per field."),
        cwe: "CWE-200", owasp: "API8:2023 Security Misconfiguration",
      }));
    }
    if (websocket.length > 0) {
      out.push(finding({
        id: "api-websocket-referenced", category: "api-surface", severity: "info", confidence: "confirmed",
        title: tx("Endpoint WebSocket dirujuk situs", "WebSocket endpoint referenced by the site"),
        evidence: tx(
          `${websocket.map((r) => r.url).slice(0, 3).join(", ")} — hanya dari referensi; koneksi tidak dibuka`,
          `${websocket.map((r) => r.url).slice(0, 3).join(", ")} — from references only; no connection was opened`,
        ),
        remediation: tx("Validasi Origin dan autentikasi saat upgrade WebSocket; otorisasi per pesan.", "Validate Origin and authentication on WebSocket upgrade; authorize per message."),
        cwe: "CWE-1385", owasp: "API8:2023 Security Misconfiguration",
      }));
    }
    if (openapi.length > 0) {
      out.push(finding({
        id: "api-openapi-referenced", category: "api-surface", severity: "low", confidence: "confirmed",
        title: tx("Dokumen OpenAPI/Swagger dirujuk situs", "OpenAPI/Swagger document referenced by the site"),
        evidence: tx(
          `${openapi.map((r) => r.url).slice(0, 3).join(", ")} — hanya dari referensi; dokumen tidak diambil`,
          `${openapi.map((r) => r.url).slice(0, 3).join(", ")} — from references only; the document was not fetched`,
        ),
        remediation: tx("Pastikan skema API publik tidak membocorkan endpoint internal/admin; batasi UI Swagger di produksi.", "Make sure the public API schema does not leak internal/admin endpoints; restrict Swagger UI in production."),
        cwe: "CWE-200", owasp: "API8:2023 Security Misconfiguration",
      }));
    }
    if (refs.length >= 5) {
      const hosts = [...new Set(refs.map((r) => {
        try { return new URL(r.url).hostname; } catch { return r.url; }
      }))];
      out.push(finding({
        id: "api-surface-grouped", category: "api-surface", severity: "info", confidence: "confirmed",
        title: tx("Permukaan API terpetakan dari referensi", "API surface mapped from references"),
        evidence: tx(
          `${refs.length} referensi endpoint di ${hosts.length} host (${hosts.slice(0, 4).join(", ")}); tidak ada endpoint yang dipanggil di mode publik`,
          `${refs.length} endpoint references across ${hosts.length} hosts (${hosts.slice(0, 4).join(", ")}); no endpoint was called in public mode`,
        ),
        remediation: tx("Inventarisasi endpoint ini di pengujian manual berizin: autentikasi, otorisasi per objek, dan rate limit.", "Inventory these endpoints in authorized manual testing: authentication, per-object authorization, and rate limits."),
        cwe: null, owasp: "API9:2023 Improper Inventory Management",
      }));
    }
  }
  if (input.httpStatus === 401) {
    out.push(finding({
      id: "api-auth-hint", category: "api-surface", severity: "info", confidence: "confirmed",
      title: tx("Permukaan meminta autentikasi", "Surface requires authentication"),
      evidence: tx("Halaman utama membalas HTTP 401", "The homepage answered HTTP 401"),
      remediation: tx("Uji alur autentikasi secara manual dengan izin: lockout, MFA, dan sesi.", "Test the authentication flow manually with authorization: lockout, MFA, and sessions."),
      cwe: null, owasp: "A07:2021 Identification and Authentication Failures",
    }));
  }

  // Owner/carried findings merge without duplicating a recomputed id.
  for (const carried of input.ownerFindings) {
    if (!out.some((f) => f.id === carried.id)) out.push(carried);
  }
  out.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.category.localeCompare(b.category) ||
      a.id.localeCompare(b.id),
  );
  return out;
}

// ---------- Pentest priority queue ----------
// One ordered "test these first" list across CVE findings (KEV/EPSS/
// severity), posture findings, and interesting subdomains. Separate from
// the surface score, which stays a posture summary.

export interface PriorityCve {
  id: string;
  component: string;
  version: string;
  cveId: string;
  cvss: number | null;
  kev: boolean;
  epss: number | null;
  confidence: string;
}

export interface PrioritySubdomain {
  name: string;
  interesting?: boolean;
  interestReasons?: LocalizedText[];
}

export function buildPriorityQueue(
  cves: PriorityCve[],
  posture: PostureFinding[],
  subdomains: PrioritySubdomain[] | null,
  limit = 12,
): PriorityItem[] {
  const scored: { score: number; item: Omit<PriorityItem, "rank"> }[] = [];
  for (const f of cves) {
    const confirmed = f.confidence === "confirmed";
    const score =
      (f.kev ? 1000 : 0) +
      (confirmed ? 300 : 120) +
      (f.cvss ?? 0) * 20 +
      (f.epss ?? 0) * 150;
    scored.push({
      score,
      item: {
        kind: "cve",
        refId: f.id,
        severity: f.kev || (f.cvss ?? 0) >= 9 ? "critical" : (f.cvss ?? 0) >= 7 ? "high" : (f.cvss ?? 0) >= 4 ? "medium" : "low",
        title: tx(`${f.component} ${f.version} — ${f.cveId}`, `${f.component} ${f.version} — ${f.cveId}`),
        reason: tx(
          `${f.kev ? "Aktif dieksploitasi (CISA KEV). " : ""}${confirmed ? "Versi terkonfirmasi terdampak" : "Kemungkinan terdampak (bukti banner/medium)"}${f.cvss !== null ? `, CVSS ${f.cvss.toFixed(1)}` : ""}${f.epss !== null ? `, EPSS ${f.epss.toFixed(2)}` : ""}. Verifikasi dan patch lebih dulu.`,
          `${f.kev ? "Actively exploited (CISA KEV). " : ""}${confirmed ? "Confirmed affected version" : "Possibly affected (banner/medium evidence)"}${f.cvss !== null ? `, CVSS ${f.cvss.toFixed(1)}` : ""}${f.epss !== null ? `, EPSS ${f.epss.toFixed(2)}` : ""}. Verify and patch first.`,
        ),
      },
    });
  }
  const postureScore: Record<PostureSeverity, number> = {
    critical: 900, high: 650, medium: 420, low: 220, info: 90,
  };
  for (const f of posture) {
    scored.push({
      score: postureScore[f.severity] + (f.confidence === "confirmed" ? 40 : f.confidence === "possible" ? 15 : 0),
      item: {
        kind: "posture",
        refId: f.id,
        severity: f.severity,
        title: f.title,
        reason: tx(
          `${f.evidence.id} Perbaikan: ${f.remediation.id}`,
          `${f.evidence.en} Fix: ${f.remediation.en}`,
        ),
      },
    });
  }
  for (const sub of subdomains ?? []) {
    if (!sub.interesting) continue;
    const reasons = sub.interestReasons ?? [];
    scored.push({
      score: 560 + reasons.length * 40,
      item: {
        kind: "subdomain",
        refId: sub.name,
        severity: "medium",
        title: tx(`Subdomain menarik: ${sub.name}`, `Interesting subdomain: ${sub.name}`),
        reason: tx(
          `${reasons.map((r) => r.id).join("; ") || "ditandai menarik dari fakta publik"}. Scan penuh subdomain ini untuk inventaris dan CVE-nya.`,
          `${reasons.map((r) => r.en).join("; ") || "flagged interesting from public facts"}. Run a full scan of this subdomain for its inventory and CVEs.`,
        ),
      },
    });
  }
  return scored
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((entry, i) => ({ rank: i + 1, ...entry.item }));
}

export function computeDeepCheck(
  input: DeepCheckInput,
  cves: PriorityCve[],
  subdomains: PrioritySubdomain[] | null,
): DeepCheck {
  const findings = computePostureFindings(input);
  const counts: Record<PostureSeverity, number> = {
    critical: 0, high: 0, medium: 0, low: 0, info: 0,
  };
  for (const f of findings) counts[f.severity] += 1;
  return {
    findings,
    priorityQueue: buildPriorityQueue(cves, findings, subdomains),
    counts,
  };
}
