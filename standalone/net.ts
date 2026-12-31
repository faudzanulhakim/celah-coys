// DNS resolution + TLS probe for the standalone CELAH server.
// The TLS probe is pinned to a validated public address with the real
// hostname as SNI.

import { lookup } from "node:dns/promises";
import { connect } from "node:tls";
import type { TlsInfo } from "../server/src/scanner";

export async function resolveDns(hostname: string): Promise<string[]> {
  const rows = await lookup(hostname, { all: true });
  return rows.map((r) => r.address);
}

function isBlockedHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":")) return true; // IP literals are not probed
  return !host.includes(".");
}

function isPlaceholder(ip: string): boolean {
  return (
    /^198\.(18|19)\./.test(ip) && process.env.CELAH_ALLOW_PROXY_PLACEHOLDER === "1"
  );
}

function isPrivate(ip: string): boolean {
  const lower = ip.toLowerCase();
  if (lower.includes(":")) {
    return (
      lower === "::1" ||
      lower === "::" ||
      /^fe[89ab]/.test(lower) ||
      lower.startsWith("fc") ||
      lower.startsWith("fd") ||
      lower.startsWith("ff")
    );
  }
  const [a = 0, b = 0] = lower.split(".").map(Number);
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a >= 224
  );
}

export async function tlsProbe(hostname: string, address?: string | null): Promise<TlsInfo | null> {
  if (isBlockedHost(hostname)) return null;
  let addresses: string[] = [];
  try {
    addresses = await resolveDns(hostname);
  } catch {
    if (!address) return null;
  }
  if (addresses.length === 0 || addresses.some((ip) => !isPlaceholder(ip) && isPrivate(ip))) {
    return null;
  }
  // Pin to a validated address. When resolution only yields an egress
  // proxy placeholder, the real address is unknown: the probe is
  // honestly abandoned instead of falling back to the hostname.
  // The DoH IP (from fetchDnsSurface) is revalidated here: only a public
  // non-placeholder IPv4 may be pinned, with the real hostname as SNI.
  const pinnedFromDoh =
    address && /^\d+\.\d+\.\d+\.\d+$/.test(address) && !isPlaceholder(address) && !isPrivate(address)
      ? address
      : null;
  const pinned = pinnedFromDoh ?? addresses.find((ip) => !isPlaceholder(ip));
  if (!pinned) return null;
  return await new Promise<TlsInfo | null>((resolve) => {
    const socket = connect(
      { host: pinned, port: 443, servername: hostname, rejectUnauthorized: false, timeout: 8000 },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
          const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
          const flat = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);
          const issuerParts = [flat(cert.issuer?.O), flat(cert.issuer?.CN)].filter(Boolean);
          resolve({
            issuer: issuerParts.length ? [...new Set(issuerParts)].join(" · ") : null,
            subject: flat(cert.subject?.CN) ?? null,
            validFrom: validFrom && !Number.isNaN(validFrom.getTime()) ? validFrom.toISOString() : null,
            validTo: validTo && !Number.isNaN(validTo.getTime()) ? validTo.toISOString() : null,
            daysLeft:
              validTo && !Number.isNaN(validTo.getTime())
                ? Math.floor((validTo.getTime() - Date.now()) / 86_400_000)
                : null,
            protocol: socket.getProtocol(),
            authorized: socket.authorized,
            san: (cert.subjectaltname ?? "")
              .split(/,\s*/)
              .map((entry) => entry.replace(/^DNS:/i, "").trim())
              .filter(Boolean)
              .slice(0, 12),
            cipher: (() => {
              const c = socket.getCipher();
              return c?.name ? `${c.name}${c.version ? ` (${c.version})` : ""}` : null;
            })(),
          });
        } catch {
          resolve(null);
        } finally {
          socket.end();
        }
      },
    );
    socket.on("timeout", () => {
      socket.destroy();
      resolve(null);
    });
    socket.on("error", () => resolve(null));
  });
}
