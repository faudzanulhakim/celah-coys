// Kemampuan host CELAH: resolusi DNS untuk validasi anti-SSRF, dan probe
// sertifikat TLS target publik yang sudah lolos validasi fetch halaman utama.

import { lookup } from "node:dns/promises";
import { connect } from "node:tls";
import { definePrivilegedContracts, definePrivilegedHandlers, z } from "@hatch/space-sdk";

export const privileged = definePrivilegedContracts({
  dnsLookup: {
    request: z.object({ hostname: z.string().min(1).max(253) }),
    response: z.object({
      addresses: z.array(z.string()),
      error: z.string().nullable(),
    }),
    timeoutMs: 10000,
  },
  tlsProbe: {
    request: z.object({ hostname: z.string().min(1).max(253) }),
    response: z.object({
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
      error: z.string().nullable(),
    }),
    timeoutMs: 12000,
  },
});

function isBlockedHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":")) return true; // IP literal tidak di-probe
  return !host.includes(".");
}

export const privilegedHandlers = definePrivilegedHandlers(privileged, {
  dnsLookup: async ({ hostname }) => {
    try {
      const rows = await lookup(hostname, { all: true });
      return { addresses: rows.map((r) => r.address), error: null };
    } catch (e) {
      return { addresses: [], error: e instanceof Error ? e.message : "DNS gagal" };
    }
  },
  tlsProbe: async ({ hostname }) => {
    if (isBlockedHost(hostname)) return { tls: null, error: "Host tidak di-probe." };
    let addresses: string[];
    try {
      addresses = (await lookup(hostname, { all: true })).map((r) => r.address);
    } catch {
      return { tls: null, error: "Hostname tidak bisa di-resolve untuk probe TLS." };
    }
    const isPlaceholder = (ip: string) => /^198\.(18|19)\./.test(ip);
    const isPrivate = (ip: string) => {
      const lower = ip.toLowerCase();
      if (lower.includes(":")) {
        return lower === "::1" || lower === "::" || /^fe[89ab]/.test(lower) || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("ff");
      }
      const [a = 0, b = 0] = lower.split(".").map(Number);
      return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
    };
    if (addresses.length === 0 || addresses.some((ip) => !isPlaceholder(ip) && isPrivate(ip))) {
      return { tls: null, error: "Hostname mengarah ke alamat non-publik, probe TLS ditolak." };
    }
    // Pin ke alamat tervalidasi. Bila resolusi hanya memberi placeholder proxy
    // egress, alamat asli tidak diketahui: probe dibatalkan, bukan fallback hostname.
    const pinned = addresses.find((ip) => !isPlaceholder(ip));
    if (!pinned) return { tls: null, error: "Alamat publik target tidak bisa dipin untuk probe TLS." };
    return await new Promise((resolve) => {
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
              tls: {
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
              },
              error: null,
            });
          } catch (e) {
            resolve({ tls: null, error: e instanceof Error ? e.message : "Sertifikat tidak terbaca" });
          } finally {
            socket.end();
          }
        },
      );
      socket.on("timeout", () => {
        socket.destroy();
        resolve({ tls: null, error: "Probe TLS timeout." });
      });
      socket.on("error", (e) => resolve({ tls: null, error: e.message }));
    });
  },
});
