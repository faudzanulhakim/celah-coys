// Real headless rendering for standalone CELAH: system Chromium driven
// directly over the Chrome DevTools Protocol (no new dependency — leaner
// than playwright-core, and the image only adds system Chromium).
// Optional via CELAH_RENDER=1.
//
// Safety: the exact honest CELAH user agent, no impersonation, no WAF
// bypass. Every browser request is intercepted (Fetch domain) and
// validated with the same anti-SSRF guard as safeFetch before being let
// through; non-public hosts/IPs are blocked. Total time limit, request
// count limit, downloads denied, no clicks/form submits — only load the
// homepage, wait for a brief network idle, read the DOM/globals, done.

import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  CELAH_USER_AGENT,
  assertPublicRenderUrl,
  type DnsResolver,
  type RenderProbe,
} from "../server/src/scanner";

export interface RenderOutcome {
  probe: RenderProbe;
  requests: number;
  blockedRequests: number;
}

export const RENDER_MAX_REQUESTS = 120;
export const RENDER_TIMEOUT_MS = 20_000;

export function renderEnabled(): boolean {
  return process.env.CELAH_RENDER === "1";
}

export function chromiumPath(): string | null {
  const fromEnv = process.env.CELAH_CHROMIUM_PATH?.trim();
  if (fromEnv) return fromEnv;
  for (const candidate of [
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
  ]) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

// Pure guard for tests: may this render request URL be let through?
export async function renderRequestAllowed(
  rawUrl: string,
  resolve: DnsResolver,
): Promise<boolean> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return false;
  }
  // data:/blob: never touch the network; about:blank is the start page.
  if (url.protocol === "data:" || url.protocol === "blob:" || rawUrl === "about:blank") {
    return true;
  }
  try {
    await assertPublicRenderUrl(url, resolve);
    return true;
  } catch {
    return false;
  }
}

const PROBE_EXPRESSION = `(() => {
  const w = window;
  const assets = [];
  try {
    for (const e of performance.getEntriesByType("resource")) {
      if (assets.length >= 200) break;
      assets.push(e.name);
    }
  } catch {}
  const versionOf = (v) => (typeof v === "string" && /^\\d+\\.\\d+\\.\\d+/.test(v) ? v : null);
  return {
    finalUrl: location.href,
    title: document.title || null,
    ngVersion: document.querySelector("[ng-version]")?.getAttribute("ng-version") || null,
    reactVersion: versionOf(w.React?.version),
    reactRoot: Boolean(document.querySelector("[data-reactroot]")) ||
      [...document.querySelectorAll("body *")].slice(0, 400).some((el) =>
        Object.keys(el).some((k) => k.startsWith("__reactContainer") || k.startsWith("__reactFiber"))),
    vueVersion: versionOf(w.Vue?.version),
    vueApp: Boolean(document.querySelector("[data-v-app]")) || "__VUE__" in w,
    nextData: Boolean(document.getElementById("__NEXT_DATA__")) || "__next_f" in w || "__NEXT_DATA__" in w,
    nuxtApp: "__NUXT__" in w || "__nuxt_app_ctx__" in w,
    svelteMarkers: Boolean(document.querySelector("[data-svelte-h]")) || "__sveltekit" in w,
    alpineVersion: versionOf(w.Alpine?.version),
    jqueryVersion: versionOf(w.jQuery?.fn?.jquery || w.$?.fn?.jquery),
    angularGlobal: "ng" in w || "getAllAngularRootElements" in w,
    assets,
  };
})()`;

interface CdpMessage {
  id?: number;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { message?: string };
}

export async function renderPage(
  targetUrl: string,
  resolve: DnsResolver,
  opts?: { timeoutMs?: number; maxRequests?: number; chromium?: string },
): Promise<RenderOutcome> {
  const chromium = opts?.chromium ?? chromiumPath();
  if (!chromium) {
    throw new Error("Chromium not found (install chromium or set CELAH_CHROMIUM_PATH).");
  }
  const timeoutMs = opts?.timeoutMs ?? RENDER_TIMEOUT_MS;
  const maxRequests = opts?.maxRequests ?? RENDER_MAX_REQUESTS;
  const userDataDir = mkdtempSync(join(tmpdir(), "celah-render-"));
  const proc = Bun.spawn(
    [
      chromium,
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--no-first-run",
      "--disable-extensions",
      "--mute-audio",
      `--user-agent=${CELAH_USER_AGENT}`,
      "--remote-debugging-port=0",
      `--user-data-dir=${userDataDir}`,
      "about:blank",
    ],
    { stdout: "ignore", stderr: "ignore" },
  );
  let requests = 0;
  let blockedRequests = 0;
  try {
    // Chromium writes the CDP port to DevToolsActivePort in the user-data-dir.
    let port = 0;
    const portDeadline = Date.now() + 10_000;
    while (Date.now() < portDeadline) {
      try {
        const text = readFileSync(join(userDataDir, "DevToolsActivePort"), "utf8");
        port = Number(text.split("\n")[0]);
        if (port > 0) break;
      } catch {
        await Bun.sleep(100);
      }
    }
    if (!port) throw new Error("Headless Chromium did not open a CDP port.");
    const targets = (await (
      await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(5_000) })
    ).json()) as { type?: string; webSocketDebuggerUrl?: string }[];
    const page = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
    if (!page?.webSocketDebuggerUrl) throw new Error("CDP page target not found.");

    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise<void>((resolveOpen, rejectOpen) => {
      ws.onopen = () => resolveOpen();
      ws.onerror = () => rejectOpen(new Error("CDP connection failed."));
    });
    let nextId = 1;
    const pending = new Map<number, { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }>();
    let loadFired = false;
    let lastActivityAt = Date.now();
    const send = (method: string, params: Record<string, unknown> = {}) =>
      new Promise<Record<string, unknown>>((resolveSend, rejectSend) => {
        const id = nextId++;
        pending.set(id, { resolve: resolveSend, reject: rejectSend });
        ws.send(JSON.stringify({ id, method, params }));
      });
    ws.onmessage = (event) => {
      let msg: CdpMessage;
      try {
        msg = JSON.parse(String(event.data)) as CdpMessage;
      } catch {
        return;
      }
      if (msg.id !== undefined) {
        const waiter = pending.get(msg.id);
        if (waiter) {
          pending.delete(msg.id);
          if (msg.error) waiter.reject(new Error(msg.error.message ?? "CDP error"));
          else waiter.resolve(msg.result ?? {});
        }
        return;
      }
      if (msg.method === "Page.loadEventFired") {
        loadFired = true;
        lastActivityAt = Date.now();
      }
      if (msg.method === "Fetch.requestPaused") {
        lastActivityAt = Date.now();
        const params = msg.params as {
          requestId: string;
          request: { url: string; method: string };
          resourceType?: string;
        };
        void (async () => {
          requests++;
          const overLimit = requests > maxRequests;
          const allowed =
            !overLimit && (await renderRequestAllowed(params.request.url, resolve));
          if (!allowed) {
            blockedRequests++;
            await send("Fetch.failRequest", {
              requestId: params.requestId,
              errorReason: "BlockedByClient",
            }).catch(() => undefined);
          } else {
            await send("Fetch.continueRequest", { requestId: params.requestId }).catch(
              () => undefined,
            );
          }
        })();
      }
    };

    const deadline = Date.now() + timeoutMs;
    const withDeadline = async <T>(promise: Promise<T>, label: string): Promise<T> => {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error(`Render exceeded the ${Math.round(timeoutMs / 1000)}s limit (${label}).`);
      return Promise.race([
        promise,
        Bun.sleep(remaining).then(() => {
          throw new Error(`Render exceeded the ${Math.round(timeoutMs / 1000)}s limit (${label}).`);
        }),
      ]);
    };

    await withDeadline(send("Page.enable"), "Page.enable");
    await withDeadline(send("Network.enable"), "Network.enable");
    await withDeadline(
      send("Emulation.setUserAgentOverride", { userAgent: CELAH_USER_AGENT }),
      "setUserAgentOverride",
    );
    // Downloads denied: rendering never downloads target files.
    await send("Page.setDownloadBehavior", { behavior: "deny" }).catch(() => undefined);
    await withDeadline(
      send("Fetch.enable", { patterns: [{ urlPattern: "*", requestStage: "Request" }] }),
      "Fetch.enable",
    );
    const nav = await withDeadline(send("Page.navigate", { url: targetUrl }), "navigate");
    if (typeof nav.errorText === "string" && nav.errorText) {
      throw new Error(`Render failed to load the page: ${nav.errorText}`);
    }
    // Wait for load + a brief network idle (800 ms with no new request),
    // staying inside the total time limit. No clicks, no form submits.
    while (Date.now() < deadline) {
      if (loadFired && Date.now() - lastActivityAt >= 800) break;
      await Bun.sleep(100);
    }
    if (!loadFired) throw new Error("Render timeout: the page did not finish loading.");
    const evaluated = await withDeadline(
      send("Runtime.evaluate", {
        expression: PROBE_EXPRESSION,
        returnByValue: true,
        awaitPromise: false,
      }),
      "DOM probe",
    );
    const result = evaluated.result as { value?: RenderProbe } | undefined;
    if (!result?.value) throw new Error("Render DOM probe returned no result.");
    ws.close();
    return { probe: result.value, requests, blockedRequests };
  } finally {
    try {
      proc.kill();
    } catch {
      // process already dead
    }
    rmSync(userDataDir, { recursive: true, force: true });
  }
}
