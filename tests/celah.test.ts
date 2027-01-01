// CELAH tests without network: local HTML fixtures + mocked advisory fetch.
import { afterEach, describe, expect, test } from "bun:test";
import {
  CELAH_USER_AGENT,
  applyRenderProbe,
  cpeForComponent,
  dedupeFindings,
  nvdFindings,
  collectPageSignals,
  computeDeepCheck,
  computePostureFindings,
  computeSurfaceScore,
  danglingCnameCandidate,
  maskSecret,
  ownerChecksAllowed,
  runOwnerDeepChecks,
  scanSecrets,
  detectBundleComponents,
  detectCdnWaf,
  detectServices,
  extractApiReferences,
  parseManifest,
  parseRobots,
  rankSubdomainInterest,
  fileProofMatches,
  metaProofMatches,
  parseCookies,
  parseCtEntries,
  parseEmailAuth,
  parseOwnerDomain,
  parseTarget,
  safeFetch,
  stageFetchHomepage,
  stageMatchCves,
  tx,
  txtProofMatches,
  versionFromQuery,
  type Component,
  type Finding,
  type PartialScan,
} from "../server/src/scanner";
import { renderRequestAllowed } from "../standalone/render";
import { SlidingWindowLimiter, isReportExpired } from "../standalone/abuse";

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

const publicResolver = async () => ["93.184.216.34"];
const privateResolver = async () => ["192.168.1.10"];

function mockFetch(handler: (url: string, init?: RequestInit) => Response) {
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    return handler(url, init);
  }) as typeof fetch;
}

const FIXTURE_HTML = `<!doctype html><html><head><title>Fixture</title>
<script id="__NEXT_DATA__" type="application/json">{}</script>
<script src="/assets/jquery-1.12.4.min.js"></script>
<script src="/assets/bootstrap-3.4.1.min.js"></script>
</head><body>
<app-root ng-version="16.2.0" _nghost-abc=""></app-root>
<div x-data="{ open: false }"></div>
<button hx-get="/partial">x</button>
</body></html>`;

describe("framework/library detection from fixtures", () => {
  test("HTML markers + asset paths detected with evidence", async () => {
    mockFetch(
      () =>
        new Response(FIXTURE_HTML, {
          status: 200,
          headers: {
            "content-type": "text/html",
            server: "nginx/1.24.0",
            "x-powered-by": "PHP/8.1.2",
          },
        }),
    );
    const partial = await stageFetchHomepage("fixture.example.com", publicResolver);
    const byName = new Map(partial.components.map((c) => [c.name, c]));
    expect(byName.get("Angular")?.version).toBe("16.2.0");
    expect(byName.get("Next.js")).toBeDefined();
    expect(byName.get("Alpine.js")).toBeDefined();
    expect(byName.get("HTMX")).toBeDefined();
    expect(byName.get("jQuery")?.version).toBe("1.12.4");
    expect(byName.get("Bootstrap")?.version).toBe("3.4.1");
    // Server/header banners: medium confidence, never strong.
    expect(byName.get("Nginx")?.versionConfidence).toBe("medium");
    expect(byName.get("PHP")?.versionConfidence).toBe("medium");
    for (const c of partial.components) expect(c.evidence.en.length).toBeGreaterThan(0);
  });

  test("a plain page invents no components", async () => {
    mockFetch(
      () =>
        new Response("<html><head><title>Plain</title></head><body>hello</body></html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        }),
    );
    const partial = await stageFetchHomepage("plain.example.com", publicResolver);
    expect(partial.components).toHaveLength(0);
  });
});

function partialWith(components: PartialScan["components"]): PartialScan {
  return {
    target: "fixture.example.com",
    finalUrl: "https://fixture.example.com/",
    httpStatus: 200,
    startedAtMs: Date.now(),
    elapsedMs: 10,
    pageTitle: "Fixture",
    faviconUrl: null,
    faviconData: null,
    serverHeader: null,
    assetCount: 0,
    assetChecksCount: 0,
    redirectChain: [],
    securityHeaders: [],
    tls: null,
    thirdPartyScripts: [],
    securityTxt: null,
    sitemap: null,
    partialReport: false,
    partialReason: null,
    dns: null,
    cookies: [],
    cors: null,
    mixedContent: null,
    cdnWaf: [],
    components,
    assetChecks: [],
    wpEvidence: [],
    notes: [],
  };
}

describe("confidence labels", () => {
  test("PHP/nginx banners at most possible, strong library banner confirmed", async () => {
    mockFetch((url) => {
      if (url.includes("api.osv.dev")) {
        return Response.json({
          vulns: [
            {
              id: "GHSA-test",
              aliases: ["CVE-2020-11023"],
              summary: "XSS",
              severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" }],
              affected: [
                {
                  package: { name: "jquery", ecosystem: "npm" },
                  ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "3.5.0" }] }],
                },
              ],
              references: [{ type: "WEB", url: "https://example.com/advisory" }],
            },
          ],
        });
      }
      if (url.includes("wpvulnerability.net")) {
        return Response.json({
          error: 0,
          data: {
            vulnerability: [
              {
                name: "Example banner CVE",
                operator: { max_version: "9.9.9", max_operator: "lt" },
                source: [{ id: "CVE-2024-0001", link: "https://example.com/cve" }],
              },
            ],
          },
        });
      }
      if (url.includes("services.nvd.nist.gov")) return Response.json({ vulnerabilities: [] });
      if (url.includes("endoflife.date")) return Response.json([]);
      if (url.includes("api.first.org")) return Response.json({ data: [] });
      return new Response("not found", { status: 404 });
    });
    const result = await stageMatchCves(
      partialWith([
        {
          name: "jQuery", kind: "library", version: "1.12.4", versionConfidence: "strong",
          evidence: tx("Banner versi di berkas /jquery-1.12.4.min.js", "Version banner in file /jquery-1.12.4.min.js"), npmPackage: "jquery",
          note: null, checkedCve: false,
        },
        {
          name: "PHP", kind: "runtime", version: "8.1.2", versionConfidence: "medium",
          evidence: tx("Header X-Powered-By: PHP/8.1.2", "X-Powered-By header: PHP/8.1.2"), npmPackage: null,
          note: null, checkedCve: false,
        },
        {
          name: "Nginx", kind: "server", version: "1.24.0", versionConfidence: "medium",
          evidence: tx("Header Server: nginx/1.24.0", "Server header: nginx/1.24.0"), npmPackage: null,
          note: null, checkedCve: false,
        },
      ]),
      new Map([["CVE-2020-11023", "2025-01-23"]]),
    );
    const jquery = result.findings.find((f) => f.component === "jQuery");
    expect(jquery?.confidence).toBe("confirmed");
    expect(jquery?.kev).toBe(true);
    const bannerFindings = result.findings.filter((f) => f.component !== "jQuery");
    expect(bannerFindings.length).toBeGreaterThan(0);
    for (const f of bannerFindings) expect(f.confidence).toBe("possible");
  });
});

describe("anti-SSRF", () => {
  test("parseTarget rejects localhost and private IPs", () => {
    for (const bad of ["localhost", "127.0.0.1", "192.168.1.1", "10.0.0.5", "169.254.169.254", "foo.local", "bar.internal"]) {
      expect(() => parseTarget(bad)).toThrow();
    }
    expect(parseTarget("example.com").hostname).toBe("example.com");
  });

  test("safeFetch rejects hosts resolving to private IPs", async () => {
    mockFetch(() => new Response("should not be fetched"));
    await expect(
      safeFetch(new URL("https://rebind.example.com/"), privateResolver, {
        maxBytes: 1024,
        timeoutMs: 2000,
      }),
    ).rejects.toThrow();
  });
});

describe("temporary report retention", () => {
  test("reports older than 24 hours expire, fresh ones do not", () => {
    const now = 1_800_000_000_000;
    const day = 24 * 60 * 60 * 1000;
    expect(isReportExpired(now - day - 1, now - day - 1, day, now)).toBe(true);
    expect(isReportExpired(now - 1000, now - 1000, day, now)).toBe(false);
    expect(isReportExpired(null, now - day - 1, day, now)).toBe(true);
    expect(isReportExpired(now - day - 1, now - day - 1, 0, now)).toBe(false);
  });
});

describe("rate limit", () => {
  test("sliding window rejects over the limit and recovers after the window", () => {
    const limiter = new SlidingWindowLimiter(2, 60_000);
    const t0 = 1_800_000_000_000;
    expect(limiter.allow("1.2.3.4", t0)).toBe(true);
    expect(limiter.allow("1.2.3.4", t0 + 1000)).toBe(true);
    expect(limiter.allow("1.2.3.4", t0 + 2000)).toBe(false);
    expect(limiter.allow("5.6.7.8", t0 + 2000)).toBe(true);
    expect(limiter.allow("1.2.3.4", t0 + 61_000)).toBe(true);
    limiter.refund("5.6.7.8");
    expect(limiter.count("5.6.7.8", t0 + 2000)).toBe(0);
  });
});

describe("surface helpers (no network)", () => {
  test("parseEmailAuth reads SPF -all and DMARC reject pct", () => {
    const auth = parseEmailAuth(
      ["google-site-verification=abc", "v=spf1 include:_spf.example.com -all"],
      ["v=DMARC1; p=reject; pct=50; rua=mailto:dmarc@example.com"],
    );
    expect(auth.spfAll).toBe("-");
    expect(auth.dmarcPolicy).toBe("reject");
    expect(auth.dmarcPct).toBe(50);
    const none = parseEmailAuth([], []);
    expect(none.spf).toBeNull();
    expect(none.dmarc).toBeNull();
    expect(none.dmarcPolicy).toBeNull();
  });

  test("detectCdnWaf from headers and CNAME, without inventing", () => {
    const cf = detectCdnWaf(new Headers({ "cf-ray": "abc-SIN", server: "cloudflare" }));
    expect(cf.map((c) => c.name)).toEqual(["Cloudflare"]);
    const viaCname = detectCdnWaf(new Headers(), ["d123.cloudfront.net"]);
    expect(viaCname.map((c) => c.name)).toEqual(["AWS CloudFront"]);
    expect(detectCdnWaf(new Headers({ server: "nginx/1.24.0" }))).toEqual([]);
  });

  test("versionFromQuery: ver x.y accepted, short v rejected", () => {
    expect(versionFromQuery(new URL("https://example.com/a.js?ver=3.4.1"))).toBe("3.4.1");
    expect(versionFromQuery(new URL("https://example.com/a.js?version=1.2"))).toBe("1.2");
    expect(versionFromQuery(new URL("https://example.com/a.js?v=1.2.3"))).toBe("1.2.3");
    expect(versionFromQuery(new URL("https://example.com/a.js?v=12345"))).toBeNull();
    expect(versionFromQuery(new URL("https://example.com/a.js?v=1.2"))).toBeNull();
  });

  test("parseCookies reads flags without storing values", () => {
    const cookies = parseCookies([
      "session=secretvalue; Secure; HttpOnly; SameSite=Lax; Path=/",
      "pref=dark; Path=/",
    ]);
    expect(cookies).toEqual([
      { name: "session", secure: true, httpOnly: true, sameSite: "Lax", path: "/", domain: null },
      { name: "pref", secure: false, httpOnly: false, sameSite: null, path: "/", domain: null },
    ]);
    expect(JSON.stringify(cookies)).not.toContain("secretvalue");
  });

  test("computeSurfaceScore: strong vs weak, unknown items excluded", () => {
    const strong = partialWith([]);
    strong.securityHeaders = Array.from({ length: 8 }, (_, i) => ({
      name: `h${i}`, present: true, value: "x",
    }));
    strong.tls = {
      issuer: "CA", subject: "example.com", validFrom: null, validTo: null,
      daysLeft: 90, protocol: "TLSv1.3", authorized: true, san: ["example.com"], cipher: "TLS_AES_256_GCM_SHA384",
    };
    strong.dns = {
      host: "example.com", domain: "example.com", a: ["93.184.216.34"], aaaa: [], cname: [],
      mx: [{ exchange: "mail.example.com", priority: 10 }],
      spf: "v=spf1 -all", spfAll: "-", dmarc: "v=DMARC1; p=reject",
      dmarcPolicy: "reject", dmarcPct: null, caa: [], txtCount: 1,
      dnssec: true, dnssecNote: null,
    };
    strong.cookies = [{ name: "s", secure: true, httpOnly: true, sameSite: "Lax" }];
    strong.cors = { checked: true, problem: false, allowOrigin: null, allowCredentials: false, note: tx("ok", "ok") };
    strong.mixedContent = { count: 0, examples: [] };
    strong.securityTxt = { present: true, url: "https://example.com/.well-known/security.txt", contact: "mailto:a@example.com", expires: null };
    const strongScore = computeSurfaceScore(strong);
    expect(strongScore.score).toBe(100);
    expect(strongScore.label).toEqual({ id: "Kuat", en: "Strong" });

    const weak = partialWith([]);
    weak.finalUrl = "http://example.com/";
    weak.securityHeaders = Array.from({ length: 8 }, (_, i) => ({
      name: `h${i}`, present: false, value: null,
    }));
    weak.dns = { ...strong.dns, spf: null, spfAll: null, dmarc: null, dmarcPolicy: null, dnssec: false };
    weak.cors = { checked: true, problem: true, allowOrigin: "*", allowCredentials: true, note: tx("buruk", "bad") };
    weak.mixedContent = { count: 2, examples: ["http://example.com/a.js"] };
    weak.securityTxt = { present: false, url: null, contact: null, expires: null };
    const weakScore = computeSurfaceScore(weak);
    expect(weakScore.score).toBeLessThan(40);
    expect(weakScore.label).toEqual({ id: "Lemah", en: "Weak" });
    // Unobserved cookies = unknown, excluded from the denominator.
    expect(weakScore.items.find((i) => i.key === "cookie")?.status).toBe("unknown");
  });

  test("partial 403 report from fixture, not a total error", async () => {
    mockFetch(
      () =>
        new Response("Forbidden", {
          status: 403,
          headers: { "content-type": "text/html", server: "cloudflare", "cf-ray": "abc-SIN" },
        }),
    );
    const partial = await stageFetchHomepage("blocked.example.com", publicResolver);
    expect(partial.partialReport).toBe(true);
    expect(partial.httpStatus).toBe(403);
    expect(partial.partialReason?.en).toContain("403");
    expect(partial.cdnWaf.map((c) => c.name)).toContain("Cloudflare");
    const score = computeSurfaceScore(partial);
    expect(score.score).toBeGreaterThanOrEqual(0);
    expect(score.items.length).toBeGreaterThan(0);
  });
});

describe("owner-mode ownership proof (no network)", () => {
  const token = "a".repeat(64);

  test("DNS TXT: only exact celah-verify=<token> matches", () => {
    expect(txtProofMatches([`celah-verify=${token}`], token)).toBe(true);
    expect(txtProofMatches([`  celah-verify=${token.toUpperCase()}  `], token)).toBe(true);
    expect(txtProofMatches(["v=spf1 -all", `celah-verify=${"b".repeat(64)}`], token)).toBe(false);
    expect(txtProofMatches([`celah-verify=${token} extra`], token)).toBe(false);
    expect(txtProofMatches([], token)).toBe(false);
  });

  test("well-known file: bare token or celah-verify=<token> per line", () => {
    expect(fileProofMatches(`${token}\n`, token)).toBe(true);
    expect(fileProofMatches(`celah-verify=${token}`, token)).toBe(true);
    expect(fileProofMatches(`other line\n${token}\n`, token)).toBe(true);
    expect(fileProofMatches(`my token ${token}`, token)).toBe(false);
    expect(fileProofMatches("b".repeat(64), token)).toBe(false);
    expect(fileProofMatches("", token)).toBe(false);
  });

  test("meta tag: celah-verify name + exact token content", () => {
    expect(metaProofMatches(`<meta name="celah-verify" content="${token}">`, token)).toBe(true);
    expect(metaProofMatches(`<meta content='${token}' name='celah-verify'>`, token)).toBe(true);
    expect(metaProofMatches(`<meta name="celah-verify" content="${"b".repeat(64)}">`, token)).toBe(false);
    expect(metaProofMatches(`<meta name="description" content="${token}">`, token)).toBe(false);
    expect(metaProofMatches(`<p>${token}</p>`, token)).toBe(false);
  });

  test("parseOwnerDomain: domains only, not IP/port/localhost", () => {
    expect(parseOwnerDomain("example.com")).toBe("example.com");
    expect(parseOwnerDomain("https://www.Example.com/path")).toBe("www.example.com");
    expect(() => parseOwnerDomain("93.184.216.34")).toThrow();
    expect(() => parseOwnerDomain("example.com:8443")).toThrow();
    expect(() => parseOwnerDomain("localhost")).toThrow();
    expect(() => parseOwnerDomain("192.168.1.1")).toThrow();
  });

  test("WAF guidance user agent is exactly the standalone UA", () => {
    expect(CELAH_USER_AGENT).toBe("CELAH/0.1 (+https://github.com/faudzanulhakim/celah-coys)");
  });
});

describe("crt.sh CT log parsing (no network)", () => {
  test("dedupe; wildcard/email/apex/other domains dropped, only valid subdomains", () => {
    const names = parseCtEntries(
      [
        { name_value: "www.example.com\napi.example.com", common_name: "example.com" },
        { name_value: "WWW.Example.COM.\n*.example.com\nadmin@example.com" },
        { name_value: "www.other.com\nexample.com.evil.com\nnotexample.com" },
        { name_value: "bad_name.example.com\n-deep.example.com\ndeep.api.example.com" },
        { name_value: "", common_name: "blog.example.com" },
        {},
      ],
      "example.com",
    );
    expect(names).toEqual([
      "www.example.com",
      "api.example.com",
      "blog.example.com",
      "deep.api.example.com",
    ]);
  });

  test("other target domains are not carried over", () => {
    expect(
      parseCtEntries([{ name_value: "www.example.co.id\nwww.example.com" }], "example.co.id"),
    ).toEqual(["www.example.co.id"]);
    expect(parseCtEntries([], "example.com")).toEqual([]);
  });
});

describe("JS bundle analysis (no network, not rendering)", () => {
  test("React: version read from the version+rendererPackageName pair", () => {
    const found = detectBundleComponents(
      `var x={version:"18.3.1",rendererPackageName:"react-dom",reconcilerVersion:"18.3.1"};`,
      tx("/assets/index-abc.js", "/assets/index-abc.js"),
    );
    const react = found.find((c) => c.name === "React");
    expect(react?.version).toBe("18.3.1");
    expect(react?.versionConfidence).toBe("strong");
    expect(react?.evidence.en).toContain("Bundle analysis");
  });

  test("Angular: version read from the ng-version pair in an Ivy bundle", () => {
    const found = detectBundleComponents(
      `ɵɵdefineComponent({type:A});host.setAttribute("ng-version","17.3.0");`,
      tx("/main.js", "/main.js"),
    );
    const angular = found.find((c) => c.name === "Angular");
    expect(angular?.version).toBe("17.3.0");
    expect(angular?.versionConfidence).toBe("strong");
  });

  test("marker without version: detected but no version claimed", () => {
    const found = detectBundleComponents(`Symbol.for("react.element")`, tx("/app.js", "/app.js"));
    const react = found.find((c) => c.name === "React");
    expect(react).toBeDefined();
    expect(react?.version).toBeNull();
    expect(react?.versionConfidence).toBe("unknown");
  });

  test("bare vendor-name substrings do not become detections", () => {
    expect(detectBundleComponents("react angular vue jquery bootstrap", tx("/app.js", "/app.js"))).toEqual([]);
  });
});

describe("GHSA/NVD + cross-source dedupe", () => {
  const comp = (over: Partial<Component>): Component => ({
    name: "Nginx", kind: "server", version: "1.24.0", versionConfidence: "medium",
    evidence: tx("Header Server: nginx/1.24.0", "Server header: nginx/1.24.0"), npmPackage: null, note: null,
    checkedCve: false, ...over,
  });

  test("CPE map only for curated versioned components", () => {
    expect(cpeForComponent(comp({}))?.cpe).toBe("cpe:2.3:a:f5:nginx:1.24.0");
    expect(cpeForComponent(comp({ name: "Microsoft IIS", version: "10.0" }))?.product)
      .toBe("internet_information_services");
    expect(cpeForComponent(comp({ name: "WordPress", kind: "cms", version: "6.4.2" }))?.bannerOnly).toBe(false);
    expect(cpeForComponent(comp({ name: "WordPress", kind: "plugin", version: "6.4.2" }))).toBeNull();
    expect(cpeForComponent(comp({ name: "Cloudflare", version: "1.0" }))).toBeNull();
    expect(cpeForComponent(comp({ version: null }))).toBeNull();
    expect(cpeForComponent(comp({ name: "WordPress", kind: "cms", version: "7.3-alpha" }))).toBeNull();
  });

  test("NVD banner findings at most possible, ranges revalidated", () => {
    const vulns = [
      {
        cve: {
          id: "CVE-2024-1111",
          descriptions: [{ lang: "en", value: "nginx issue" }],
          metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5, vectorString: "CVSS:3.1/AV:N", baseSeverity: "HIGH" } }] },
          configurations: [{ nodes: [{ cpeMatch: [{
            vulnerable: true,
            criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
            versionStartIncluding: "1.18.0",
            versionEndExcluding: "1.25.0",
          }] }] }],
          references: [{ url: "https://nvd.nist.gov/vuln/detail/CVE-2024-1111" }],
        },
      },
      {
        cve: {
          id: "CVE-2024-2222",
          descriptions: [{ lang: "en", value: "out of range" }],
          configurations: [{ nodes: [{ cpeMatch: [{
            vulnerable: true,
            criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
            versionEndExcluding: "1.20.0",
          }] }] }],
        },
      },
      {
        cve: {
          id: "CVE-2024-3333",
          descriptions: [{ lang: "en", value: "other product" }],
          configurations: [{ nodes: [{ cpeMatch: [{
            vulnerable: true,
            criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
          }] }] }],
        },
      },
    ];
    const found = nvdFindings(comp({}), vulns as never, null);
    expect(found.map((f) => f.cveId)).toEqual(["CVE-2024-1111"]);
    expect(found[0]?.confidence).toBe("possible");
    expect(found[0]?.sources).toEqual(["NVD"]);
    expect(found[0]?.fixedVersion).toBe("1.25.0");
    expect(found[0]?.affectedRange?.en).toContain("< 1.25.0");
  });

  test("dedupe merges sources/aliases/references without CVE duplicates", () => {
    const base: Finding = {
      id: "uuid-wpv", component: "Nginx", version: "1.24.0", cveId: "CVE-2024-1111",
      severityLabel: null, cvss: null, cvssVector: null, summary: tx("singkat", "short"),
      fixedVersion: null, affectedRange: null,
      references: [{ type: "Advisory", url: "https://example.com/a" }],
      kev: false, kevDateAdded: null, epss: null, epssPercentile: null,
      confidence: "possible", evidence: tx("banner", "banner"), sources: ["WPVulnerability"],
    };
    const merged = dedupeFindings([
      base,
      { ...base, id: "Nginx|CVE-2024-1111", sources: ["NVD"], cvss: 7.5,
        summary: tx("ringkasan NVD yang lebih panjang dari sumber pertama", "a longer NVD summary than the first source"),
        references: [{ type: "NVD", url: "https://nvd.nist.gov/x" }] },
      { ...base, id: "jQuery|CVE-2020-11023", component: "jQuery", cveId: "CVE-2020-11023",
        confidence: "confirmed", sources: ["OSV", "GHSA"], aliases: ["GHSA-gxr4-xjj5-5px2"] },
    ]);
    expect(merged).toHaveLength(2);
    const nginx = merged.find((f) => f.component === "Nginx");
    expect(nginx?.sources).toEqual(["WPVulnerability", "NVD"]);
    expect(nginx?.cvss).toBe(7.5);
    expect(nginx?.references).toHaveLength(2);
    expect(nginx?.confidence).toBe("possible");
    const jquery = merged.find((f) => f.component === "jQuery");
    expect(jquery?.aliases).toEqual(["GHSA-gxr4-xjj5-5px2"]);
  });
});

describe("headless render guard", () => {
  test("non-public requests blocked, public and data: pass", async () => {
    expect(await renderRequestAllowed("https://example.com/app.js", publicResolver)).toBe(true);
    expect(await renderRequestAllowed("https://rebind.example.com/", privateResolver)).toBe(false);
    expect(await renderRequestAllowed("http://127.0.0.1:3000/admin", publicResolver)).toBe(false);
    expect(await renderRequestAllowed("http://169.254.169.254/latest/meta-data/", publicResolver)).toBe(false);
    expect(await renderRequestAllowed("file:///etc/passwd", publicResolver)).toBe(false);
    expect(await renderRequestAllowed("https://foo.local/x", publicResolver)).toBe(false);
    expect(await renderRequestAllowed("data:text/plain,hello", publicResolver)).toBe(true);
  });

  test("render DOM probe: read versions strong, versionless markers unclaimed", () => {
    const partial = partialWith([]);
    partial.render = {
      method: "headless-render", rendered: true, requests: 10,
      blockedRequests: 1, runtimeAssets: 0, note: null,
    };
    applyRenderProbe(partial, {
      finalUrl: "https://example.com/", title: "Fixture",
      ngVersion: "17.3.0", reactVersion: "19.0.0", reactRoot: true,
      vueVersion: null, vueApp: false, nextData: true, nuxtApp: false,
      svelteMarkers: false, alpineVersion: null, jqueryVersion: "3.7.1",
      angularGlobal: true,
      assets: ["https://example.com/assets/jquery-3.7.1.min.js", "https://cdn.example.net/lib.js"],
    });
    const byName = new Map(partial.components.map((c) => [c.name, c]));
    expect(byName.get("Angular")?.version).toBe("17.3.0");
    expect(byName.get("React")?.version).toBe("19.0.0");
    expect(byName.get("React")?.evidence.en).toContain("Headless render");
    expect(byName.get("Next.js")?.version).toBeNull();
    expect(byName.get("jQuery")?.version).toBe("3.7.1");
    expect(partial.render?.runtimeAssets).toBe(2);
  });
});

import {
  buildStackInventory, inventoryConfidenceText, inventoryStatusText,
} from "../client/src/stackInventory";

describe("stack inventory (pure builder)", () => {
  const source = {
    components: [
      { name: "Cloudflare", kind: "server", version: null, versionConfidence: "unknown", evidence: tx("header cf-ray", "cf-ray header"), note: null, checkedCve: false },
      { name: "nginx", kind: "server", version: "1.24.0", versionConfidence: "medium", evidence: tx("header Server: nginx/1.24.0", "Server header: nginx/1.24.0"), note: null, checkedCve: true },
      { name: "WordPress", kind: "cms", version: "6.5.2", versionConfidence: "strong", evidence: tx("meta generator", "generator meta tag"), note: null, checkedCve: true },
      { name: "jQuery", kind: "library", version: "1.12.4", versionConfidence: "strong", evidence: tx("berkas jquery-1.12.4.min.js", "file jquery-1.12.4.min.js"), note: null, checkedCve: true },
      { name: "React", kind: "framework", version: null, versionConfidence: "unknown", evidence: tx("root React di DOM", "React root in the DOM"), note: null, checkedCve: false },
    ],
    findings: [
      { component: "jQuery", confidence: "confirmed" as const, kev: true },
      { component: "jQuery", confidence: "confirmed" as const, kev: false },
      { component: "nginx", confidence: "possible" as const, kev: false },
    ],
    cdnWaf: [{ name: "Cloudflare", evidence: tx("header cf-ray", "cf-ray header") }],
  };

  test("layers ordered edge→server→framework→cms→library, edge not doubled", () => {
    const inv = buildStackInventory(source);
    expect(inv.layers.map((l) => l.key)).toEqual(["edge", "server", "framework", "cms", "library"]);
    expect(inv.total).toBe(5);
    expect(inv.versioned).toBe(3);
    expect(inv.unverified).toBe(2);
    expect(inv.clean).toBe(1);
    const server = inv.layers.find((l) => l.key === "server");
    expect(server?.rows.map((r) => r.name)).toEqual(["nginx"]);
  });

  test("per-row status from findings: danger/possible/safe/unverified", () => {
    const inv = buildStackInventory(source);
    const rows = new Map(inv.layers.flatMap((l) => l.rows).map((r) => [r.name, r]));
    expect(rows.get("jQuery")?.status).toBe("danger");
    expect(rows.get("jQuery")?.confirmedCount).toBe(2);
    expect(rows.get("jQuery")?.kevCount).toBe(1);
    expect(rows.get("nginx")?.status).toBe("possible");
    expect(rows.get("WordPress")?.status).toBe("safe");
    expect(rows.get("React")?.status).toBe("unverified");
    expect(rows.get("Cloudflare")?.status).toBe("unverified");
    expect(inventoryStatusText(rows.get("jQuery")!)).toContain("2 CVE terkonfirmasi");
    expect(inventoryStatusText(rows.get("WordPress")!)).toContain("bersih");
    expect(inventoryConfidenceText(rows.get("React")!)).toBe("versi tidak terekspos");
  });

  test("EN labels and honest empty result", () => {
    const inv = buildStackInventory(source, "en");
    expect(inv.layers.find((l) => l.key === "library")?.label).toBe("JS library");
    const jquery = inv.layers.flatMap((l) => l.rows).find((r) => r.name === "jQuery")!;
    expect(inventoryStatusText(jquery, "en")).toContain("2 confirmed CVEs");
    expect(inventoryConfidenceText(jquery, "en")).toBe("strong version evidence");
    const empty = buildStackInventory({ components: [], findings: [], cdnWaf: [] });
    expect(empty.total).toBe(0);
    expect(empty.layers).toEqual([]);
  });
});

describe("maximal scanning expansion (pure)", () => {
  test("distinctive third-party services detected, bare vendors not", () => {
    const html = `
      <script src="https://www.googletagmanager.com/gtm.js?id=GTM-ABC123"></script>
      <script src="https://js.stripe.com/v3"></script>
      <script src="https://client.crisp.chat/l.js"></script>
      <link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet">
      <script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
      <p>We use Stripe and Google for payments.</p>`;
    const names = detectServices(html).map((c) => c.name);
    expect(names).toContain("Google Tag Manager");
    expect(names).toContain("Stripe");
    expect(names).toContain("Crisp");
    expect(names).toContain("Google Fonts");
    expect(names).toContain("Cloudflare Turnstile");
    expect(detectServices("<p>Stripe Google Intercom</p>")).toEqual([]);
  });

  test("robots + manifest parsers", () => {
    const robots = parseRobots(
      "User-agent: *\nDisallow: /admin/\nDisallow: /tmp/\nAllow: /\nCrawl-delay: 5\nSitemap: https://example.com/sitemap.xml\nSitemap: /news.xml",
      "https://example.com/",
    );
    expect(robots.present).toBe(true);
    expect(robots.disallowCount).toBe(2);
    expect(robots.allowCount).toBe(1);
    expect(robots.crawlDelay).toBe("5");
    expect(robots.sitemaps).toEqual([
      "https://example.com/sitemap.xml",
      "https://example.com/news.xml",
    ]);
    const manifest = parseManifest(
      JSON.stringify({ name: "Example App", short_name: "Example", display: "standalone", icons: [{}, {}], theme_color: "#111111" }),
      "https://example.com/manifest.webmanifest",
    );
    expect(manifest?.name).toBe("Example App");
    expect(manifest?.iconCount).toBe(2);
    expect(parseManifest("<html>not json</html>", "https://example.com/m.json")).toBeNull();
    expect(parseManifest("{}", "https://example.com/m.json")).toBeNull();
  });

  test("API references recorded without query tokens, method from the call", () => {
    const code = `
      fetch("/api/users?token=secretvalue");
      fetch("https://api.example.com/v1/orders", { method: "POST" });
      axios.delete("/api/items/3");
      const ws = new WebSocket("wss://example.com/socket");
      const gql = "/graphql";
      fetch("/regular-page");
    `;
    const refs = extractApiReferences(code, "https://example.com/", tx("bundle uji", "test bundle"));
    expect(refs).toContainEqual({ kind: "rest", method: "GET", url: "https://example.com/api/users", source: tx("bundle uji", "test bundle") });
    expect(refs).toContainEqual({ kind: "rest", method: "POST", url: "https://api.example.com/v1/orders", source: tx("bundle uji", "test bundle") });
    expect(refs).toContainEqual({ kind: "rest", method: "DELETE", url: "https://example.com/api/items/3", source: tx("bundle uji", "test bundle") });
    expect(refs.some((r) => r.kind === "websocket")).toBe(true);
    expect(refs.some((r) => r.kind === "graphql" && r.url.endsWith("/graphql"))).toBe(true);
    expect(JSON.stringify(refs)).not.toContain("secretvalue");
    expect(refs.some((r) => r.url.includes("regular-page"))).toBe(false);
  });

  test("interesting subdomain ranking from public facts", () => {
    const admin = rankSubdomainInterest({
      name: "admin.example.com", checked: true, status: 200,
      title: "Admin Login", server: "nginx/1.24.0", cdnWaf: [],
      stack: ["WordPress 6.5.2"], note: null,
    });
    expect(admin.interesting).toBe(true);
    expect(admin.reasons.length).toBeGreaterThanOrEqual(3);
    const plain = rankSubdomainInterest({
      name: "www.example.com", checked: true, status: 404,
      title: null, server: null, cdnWaf: [], stack: [], note: null,
    });
    expect(plain.interesting).toBe(false);
  });
});

import { STRINGS } from "../client/src/i18n";
import { badgeStatusText, badgeSvg, buildPentestBrief, buildReportPdf } from "../client/src/reportExport";

// Distinctive Indonesian words that must never leak into English output.
// Shared loanwords (domain, server, scan, CVE) are deliberately excluded.
const INDONESIAN_WORDS =
  /\b(tidak|belum|sudah|hanya|untuk|dengan|dari|pada|yang|versi|bukti|temuan|halaman|pemeriksaan|terdeteksi|kemungkinan|terkonfirmasi|bahaya|pemilik|pantauan|laporan|berkas|tautan|permintaan|kesalahan|dikenal|ditemukan|terbaca|memakai|tanpa|bisa|akan|juga|lebih|kurang|catatan|aman|kuat|lemah|perhatian|kedaluwarsa|verifikasi|riwayat|salin|unduh)\b/i;

function flattenStrings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) flattenStrings(v, out);
  else if (value && typeof value === "object")
    for (const v of Object.values(value)) flattenStrings(v, out);
  return out;
}

function keyShape(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(keyShape);
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, keyShape(v)]),
    );
  return typeof value;
}

describe("i18n parity and English leak guard", () => {
  test("ID and EN dictionaries have identical key shapes", () => {
    expect(keyShape(STRINGS.en)).toEqual(keyShape(STRINGS.id));
  });

  test("no Indonesian words in the EN dictionary", () => {
    for (const text of flattenStrings(STRINGS.en)) {
      expect(text).not.toMatch(INDONESIAN_WORDS);
    }
  });

  test("server fixture evidence/notes are bilingual, EN side clean", async () => {
    mockFetch(
      () =>
        new Response(FIXTURE_HTML, {
          status: 200,
          headers: {
            "content-type": "text/html",
            server: "nginx/1.24.0",
            "x-powered-by": "PHP/8.1.2",
          },
        }),
    );
    const partial = await stageFetchHomepage("fixture.example.com", publicResolver);
    expect(partial.components.length).toBeGreaterThan(0);
    for (const c of partial.components) {
      expect(c.evidence.id.length).toBeGreaterThan(0);
      expect(c.evidence.en.length).toBeGreaterThan(0);
      expect(c.evidence.en).not.toMatch(INDONESIAN_WORDS);
      if (c.note) expect(c.note.en).not.toMatch(INDONESIAN_WORDS);
      if (c.eol) expect(c.eol.en).not.toMatch(INDONESIAN_WORDS);
    }
    for (const note of partial.notes) {
      expect(note.en).not.toMatch(INDONESIAN_WORDS);
    }
    if (partial.partialReason) {
      expect(partial.partialReason.en).not.toMatch(INDONESIAN_WORDS);
    }
    const score = computeSurfaceScore(partial);
    expect(score.label.en).not.toMatch(INDONESIAN_WORDS);
    for (const item of score.items) {
      expect(item.label.en).not.toMatch(INDONESIAN_WORDS);
      expect(item.detail.en).not.toMatch(INDONESIAN_WORDS);
    }
  });

  test("EN badge and PDF contain no Indonesian; ID stays Indonesian", () => {
    const result = {
      target: "fixture.example.com",
      finalUrl: "https://fixture.example.com/",
      httpStatus: 200,
      scannedAt: new Date().toISOString(),
      durationMs: 100,
      pageTitle: "Fixture",
      serverHeader: "nginx/1.24.0",
      assetCount: 2,
      assetChecksCount: 2,
      verdict: "danger" as const,
      partialReport: false,
      partialReason: null,
      findings: [
        {
          component: "jQuery", version: "1.12.4", cveId: "CVE-2020-11023",
          severityLabel: tx("Tinggi", "High"), cvss: 6.1, cvssVector: null,
          summary: tx("Ringkasan temuan", "Finding summary"),
          fixedVersion: "3.5.0",
          affectedRange: tx("di bawah 3.5.0", "below 3.5.0"),
          references: [], kev: true, kevDateAdded: "2025-01-23",
          epss: 0.86, epssPercentile: 0.99, confidence: "confirmed" as const,
          evidence: tx("Bukti versi dari berkas", "Version evidence from the file"),
          sources: ["OSV", "GHSA"], aliases: ["GHSA-gxr4-xjj5-5px2"],
        },
      ],
      components: [
        {
          name: "jQuery", kind: "library", version: "1.12.4",
          versionConfidence: "strong",
          evidence: tx("Bukti versi dari berkas", "Version evidence from the file"),
          note: tx("Catatan komponen", "Component note"),
          checkedCve: true, eol: null,
        },
      ],
      notes: [tx("Catatan laporan", "Report note")],
      securityHeaders: [], redirectChain: [], thirdPartyScripts: [],
      tls: null, dns: null, cookies: [], cors: null, mixedContent: null,
      cdnWaf: [], surfaceScore: null, securityTxt: null, sitemap: null,
      bundleAnalysis: null, publicSurface: null, render: null,
      subdomains: null, ownerVerified: null, deepScan: false,
      faviconUrl: null, kevChecked: true, epssChecked: true,
    };
    expect(badgeStatusText(result as never, "en")).not.toMatch(INDONESIAN_WORDS);
    expect(badgeSvg(result as never, "en")).not.toMatch(INDONESIAN_WORDS);
    const pdfEn = new TextDecoder("latin1").decode(
      buildReportPdf(result as never, null, "en"),
    );
    expect(pdfEn).toContain("Finding summary");
    expect(pdfEn).not.toMatch(INDONESIAN_WORDS);
    const pdfId = new TextDecoder("latin1").decode(
      buildReportPdf(result as never, null, "id"),
    );
    expect(pdfId).toContain("Ringkasan temuan");
    expect(badgeStatusText(result as never, "id")).toContain("Bahaya");
  });
});

describe("deep check / pentest starter (pure fixtures)", () => {
  const baseInput = () => ({
    finalUrl: "https://fixture.example.com/",
    httpStatus: 200,
    partialReport: false,
    securityHeaders: [
      { name: "strict-transport-security", present: false, value: null },
      { name: "content-security-policy", present: true, value: "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' *" },
      { name: "x-content-type-options", present: false, value: null },
      { name: "x-frame-options", present: false, value: null },
      { name: "referrer-policy", present: true, value: "unsafe-url" },
      { name: "permissions-policy", present: false, value: null },
      { name: "cross-origin-opener-policy", present: false, value: null },
      { name: "cross-origin-embedder-policy", present: false, value: null },
    ],
    tls: { daysLeft: 10, authorized: true, protocol: "TLSv1.3" },
    dns: {
      host: "fixture.example.com", cname: ["fixture.github.io"], a: [], aaaa: [],
      mx: [{ exchange: "mail.example.com", priority: 10 }],
      spf: "v=spf1 +all", spfAll: "+", dmarc: "v=DMARC1; p=none",
      dmarcPolicy: "none", dmarcPct: 100, caa: [], dnssec: false,
    },
    cookies: [
      { name: "session_id", secure: false, httpOnly: false, sameSite: null, path: "/", domain: null },
      { name: "__Host-token", secure: false, httpOnly: true, sameSite: "Lax", path: "/app", domain: "example.com" },
    ],
    cors: {
      checked: true, problem: true,
      allowOrigin: "https://celah-cors-check.example", allowCredentials: true,
      note: tx("CORS memantulkan origin asing", "CORS reflects a foreign origin"),
    },
    mixedContent: { count: 1, examples: ["http://cdn.example.com/a.js"] },
    thirdPartyScripts: [{ host: "cdn.example.com", count: 2, sriCount: 1, example: "a.js" }],
    components: [],
    serverHeader: "nginx/1.24.0",
    xPoweredBy: "PHP/8.1.2",
    publicSurface: {
      sourceMaps: { count: 1, examples: ["/assets/app.js.map"] },
      apiReferences: [
        { kind: "graphql", method: "POST", url: "https://fixture.example.com/graphql" },
        { kind: "rest", method: "GET", url: "https://fixture.example.com/api/users" },
      ],
    },
    pageSignals: collectPageSignals(
      `<a href="https://x.example" target="_blank">x</a>
       <form method="get" action="/login"><input type="password" name="p"></form>
       <link rel="stylesheet" href="https://cdn.example.com/a.css">`,
      new URL("https://fixture.example.com/"),
    ),
    secretHits: scanSecrets(
      "const k='sk_live_1234567890abcdefghij'; const p='pk_live_1234567890abcdefghij';",
      tx("bundle /assets/app.js", "bundle /assets/app.js"),
    ),
    httpRedirect: { checked: true, status: 200, location: null, redirectsToHttps: false },
    ownerFindings: [],
  });

  test("posture engine: CSP, cookie, CORS, DNS, content findings with CWE/OWASP", () => {
    const findings = computePostureFindings(baseInput() as never);
    const ids = findings.map((f) => f.id);
    for (const expected of [
      "https-no-http-redirect", "https-hsts-missing", "tls-cert-expiring",
      "https-mixed-content", "headers-csp-unsafe-inline", "headers-csp-unsafe-eval",
      "headers-csp-wildcard", "headers-clickjacking", "headers-nosniff-missing",
      "headers-referrer-unsafe", "cookies-no-secure-session_id",
      "cookies-no-httponly-session_id", "cookies-host-prefix-__Host-token",
      "cors-unsafe", "content-script-sri", "content-style-sri",
      "content-blank-noopener", "dns-dmarc-none", "dns-spf-plus-all",
      "dns-caa-missing", "dns-dangling-cname", "api-graphql-referenced",
      "disclosure-server-banner", "disclosure-source-maps",
    ]) {
      expect(ids).toContain(expected);
    }
    expect(ids.some((id) => id.startsWith("content-password-get"))).toBe(true);
    for (const f of findings) {
      expect(f.cwe !== null || f.owasp !== null).toBe(true);
      expect(f.evidence.en.length).toBeGreaterThan(0);
      expect(f.remediation.en.length).toBeGreaterThan(0);
      expect(f.ownerOnly).toBe(false);
    }
    const dangling = findings.find((f) => f.id === "dns-dangling-cname");
    expect(dangling?.confidence).toBe("candidate");
    expect(dangling?.evidence.en).toContain("not a confirmed takeover");
  });

  test("secret scan redacts and never flags publishable/Firebase public keys", () => {
    const hits = scanSecrets(
      [
        "sk_live_1234567890abcdefghij",
        "pk_live_1234567890abcdefghij",
        "AIza" + "A".repeat(35),
        "firebaseConfig={apiKey:'AIza" + "B".repeat(35) + "',authDomain:'x.firebaseapp.com'}",
        "-----BEGIN PRIVATE KEY-----",
      ].join(" "),
      tx("bundle", "bundle"),
    );
    const kinds = hits.map((h) => h.kind);
    expect(kinds).toContain("stripe-secret-key");
    expect(kinds).toContain("private-key");
    // Only the bare Google key is a candidate; the Firebase one is skipped.
    expect(kinds.filter((k) => k === "google-api-key").length).toBe(1);
    for (const hit of hits) {
      expect(hit.masked).not.toContain("1234567890abcdefghij");
    }
    expect(maskSecret("sk_live_1234567890abcdefghij")).toBe("sk_l…ghij");
    const findings = computePostureFindings(baseInput() as never);
    const secret = findings.find((f) => f.category === "secrets");
    expect(secret?.evidence.en).not.toContain("1234567890abcdefghij");
    expect(secret?.evidence.en).toContain("redacted");
  });

  test("dangling CNAME candidate needs claimable target and no A/AAAA", () => {
    expect(danglingCnameCandidate(["x.github.io"], [], [])).toBe("x.github.io");
    expect(danglingCnameCandidate(["x.github.io"], ["93.184.216.34"], [])).toBeNull();
    expect(danglingCnameCandidate(["x.example.net"], [], [])).toBeNull();
  });

  test("priority queue ranks KEV CVE first, then posture, then subdomains", () => {
    const dc = computeDeepCheck(baseInput() as never, [
      {
        id: "jQuery|CVE-2020-11023", component: "jQuery", version: "1.12.4",
        cveId: "CVE-2020-11023", cvss: 6.1, kev: true, epss: 0.86,
        confidence: "confirmed",
      },
    ], [
      { name: "admin.example.com", interesting: true, interestReasons: [tx("nama sensitif", "sensitive name")] },
    ]);
    expect(dc.priorityQueue[0]?.kind).toBe("cve");
    expect(dc.priorityQueue.some((i) => i.kind === "posture")).toBe(true);
    expect(dc.priorityQueue.some((i) => i.kind === "subdomain")).toBe(true);
    expect(dc.counts.critical + dc.counts.high).toBeGreaterThan(0);
    for (const item of dc.priorityQueue) {
      expect(item.title.en).not.toMatch(INDONESIAN_WORDS);
      expect(item.reason.en).not.toMatch(INDONESIAN_WORDS);
    }
    for (const f of dc.findings) {
      expect(f.title.en).not.toMatch(INDONESIAN_WORDS);
      expect(f.evidence.en).not.toMatch(INDONESIAN_WORDS);
      expect(f.remediation.en).not.toMatch(INDONESIAN_WORDS);
    }
  });

  test("owner exposed-file checks are hard-gated: public mode makes zero requests", async () => {
    let calls = 0;
    mockFetch(() => {
      calls += 1;
      return new Response("ref: refs/heads/main", { status: 200 });
    });
    const publicPartial = {
      finalUrl: "https://fixture.example.com/", partialReport: false,
      deepScan: false, ownerVerified: null, assetChecksCount: 0,
      publicSurface: { apiReferences: [] },
    };
    expect(ownerChecksAllowed(publicPartial)).toBe(false);
    expect(await runOwnerDeepChecks(publicPartial as never, publicResolver)).toEqual([]);
    expect(calls).toBe(0);

    const ownerPartial = {
      ...publicPartial,
      deepScan: true,
      ownerVerified: { domain: "fixture.example.com", method: "dns-txt", verifiedAt: "", expiresAt: "" },
    };
    expect(ownerChecksAllowed(ownerPartial)).toBe(true);
    const findings = await runOwnerDeepChecks(ownerPartial as never, publicResolver);
    expect(calls).toBeGreaterThan(0);
    const git = findings.find((f) => f.id.includes("git"));
    expect(git?.ownerOnly).toBe(true);
    expect(git?.evidence.en).not.toContain("refs/heads");
  });

  test("SPA fallback HTML is not an exposed-file false positive", async () => {
    mockFetch(() => new Response("<!doctype html><html><body>app</body></html>", {
      status: 200, headers: { "content-type": "text/html" },
    }));
    const ownerPartial = {
      finalUrl: "https://fixture.example.com/", partialReport: false,
      deepScan: true,
      ownerVerified: { domain: "fixture.example.com", method: "dns-txt", verifiedAt: "", expiresAt: "" },
      assetChecksCount: 0, publicSurface: { apiReferences: [] },
    };
    expect(await runOwnerDeepChecks(ownerPartial as never, publicResolver)).toEqual([]);
  });

  test("pentest brief: scope, priority, posture, checklist; EN leak zero", () => {
    const dc = computeDeepCheck(baseInput() as never, [], []);
    const result = {
      target: "fixture.example.com",
      finalUrl: "https://fixture.example.com/",
      httpStatus: 200,
      scannedAt: new Date().toISOString(),
      durationMs: 100, pageTitle: "Fixture", serverHeader: "nginx/1.24.0",
      assetCount: 2, assetChecksCount: 2, verdict: "unverified",
      partialReport: false, partialReason: null,
      findings: [], components: [], notes: [],
      securityHeaders: [], redirectChain: [], thirdPartyScripts: [],
      tls: null, dns: null, cookies: [], cors: null, mixedContent: null,
      cdnWaf: [], surfaceScore: null, securityTxt: null, sitemap: null,
      bundleAnalysis: null, render: null, subdomains: null,
      ownerVerified: null, deepScan: false,
      publicSurface: {
        robots: null, manifest: null, serviceWorker: null, faviconHash: null,
        sourceMaps: { count: 0, examples: [] },
        apiReferences: [{ kind: "rest", method: "GET", url: "https://fixture.example.com/api/users", source: tx("halaman utama", "homepage") }],
      },
      deepCheck: dc,
    };
    const briefEn = buildPentestBrief(result as never, "en");
    expect(briefEn).toContain("Pentest starter brief");
    expect(briefEn).toContain("Priority queue");
    expect(briefEn).toContain("Authorization/IDOR");
    expect(briefEn).toContain("does not perform");
    expect(briefEn).not.toMatch(INDONESIAN_WORDS);
    const briefId = buildPentestBrief(result as never, "id");
    expect(briefId).toContain("Brief awal pentest");
    expect(briefId).toContain("tidak menjalankan");
    const pdfEn = new TextDecoder("latin1").decode(buildReportPdf(result as never, null, "en"));
    expect(pdfEn).toContain("Deep check");
    expect(pdfEn).not.toMatch(INDONESIAN_WORDS);
  });
});
