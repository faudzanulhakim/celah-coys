// Test CELAH tanpa jaringan: fixture HTML lokal + mock fetch advisory.
import { afterEach, describe, expect, test } from "bun:test";
import {
  CELAH_USER_AGENT,
  applyRenderProbe,
  cpeForComponent,
  dedupeFindings,
  nvdFindings,
  computeSurfaceScore,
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

describe("deteksi framework/library dari fixture", () => {
  test("marker HTML + path aset terdeteksi dengan bukti", async () => {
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
    // Banner server/header: versi sedang, tidak pernah kuat.
    expect(byName.get("Nginx")?.versionConfidence).toBe("sedang");
    expect(byName.get("PHP")?.versionConfidence).toBe("sedang");
    for (const c of partial.components) expect(c.evidence.length).toBeGreaterThan(0);
  });

  test("halaman polos tidak mengarang komponen", async () => {
    mockFetch(
      () =>
        new Response("<html><head><title>Plain</title></head><body>halo</body></html>", {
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

describe("label keyakinan", () => {
  test("banner PHP/nginx maksimal kemungkinan, library banner kuat terkonfirmasi", async () => {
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
                name: "Contoh CVE banner",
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
          name: "jQuery", kind: "library", version: "1.12.4", versionConfidence: "kuat",
          evidence: "Banner versi di file /jquery-1.12.4.min.js", npmPackage: "jquery",
          note: null, checkedCve: false,
        },
        {
          name: "PHP", kind: "runtime", version: "8.1.2", versionConfidence: "sedang",
          evidence: "Header X-Powered-By: PHP/8.1.2", npmPackage: null,
          note: null, checkedCve: false,
        },
        {
          name: "Nginx", kind: "server", version: "1.24.0", versionConfidence: "sedang",
          evidence: "Header Server: nginx/1.24.0", npmPackage: null,
          note: null, checkedCve: false,
        },
      ]),
      new Map([["CVE-2020-11023", "2025-01-23"]]),
    );
    const jquery = result.findings.find((f) => f.component === "jQuery");
    expect(jquery?.confidence).toBe("terkonfirmasi");
    expect(jquery?.kev).toBe(true);
    const bannerFindings = result.findings.filter((f) => f.component !== "jQuery");
    expect(bannerFindings.length).toBeGreaterThan(0);
    for (const f of bannerFindings) expect(f.confidence).toBe("kemungkinan");
  });
});

describe("anti-SSRF", () => {
  test("parseTarget menolak localhost dan IP privat", () => {
    for (const bad of ["localhost", "127.0.0.1", "192.168.1.1", "10.0.0.5", "169.254.169.254", "foo.local", "bar.internal"]) {
      expect(() => parseTarget(bad)).toThrow();
    }
    expect(parseTarget("example.com").hostname).toBe("example.com");
  });

  test("safeFetch menolak host yang resolve ke IP privat", async () => {
    mockFetch(() => new Response("should not be fetched"));
    await expect(
      safeFetch(new URL("https://rebind.example.com/"), privateResolver, {
        maxBytes: 1024,
        timeoutMs: 2000,
      }),
    ).rejects.toThrow();
  });
});

describe("retensi laporan temporary", () => {
  test("laporan lewat 24 jam kedaluwarsa, yang segar tidak", () => {
    const now = 1_800_000_000_000;
    const day = 24 * 60 * 60 * 1000;
    expect(isReportExpired(now - day - 1, now - day - 1, day, now)).toBe(true);
    expect(isReportExpired(now - 1000, now - 1000, day, now)).toBe(false);
    expect(isReportExpired(null, now - day - 1, day, now)).toBe(true);
    expect(isReportExpired(now - day - 1, now - day - 1, 0, now)).toBe(false);
  });
});

describe("rate limit", () => {
  test("sliding window menolak lewat batas dan pulih setelah jendela", () => {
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

describe("helper permukaan baru (tanpa jaringan)", () => {
  test("parseEmailAuth membaca SPF -all dan DMARC reject pct", () => {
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

  test("detectCdnWaf dari header dan CNAME, tanpa mengarang", () => {
    const cf = detectCdnWaf(new Headers({ "cf-ray": "abc-SIN", server: "cloudflare" }));
    expect(cf.map((c) => c.name)).toEqual(["Cloudflare"]);
    const viaCname = detectCdnWaf(new Headers(), ["d123.cloudfront.net"]);
    expect(viaCname.map((c) => c.name)).toEqual(["AWS CloudFront"]);
    expect(detectCdnWaf(new Headers({ server: "nginx/1.24.0" }))).toEqual([]);
  });

  test("versionFromQuery: ver x.y diterima, v pendek ditolak", () => {
    expect(versionFromQuery(new URL("https://example.com/a.js?ver=3.4.1"))).toBe("3.4.1");
    expect(versionFromQuery(new URL("https://example.com/a.js?version=1.2"))).toBe("1.2");
    expect(versionFromQuery(new URL("https://example.com/a.js?v=1.2.3"))).toBe("1.2.3");
    expect(versionFromQuery(new URL("https://example.com/a.js?v=12345"))).toBeNull();
    expect(versionFromQuery(new URL("https://example.com/a.js?v=1.2"))).toBeNull();
  });

  test("parseCookies membaca flag tanpa menyimpan nilai", () => {
    const cookies = parseCookies([
      "session=rahasia; Secure; HttpOnly; SameSite=Lax; Path=/",
      "pref=dark; Path=/",
    ]);
    expect(cookies).toEqual([
      { name: "session", secure: true, httpOnly: true, sameSite: "Lax" },
      { name: "pref", secure: false, httpOnly: false, sameSite: null },
    ]);
    expect(JSON.stringify(cookies)).not.toContain("rahasia");
  });

  test("computeSurfaceScore: kuat vs lemah, item tak diketahui tidak dihitung", () => {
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
    strong.cors = { checked: true, problem: false, allowOrigin: null, allowCredentials: false, note: "ok" };
    strong.mixedContent = { count: 0, examples: [] };
    strong.securityTxt = { present: true, url: "https://example.com/.well-known/security.txt", contact: "mailto:a@example.com", expires: null };
    const strongScore = computeSurfaceScore(strong);
    expect(strongScore.score).toBe(100);
    expect(strongScore.label).toBe("Kuat");

    const weak = partialWith([]);
    weak.finalUrl = "http://example.com/";
    weak.securityHeaders = Array.from({ length: 8 }, (_, i) => ({
      name: `h${i}`, present: false, value: null,
    }));
    weak.dns = { ...strong.dns, spf: null, spfAll: null, dmarc: null, dmarcPolicy: null, dnssec: false };
    weak.cors = { checked: true, problem: true, allowOrigin: "*", allowCredentials: true, note: "buruk" };
    weak.mixedContent = { count: 2, examples: ["http://example.com/a.js"] };
    weak.securityTxt = { present: false, url: null, contact: null, expires: null };
    const weakScore = computeSurfaceScore(weak);
    expect(weakScore.score).toBeLessThan(40);
    expect(weakScore.label).toBe("Lemah");
    // Cookie tak teramati = tidak diketahui, tidak ikut penyebut.
    expect(weakScore.items.find((i) => i.key === "cookie")?.status).toBe("tidak diketahui");
  });

  test("laporan parsial 403 dari fixture, bukan error total", async () => {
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
    expect(partial.partialReason).toContain("403");
    expect(partial.cdnWaf.map((c) => c.name)).toContain("Cloudflare");
    const score = computeSurfaceScore(partial);
    expect(score.score).toBeGreaterThanOrEqual(0);
    expect(score.items.length).toBeGreaterThan(0);
  });
});

describe("bukti kepemilikan mode pemilik (tanpa jaringan)", () => {
  const token = "a".repeat(64);

  test("DNS TXT: hanya celah-verify=<token persis> yang cocok", () => {
    expect(txtProofMatches([`celah-verify=${token}`], token)).toBe(true);
    expect(txtProofMatches([`  celah-verify=${token.toUpperCase()}  `], token)).toBe(true);
    expect(txtProofMatches(["v=spf1 -all", `celah-verify=${"b".repeat(64)}`], token)).toBe(false);
    expect(txtProofMatches([`celah-verify=${token} ekstra`], token)).toBe(false);
    expect(txtProofMatches([], token)).toBe(false);
  });

  test("file well-known: token saja atau celah-verify=<token> per baris", () => {
    expect(fileProofMatches(`${token}\n`, token)).toBe(true);
    expect(fileProofMatches(`celah-verify=${token}`, token)).toBe(true);
    expect(fileProofMatches(`baris lain\n${token}\n`, token)).toBe(true);
    expect(fileProofMatches(`token saya ${token}`, token)).toBe(false);
    expect(fileProofMatches("b".repeat(64), token)).toBe(false);
    expect(fileProofMatches("", token)).toBe(false);
  });

  test("meta tag: name celah-verify + content token persis", () => {
    expect(metaProofMatches(`<meta name="celah-verify" content="${token}">`, token)).toBe(true);
    expect(metaProofMatches(`<meta content='${token}' name='celah-verify'>`, token)).toBe(true);
    expect(metaProofMatches(`<meta name="celah-verify" content="${"b".repeat(64)}">`, token)).toBe(false);
    expect(metaProofMatches(`<meta name="description" content="${token}">`, token)).toBe(false);
    expect(metaProofMatches(`<p>${token}</p>`, token)).toBe(false);
  });

  test("parseOwnerDomain: domain saja, bukan IP/port/localhost", () => {
    expect(parseOwnerDomain("example.com")).toBe("example.com");
    expect(parseOwnerDomain("https://www.Example.com/path")).toBe("www.example.com");
    expect(() => parseOwnerDomain("93.184.216.34")).toThrow();
    expect(() => parseOwnerDomain("example.com:8443")).toThrow();
    expect(() => parseOwnerDomain("localhost")).toThrow();
    expect(() => parseOwnerDomain("192.168.1.1")).toThrow();
  });

  test("user agent panduan WAF adalah UA mandiri persis", () => {
    expect(CELAH_USER_AGENT).toBe("CELAH/0.1 (+https://github.com/faudzanulhakim/celah-coys)");
  });
});

describe("parse CT log crt.sh (tanpa jaringan)", () => {
  test("dedupe, wildcard/email/apex/domain lain dibuang, hanya subdomain sah", () => {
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

  test("domain target lain tidak ikut terbawa", () => {
    expect(
      parseCtEntries([{ name_value: "www.example.co.id\nwww.example.com" }], "example.co.id"),
    ).toEqual(["www.example.co.id"]);
    expect(parseCtEntries([], "example.com")).toEqual([]);
  });
});

describe("analisis bundle JS (tanpa jaringan, bukan render)", () => {
  test("React: versi terbaca dari pasangan version+rendererPackageName", () => {
    const found = detectBundleComponents(
      `var x={version:"18.3.1",rendererPackageName:"react-dom",reconcilerVersion:"18.3.1"};`,
      "/assets/index-abc.js",
    );
    const react = found.find((c) => c.name === "React");
    expect(react?.version).toBe("18.3.1");
    expect(react?.versionConfidence).toBe("kuat");
    expect(react?.evidence).toContain("Analisis bundle");
  });

  test("Angular: versi terbaca dari pasangan ng-version di bundle Ivy", () => {
    const found = detectBundleComponents(
      `ɵɵdefineComponent({type:A});host.setAttribute("ng-version","17.3.0");`,
      "/main.js",
    );
    const angular = found.find((c) => c.name === "Angular");
    expect(angular?.version).toBe("17.3.0");
    expect(angular?.versionConfidence).toBe("kuat");
  });

  test("marker tanpa versi: terdeteksi tapi versi tidak diklaim", () => {
    const found = detectBundleComponents(`Symbol.for("react.element")`, "/app.js");
    const react = found.find((c) => c.name === "React");
    expect(react).toBeDefined();
    expect(react?.version).toBeNull();
    expect(react?.versionConfidence).toBe("tidak diketahui");
  });

  test("substring nama vendor polos tidak jadi deteksi", () => {
    expect(detectBundleComponents("react angular vue jquery bootstrap", "/app.js")).toEqual([]);
  });
});

describe("GHSA/NVD + dedupe lintas sumber", () => {
  const comp = (over: Partial<Component>): Component => ({
    name: "Nginx", kind: "server", version: "1.24.0", versionConfidence: "sedang",
    evidence: "Header Server: nginx/1.24.0", npmPackage: null, note: null,
    checkedCve: false, ...over,
  });

  test("peta CPE hanya komponen terkurasi berversi", () => {
    expect(cpeForComponent(comp({}))?.cpe).toBe("cpe:2.3:a:f5:nginx:1.24.0");
    expect(cpeForComponent(comp({ name: "Microsoft IIS", version: "10.0" }))?.product)
      .toBe("internet_information_services");
    expect(cpeForComponent(comp({ name: "WordPress", kind: "cms", version: "6.4.2" }))?.bannerOnly).toBe(false);
    expect(cpeForComponent(comp({ name: "WordPress", kind: "plugin", version: "6.4.2" }))).toBeNull();
    expect(cpeForComponent(comp({ name: "Cloudflare", version: "1.0" }))).toBeNull();
    expect(cpeForComponent(comp({ version: null }))).toBeNull();
    expect(cpeForComponent(comp({ name: "WordPress", kind: "cms", version: "7.3-alpha" }))).toBeNull();
  });

  test("temuan NVD banner maksimal kemungkinan, rentang divalidasi ulang", () => {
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
          descriptions: [{ lang: "en", value: "di luar rentang" }],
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
          descriptions: [{ lang: "en", value: "produk lain" }],
          configurations: [{ nodes: [{ cpeMatch: [{
            vulnerable: true,
            criteria: "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
          }] }] }],
        },
      },
    ];
    const found = nvdFindings(comp({}), vulns as never, null);
    expect(found.map((f) => f.cveId)).toEqual(["CVE-2024-1111"]);
    expect(found[0]?.confidence).toBe("kemungkinan");
    expect(found[0]?.sources).toEqual(["NVD"]);
    expect(found[0]?.fixedVersion).toBe("1.25.0");
    expect(found[0]?.affectedRange).toContain("< 1.25.0");
  });

  test("dedupe menggabung sumber/alias/referensi tanpa duplikat CVE", () => {
    const base: Finding = {
      id: "uuid-wpv", component: "Nginx", version: "1.24.0", cveId: "CVE-2024-1111",
      severityLabel: null, cvss: null, cvssVector: null, summary: "singkat",
      fixedVersion: null, affectedRange: null,
      references: [{ type: "Advisory", url: "https://example.com/a" }],
      kev: false, kevDateAdded: null, epss: null, epssPercentile: null,
      confidence: "kemungkinan", evidence: "banner", sources: ["WPVulnerability"],
    };
    const merged = dedupeFindings([
      base,
      { ...base, id: "Nginx|CVE-2024-1111", sources: ["NVD"], cvss: 7.5,
        summary: "ringkasan NVD yang lebih panjang dari sumber pertama",
        references: [{ type: "NVD", url: "https://nvd.nist.gov/x" }] },
      { ...base, id: "jQuery|CVE-2020-11023", component: "jQuery", cveId: "CVE-2020-11023",
        confidence: "terkonfirmasi", sources: ["OSV", "GHSA"], aliases: ["GHSA-gxr4-xjj5-5px2"] },
    ]);
    expect(merged).toHaveLength(2);
    const nginx = merged.find((f) => f.component === "Nginx");
    expect(nginx?.sources).toEqual(["WPVulnerability", "NVD"]);
    expect(nginx?.cvss).toBe(7.5);
    expect(nginx?.references).toHaveLength(2);
    expect(nginx?.confidence).toBe("kemungkinan");
    const jquery = merged.find((f) => f.component === "jQuery");
    expect(jquery?.aliases).toEqual(["GHSA-gxr4-xjj5-5px2"]);
  });
});

describe("guard render headless", () => {
  test("request non-publik diblokir, publik dan data: lolos", async () => {
    expect(await renderRequestAllowed("https://example.com/app.js", publicResolver)).toBe(true);
    expect(await renderRequestAllowed("https://rebind.example.com/", privateResolver)).toBe(false);
    expect(await renderRequestAllowed("http://127.0.0.1:3000/admin", publicResolver)).toBe(false);
    expect(await renderRequestAllowed("http://169.254.169.254/latest/meta-data/", publicResolver)).toBe(false);
    expect(await renderRequestAllowed("file:///etc/passwd", publicResolver)).toBe(false);
    expect(await renderRequestAllowed("https://foo.local/x", publicResolver)).toBe(false);
    expect(await renderRequestAllowed("data:text/plain,halo", publicResolver)).toBe(true);
  });

  test("probe DOM render: versi terbaca kuat, marker tanpa versi tidak diklaim", () => {
    const partial = partialWith([]);
    partial.render = {
      method: "render-headless", rendered: true, requests: 10,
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
    expect(byName.get("React")?.evidence).toContain("Render headless");
    expect(byName.get("Next.js")?.version).toBeNull();
    expect(byName.get("jQuery")?.version).toBe("3.7.1");
    expect(partial.render?.runtimeAssets).toBe(2);
  });
});

import {
  buildStackInventory, inventoryConfidenceText, inventoryStatusText,
} from "../client/src/stackInventory";

describe("inventaris stack (builder murni)", () => {
  const source = {
    components: [
      { name: "Cloudflare", kind: "server", version: null, versionConfidence: "tidak diketahui", evidence: "header cf-ray", note: null, checkedCve: false },
      { name: "nginx", kind: "server", version: "1.24.0", versionConfidence: "sedang", evidence: "header Server: nginx/1.24.0", note: null, checkedCve: true },
      { name: "WordPress", kind: "cms", version: "6.5.2", versionConfidence: "kuat", evidence: "meta generator", note: null, checkedCve: true },
      { name: "jQuery", kind: "library", version: "1.12.4", versionConfidence: "kuat", evidence: "berkas jquery-1.12.4.min.js", note: null, checkedCve: true },
      { name: "React", kind: "framework", version: null, versionConfidence: "tidak diketahui", evidence: "root React di DOM", note: null, checkedCve: false },
    ],
    findings: [
      { component: "jQuery", confidence: "terkonfirmasi" as const, kev: true },
      { component: "jQuery", confidence: "terkonfirmasi" as const, kev: false },
      { component: "nginx", confidence: "kemungkinan" as const, kev: false },
    ],
    cdnWaf: [{ name: "Cloudflare", evidence: "header cf-ray" }],
  };

  test("lapisan urut edge→server→framework→cms→library, edge tidak dobel", () => {
    const inv = buildStackInventory(source);
    expect(inv.layers.map((l) => l.key)).toEqual(["edge", "server", "framework", "cms", "library"]);
    expect(inv.total).toBe(5);
    expect(inv.versioned).toBe(3);
    expect(inv.unverified).toBe(2);
    expect(inv.clean).toBe(1);
    const server = inv.layers.find((l) => l.key === "server");
    expect(server?.rows.map((r) => r.name)).toEqual(["nginx"]);
  });

  test("status per baris dari temuan: bahaya/kemungkinan/aman/belum", () => {
    const inv = buildStackInventory(source);
    const rows = new Map(inv.layers.flatMap((l) => l.rows).map((r) => [r.name, r]));
    expect(rows.get("jQuery")?.status).toBe("bahaya");
    expect(rows.get("jQuery")?.confirmedCount).toBe(2);
    expect(rows.get("jQuery")?.kevCount).toBe(1);
    expect(rows.get("nginx")?.status).toBe("kemungkinan");
    expect(rows.get("WordPress")?.status).toBe("aman");
    expect(rows.get("React")?.status).toBe("belum");
    expect(rows.get("Cloudflare")?.status).toBe("belum");
    expect(inventoryStatusText(rows.get("jQuery")!)).toContain("2 CVE terkonfirmasi");
    expect(inventoryStatusText(rows.get("WordPress")!)).toContain("bersih");
    expect(inventoryConfidenceText(rows.get("React")!)).toBe("versi tidak terekspos");
  });

  test("label EN dan hasil kosong jujur", () => {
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

describe("perluasan scanning maksimal (murni)", () => {
  test("layanan pihak ketiga khas terdeteksi, vendor polos tidak", () => {
    const html = `
      <script src="https://www.googletagmanager.com/gtm.js?id=GTM-ABC123"></script>
      <script src="https://js.stripe.com/v3"></script>
      <script src="https://client.crisp.chat/l.js"></script>
      <link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet">
      <script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
      <p>Kami memakai Stripe dan Google untuk pembayaran.</p>`;
    const names = detectServices(html).map((c) => c.name);
    expect(names).toContain("Google Tag Manager");
    expect(names).toContain("Stripe");
    expect(names).toContain("Crisp");
    expect(names).toContain("Google Fonts");
    expect(names).toContain("Cloudflare Turnstile");
    expect(detectServices("<p>Stripe Google Intercom</p>")).toEqual([]);
  });

  test("parser robots + manifest", () => {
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
      JSON.stringify({ name: "Contoh App", short_name: "Contoh", display: "standalone", icons: [{}, {}], theme_color: "#111111" }),
      "https://example.com/manifest.webmanifest",
    );
    expect(manifest?.name).toBe("Contoh App");
    expect(manifest?.iconCount).toBe(2);
    expect(parseManifest("<html>bukan json</html>", "https://example.com/m.json")).toBeNull();
    expect(parseManifest("{}", "https://example.com/m.json")).toBeNull();
  });

  test("referensi API dicatat tanpa query token, metode dari panggilan", () => {
    const code = `
      fetch("/api/users?token=rahasia");
      fetch("https://api.example.com/v1/orders", { method: "POST" });
      axios.delete("/api/items/3");
      const ws = new WebSocket("wss://example.com/socket");
      const gql = "/graphql";
      fetch("/halaman-biasa");
    `;
    const refs = extractApiReferences(code, "https://example.com/", "bundle uji");
    expect(refs).toContainEqual({ kind: "rest", method: "GET", url: "https://example.com/api/users", source: "bundle uji" });
    expect(refs).toContainEqual({ kind: "rest", method: "POST", url: "https://api.example.com/v1/orders", source: "bundle uji" });
    expect(refs).toContainEqual({ kind: "rest", method: "DELETE", url: "https://example.com/api/items/3", source: "bundle uji" });
    expect(refs.some((r) => r.kind === "websocket")).toBe(true);
    expect(refs.some((r) => r.kind === "graphql" && r.url.endsWith("/graphql"))).toBe(true);
    expect(JSON.stringify(refs)).not.toContain("rahasia");
    expect(refs.some((r) => r.url.includes("halaman-biasa"))).toBe(false);
  });

  test("ranking subdomain menarik dari fakta publik", () => {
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
