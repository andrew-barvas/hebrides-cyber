import { describe, it, expect, vi, afterEach } from "vitest";
import { checkWebApp, extractWpPluginSlugs, extractWpThemeSlugs, isVersionBelow, parseThemeHeader, type WebAppResult } from "./webapp";

afterEach(() => vi.unstubAllGlobals());

const NO_CMS = { isWordPress: false, isJoomla: false, isDrupal: false, isMagento: false, isShopify: false };
const ORIGIN = "https://example.com";

type Site = {
  page?: string;
  robots?: string;
  optionsHeaders?: Record<string, string>;
  notFound?: { body: string; type?: string };
  /** The made-up address asked first, to learn what a missing file looks like, gets a 503. */
  baselineFails?: boolean;
  /** What every address the site doesn't have answers instead of a 404: its own page, or a move to another path. */
  catchAll?: { body: string; movesTo?: string };
  cors?: Record<string, string>;
  paths?: Record<string, { status?: number; body?: string; type?: string }>;
};

/** One fake site. Anything not described answers 404, including OSV lookups. */
function serve(site: Site) {
  const fetchMock = vi.fn(async (url: string, init: RequestInit = {}) => {
    const path = url.startsWith(ORIGIN) ? url.slice(ORIGIN.length) || "/" : url;
    const headers = new Headers(init.headers);
    if (init.method === "OPTIONS") return new Response(null, { status: 204, headers: site.optionsHeaders ?? {} });
    if (path === "/" || path === "/home") {
      if (headers.get("origin")) return new Response("", { headers: site.cors ?? {} });
      return new Response(site.page ?? "<html></html>", { headers: { "content-type": "text/html" } });
    }
    if (path === "/robots.txt" && site.robots !== undefined) return new Response(site.robots);
    const known = site.paths?.[path];
    if (known) return new Response(known.body ?? "", { status: known.status ?? 200, headers: { "content-type": known.type ?? "text/plain" } });
    if (path.startsWith("/hc-probe-") && site.notFound) {
      return new Response(site.notFound.body, { status: 404, headers: { "content-type": site.notFound.type ?? "text/html" } });
    }
    if (site.baselineFails && path.startsWith("/hc-probe-")) return new Response("", { status: 503 });
    if (site.catchAll) {
      const page = new Response(site.catchAll.body, { headers: { "content-type": "text/html" } });
      if (site.catchAll.movesTo) Object.defineProperties(page, { redirected: { value: true }, url: { value: `${ORIGIN}${site.catchAll.movesTo}` } });
      return page;
    }
    return new Response("Not found", { status: 404, headers: { "content-type": "text/html" } });
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

async function scan(site: Site, cms = NO_CMS) {
  serve(site);
  const result = await checkWebApp(`${ORIGIN}/`, cms);
  if (result.status !== "checked") throw new Error(JSON.stringify(result));
  return result as Extract<WebAppResult, { status: "checked" }>;
}

describe("isVersionBelow", () => {
  it("compares to the patch level", () => {
    expect(isVersionBelow("4.17.15", "4.17.21")).toBe(true);
    expect(isVersionBelow("4.17.21", "4.17.21")).toBe(false);
    expect(isVersionBelow("3.5", "3.5.0")).toBe(false);
    expect(isVersionBelow("3.4", "3.5.0")).toBe(true);
    expect(isVersionBelow("10.0.0", "9.9.9")).toBe(false);
  });
});

describe("robots.txt", () => {
  it("collects disallowed paths, flags the interesting ones, and reads sitemaps", async () => {
    const { robots } = await scan({ robots: "User-agent: *\nDisallow: /admin/\nDisallow: /blog/drafts\nSitemap: https://example.com/sitemap.xml\n" });
    expect(robots).toEqual({
      accessible: true,
      interestingPaths: ["/admin/"],
      allDisallowed: ["/admin/", "/blog/drafts"],
      sitemapUrls: ["https://example.com/sitemap.xml"],
    });
  });

  it("reports an inaccessible robots.txt without failing the check", async () => {
    expect((await scan({})).robots?.accessible).toBe(false);
  });
});

describe("HTTP methods", () => {
  it("flags dangerous methods the server's Allow header lists", async () => {
    const { httpMethods } = await scan({ optionsHeaders: { allow: "GET, HEAD, PUT, DELETE, TRACE" } });
    expect(httpMethods.dangerousMethods).toEqual(["PUT", "DELETE", "TRACE"]);
  });

  // Regression: a CORS preflight default list was reported as "server allows PUT/DELETE".
  it("ignores Access-Control-Allow-Methods, which is CORS, not the server's methods", async () => {
    const { httpMethods } = await scan({ optionsHeaders: { "access-control-allow-methods": "GET, POST, PUT, DELETE, PATCH" } });
    expect(httpMethods).toEqual({ allowHeader: null, dangerousMethods: [] });
  });
});

describe("error page disclosure", () => {
  it("recognises a framework's own error page", async () => {
    const { errorDisclosure } = await scan({
      notFound: { body: "Traceback (most recent call last):\n  File \"/app/views.py\", line 12, in index" },
    });
    expect(errorDisclosure.disclosedStrings).toEqual(expect.arrayContaining(["Python stack trace", "Django debug traceback"]));
  });

  it("recognises a Laravel stack and a version-stamped nginx page", async () => {
    const laravel = await scan({ notFound: { body: "at Illuminate\\Routing\\Router->dispatch()" } });
    expect(laravel.errorDisclosure.disclosedStrings).toEqual(["Laravel debug page"]);
    const nginx = await scan({ notFound: { body: "<hr><center>nginx/1.18.0</center>" } });
    expect(nginx.errorDisclosure.disclosedStrings).toEqual(["Nginx version in error page"]);
  });

  // Regression: ordinary 404 copy matched the bare words "Whoops!", "ASP.NET" and "Laravel".
  it("does not flag a friendly 404 that merely names a framework", async () => {
    const { errorDisclosure } = await scan({
      notFound: { body: "<h1>Whoops! Page not found</h1><p>We build sites in Laravel and ASP.NET. Ask about ActiveRecord tuning.</p>" },
    });
    expect(errorDisclosure.disclosesFramework).toBe(false);
  });

  it("only inspects HTML or text responses", async () => {
    const { errorDisclosure } = await scan({ notFound: { body: '{"trace":"java.lang.NullPointerException"}', type: "application/json" } });
    expect(errorDisclosure).toEqual({ probed: true, disclosesFramework: false, disclosedStrings: [] });
  });
});

describe("CORS reflected origin", () => {
  it("reports reflection, and credentials only alongside it", async () => {
    const reflected = await scan({ cors: { "access-control-allow-origin": "https://evil.example.com", "access-control-allow-credentials": "true" } });
    expect(reflected.corsReflected).toMatchObject({ reflectsOrigin: true, credentialsAllowed: true });

    const wildcard = await scan({ cors: { "access-control-allow-origin": "*", "access-control-allow-credentials": "true" } });
    expect(wildcard.corsReflected).toMatchObject({ reflectsOrigin: false, credentialsAllowed: false });
  });
});

describe("JS library versions", () => {
  const lib = async (page: string, name: string) => (await scan({ page })).jsLibraries.find((l) => l.name === name);

  it("flags a vulnerable version named in the filename, with CVEs from the reason as fallback", async () => {
    expect(await lib('<script src="/js/jquery-3.4.1.min.js"></script>', "jQuery")).toMatchObject({
      version: "3.4.1",
      isVulnerable: true,
      cveIds: ["CVE-2020-11022"],
    });
  });

  // Regression: the major.minor threshold passed versions inside the CVE range.
  it("flags patch releases below the fix", async () => {
    expect(await lib('<script src="/lodash-4.17.15.min.js"></script>', "Lodash")).toMatchObject({ isVulnerable: true });
    expect(await lib('<script src="/moment-2.29.1.min.js"></script>', "Moment.js")).toMatchObject({ isVulnerable: true });
    expect(await lib('<script src="/lodash-4.17.21.min.js"></script>', "Lodash")).toMatchObject({ isVulnerable: false });
  });

  // Regression: the CDN path carries the version; the filename alone didn't.
  it("reads the version from cdnjs, jsDelivr and unpkg paths", async () => {
    expect(await lib('<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js"></script>', "jQuery")).toMatchObject({
      version: "3.4.1",
      isVulnerable: true,
    });
    expect(await lib('<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>', "Bootstrap")).toMatchObject({
      version: "5.3.3",
      isVulnerable: false,
    });
    expect(await lib('<script src="https://unpkg.com/angular@1.8.3/angular.min.js"></script>', "AngularJS")).toMatchObject({
      version: "1.8.3",
      isVulnerable: true,
    });
  });

  it("reports a library with no readable version as informational", async () => {
    expect(await lib('<script src="/assets/moment.min.js"></script>', "Moment.js")).toMatchObject({ version: "unknown", isVulnerable: false });
  });

  it("does not mistake Angular 2+ packages for AngularJS", async () => {
    expect(await lib('<script src="https://cdn.jsdelivr.net/npm/@angular/core@17.0.0/fesm2022/core.mjs"></script>', "AngularJS")).toBeUndefined();
  });
});

describe("Subresource Integrity", () => {
  it("flags cross-origin scripts and stylesheets with no integrity attribute", async () => {
    const { unprotectedResources } = await scan({
      page: [
        '<script src="https://cdn.example.net/a.js"></script>',
        '<script src="https://cdn.example.net/b.js" integrity="sha384-abc" crossorigin="anonymous"></script>',
        '<script src="/local.js"></script>',
        "<script>inline()</script>",
        '<link href="https://fonts.example.net/f.css" rel="stylesheet">',
        '<link rel="stylesheet" href="/site.css">',
      ].join("\n"),
    });
    expect(unprotectedResources).toEqual([
      { kind: "script", url: "https://cdn.example.net/a.js" },
      { kind: "stylesheet", url: "https://fonts.example.net/f.css" },
    ]);
  });

  it("caps the list at 15", async () => {
    const page = Array.from({ length: 30 }, (_, i) => `<script src="https://cdn${i}.example.net/x.js"></script>`).join("");
    expect((await scan({ page })).unprotectedResources).toHaveLength(15);
  });
});

describe("CMS deep scans", () => {
  it("skips every CMS probe when nothing was fingerprinted", async () => {
    const result = await scan({});
    expect(result).toMatchObject({ wordpress: null, joomla: null, drupal: null });
  });

  it.each([
    ["serves its own page", { body: "<html><div id=root></div>Our shop, open Monday to Saturday</html>" }],
    ["sends you to the home page", { body: "<html>Home</html>", movesTo: "/" }],
  ])("reports no exposed files on a site that %s for any address", async (_how, catchAll) => {
    const all = { ...NO_CMS, isWordPress: true, isJoomla: true, isDrupal: true };
    const { wordpress, joomla, drupal } = await scan({ catchAll }, all);
    expect(wordpress).toMatchObject({ xmlRpcEnabled: false, debugLogAccessible: false });
    expect(JSON.stringify([wordpress, joomla, drupal])).not.toMatch(/"(readme|wpCron|htaccess|updatePhp|installFiles)\w*":true/i);
  });

  it("says it couldn't tell, not that files are exposed, when it can't learn what a missing file looks like", async () => {
    const result = await scan({ catchAll: { body: "<html>Our shop</html>" }, baselineFails: true }, { ...NO_CMS, isWordPress: true });
    expect(result.wordpress).toMatchObject({ debugLogAccessible: false, readmeAccessible: false, wpCronAccessible: false });
    expect(result.incompleteChecks).toEqual(expect.arrayContaining(["webapp.wp-debug-log", "webapp.wp-readme", "webapp.wp-cron"]));
  });

  it("still finds a real debug log on such a site, and XML-RPC as WordPress answers it now", async () => {
    const { wordpress } = await scan(
      { catchAll: { body: "<html>Our shop</html>" }, paths: { "/wp-content/debug.log": { body: "[01-Dec-2026] PHP Fatal error: Uncaught Error in /srv/www/wp-config.php" }, "/xmlrpc.php": { status: 405, body: "XML-RPC server accepts POST requests only." } } },
      { ...NO_CMS, isWordPress: true }
    );
    expect(wordpress).toMatchObject({ xmlRpcEnabled: true, debugLogAccessible: true });
  });

  it("WordPress: reads exposed users and real plugin readme versions", async () => {
    const { wordpress } = await scan(
      {
        paths: {
          "/xmlrpc.php": { body: "XML-RPC server accepts POST requests only." },
          "/wp-json/wp/v2/users": { body: JSON.stringify([{ name: "Site Admin", slug: "admin" }]), type: "application/json" },
          "/wp-content/plugins/elementor/readme.txt": { body: "=== Elementor ===\nStable tag: 3.5.0\n" },
          // A 200 with no Stable tag is not a plugin.
          "/wp-content/plugins/jetpack/readme.txt": { body: "<html>maintenance page</html>" },
        },
      },
      { ...NO_CMS, isWordPress: true }
    );
    expect(wordpress).toMatchObject({
      xmlRpcEnabled: true,
      userEnumerationPossible: true,
      enumeratedUsers: ["Site Admin"],
      debugLogAccessible: false,
      plugins: [{ slug: "elementor", name: "Elementor", version: "3.5.0" }],
    });
  });

  it("extractWpPluginSlugs reads plugin slugs from asset URLs, de-duplicated, ignoring themes and junk", () => {
    const html = [
      '<link href="/wp-content/plugins/Elementor/css/a.css?ver=3.5.0">',
      '<script src="https://example.com/wp-content/plugins/elementor/js/b.js"></script>',
      '<script src="/wp-content/plugins/some-booking_plugin/x.js"></script>',
      '<link href="/wp-content/themes/twentytwentyfour/style.css">',
      '<img src="/wp-content/uploads/2026/photo.jpg">',
      '<a href="/wp-content/plugins/../../etc/passwd/">x</a>',
    ].join("\n");
    expect(extractWpPluginSlugs(html)).toEqual(["elementor", "some-booking_plugin"]);
  });

  it("extractWpPluginSlugs caps what a hostile page can make us probe", () => {
    const html = Array.from({ length: 200 }, (_, i) => `<script src="/wp-content/plugins/p${i}/a.js"></script>`).join("");
    expect(extractWpPluginSlugs(html)).toHaveLength(40);
  });

  // Regression for the 20-slug shortlist: a plugin outside it was never found.
  it("WordPress: finds a plugin the page loads that isn't on the shortlist, and flags ones it can't version", async () => {
    const { wordpress } = await scan(
      {
        page: [
          '<script src="/wp-content/plugins/amelia/js/x.js"></script>',
          '<script src="/wp-content/plugins/locked-down/js/y.js"></script>',
        ].join(""),
        paths: {
          "/wp-content/plugins/amelia/readme.txt": { body: "=== Amelia ===\nStable tag: 6.1.2\n" },
          // readme.txt blocked (not a 200): seen in use, version unreadable.
          "/wp-content/plugins/locked-down/readme.txt": { status: 403, body: "Forbidden" },
        },
      },
      { ...NO_CMS, isWordPress: true }
    );
    expect(wordpress?.plugins).toEqual([{ slug: "amelia", name: "amelia", version: "6.1.2" }]);
    expect(wordpress?.pluginsWithoutVersion).toEqual(["locked-down"]);
  });

  it("parseThemeHeader needs a real Theme Name, and reads the version", () => {
    expect(parseThemeHeader("/*\nTheme Name: Astra\nVersion: 4.6.0\nAuthor: x\n*/\nbody{}")).toEqual({ name: "Astra", version: "4.6.0" });
    expect(parseThemeHeader("<html>app shell</html>")).toBeNull();
    expect(parseThemeHeader("/* Version: 1.0 */")).toBeNull();
  });

  it("extractWpThemeSlugs reads at most three theme slugs", () => {
    const html = ["child", "parent", "x", "y"].map((t) => `<link href="/wp-content/themes/${t}/style.css">`).join("");
    expect(extractWpThemeSlugs(html)).toEqual(["child", "parent", "x"]);
  });

  it("WordPress: versions the active theme from its style.css, ignoring a theme whose header is missing", async () => {
    const { wordpress } = await scan(
      {
        page: '<link href="/wp-content/themes/astra/style.css"><link href="/wp-content/themes/fake/style.css">',
        paths: {
          "/wp-content/themes/astra/style.css": { body: "/*\nTheme Name: Astra\nVersion: 4.6.0\n*/", type: "text/css" },
          "/wp-content/themes/fake/style.css": { body: "body { color: red }", type: "text/css" },
        },
      },
      { ...NO_CMS, isWordPress: true }
    );
    expect(wordpress?.themes).toEqual([{ slug: "astra", name: "Astra", version: "4.6.0" }]);
  });

  // A site that answers every path with its shell must not "have" every plugin.
  it("WordPress: a catch-all site reports no plugins", async () => {
    serve({});
    const shell = "<html><body>app shell</body></html>";
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        url.endsWith("/wp-json/wp/v2/users") ? new Response("[]") : new Response(`${shell}\nStable tag: 1.0`, { status: 200, headers: { "content-type": "text/html" } })
      )
    );
    const result = await checkWebApp(`${ORIGIN}/`, { ...NO_CMS, isWordPress: true });
    expect(result.status === "checked" && result.wordpress?.plugins).toEqual([]);
  });

  it("Joomla: version from the manifest, and leftover install files", async () => {
    const { joomla } = await scan(
      {
        paths: {
          "/administrator/manifests/files/joomla.xml": { body: "<extension><version>3.9.27</version></extension>" },
          "/htaccess.txt": { body: "##\n# @package Joomla" },
        },
      },
      { ...NO_CMS, isJoomla: true }
    );
    expect(joomla).toEqual({ version: "3.9.27", installFilesPresent: true });
  });

  it("Drupal: version from CHANGELOG.txt and an exposed JSON:API", async () => {
    serve({});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/core/CHANGELOG.txt")) return new Response("Drupal 9.2.6, 2021-09-15\n");
        if (url.endsWith("/jsonapi")) return new Response("{}", { headers: { "content-type": "application/vnd.api+json" } });
        return new Response("Not found", { status: 404 });
      })
    );
    const result = await checkWebApp(`${ORIGIN}/`, { ...NO_CMS, isDrupal: true });
    expect(result.status === "checked" && result.drupal).toEqual({
      version: "9.2.6",
      updatePhpAccessible: false,
      jsonApiExposed: true,
      uid1ProfileAccessible: false,
    });
  });

  it("Magento: a real-looking env.php, a reachable downloader and the default admin path all count as exposed", async () => {
    const { magento } = await scan(
      {
        paths: {
          "/app/etc/env.php": { body: "<?php\nreturn array (\n  'db' => array(...),\n  'crypt' => array('key' => 'abc'),\n);" },
          "/downloader/": { body: "<title>Magento Connect Manager</title>" },
          "/admin": { body: "<form action=\"admin/auth/login\">Magento Admin</form>" },
        },
      },
      { ...NO_CMS, isMagento: true }
    );
    expect(magento).toEqual({ envPhpExposed: true, downloaderAccessible: true, defaultAdminPathAccessible: true });
  });

  it("Magento: a 200 that doesn't actually look like Magento's own content is not counted as exposed", async () => {
    const { magento } = await scan(
      {
        paths: {
          "/app/etc/env.php": { body: "<html>a generic 200 catch-all page, not real PHP config</html>" },
          "/downloader/": { body: "<html>also just the generic page</html>" },
          "/admin": { body: "<html>also just the generic page</html>" },
        },
      },
      { ...NO_CMS, isMagento: true }
    );
    expect(magento).toEqual({ envPhpExposed: false, downloaderAccessible: false, defaultAdminPathAccessible: false });
  });

  it("Magento: a 302 redirect from /admin to the real login path still counts as the default path", async () => {
    serve({});
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        if (url.endsWith("/admin")) return new Response(null, { status: 302, headers: { location: "/admin/" } });
        return new Response("Not found", { status: 404 });
      })
    );
    const result = await checkWebApp(`${ORIGIN}/`, { ...NO_CMS, isMagento: true });
    expect(result.status === "checked" && result.magento?.defaultAdminPathAccessible).toBe(true);
  });

  it("Magento checks never run unless isMagento is set", async () => {
    const { magento } = await scan({ paths: { "/app/etc/env.php": { body: "'db' => array(), 'crypt' => array()" } } }, NO_CMS);
    expect(magento).toBeNull();
  });

  it("Shopify: an exposed Admin API token is found and redacted", async () => {
    serve({ page: `<html><script>var t = "shpat_${"a1".repeat(16)}";</script></html>` });
    const result = await checkWebApp(`${ORIGIN}/`, { ...NO_CMS, isShopify: true });
    expect(result.status === "checked" && result.shopify).toEqual({ exposedAdminTokens: [`shpat_${"a1".repeat(2)}…`] });
  });

  it("Shopify: the public Storefront API token format is never flagged", async () => {
    serve({ page: `<html><script>Shopify.apiKey = "${"b2".repeat(16)}";</script></html>` });
    const result = await checkWebApp(`${ORIGIN}/`, { ...NO_CMS, isShopify: true });
    expect(result.status === "checked" && result.shopify).toEqual({ exposedAdminTokens: [] });
  });

  it("Shopify checks never run unless isShopify is set", async () => {
    serve({ page: `<html>shpat_${"a1".repeat(16)}</html>` });
    const result = await checkWebApp(`${ORIGIN}/`, NO_CMS);
    expect(result.status === "checked" && result.shopify).toBeNull();
  });
});

describe("checkWebApp", () => {
  it("returns an error result for an unparseable URL", async () => {
    expect((await checkWebApp("not a url", NO_CMS)).status).toBe("error");
  });

  it("is an error, not a clean result, when the network is down", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("ECONNRESET")));
    expect((await checkWebApp(`${ORIGIN}/`, NO_CMS)).status).toBe("error");
  });
});
