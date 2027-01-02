// Web application checks: robots.txt, HTTP methods, error page disclosure,
// WordPress deep scan (if detected), CORS reflected-origin, JS library
// versions, Subresource Integrity on cross-origin scripts/stylesheets.
// All checks are passive/safe read-only probes — no exploit code.
import { npmPackageNameFor, lookupNpmCveIds, extractCveIdsFromText } from "./osv";
import { compareRetireVersions, displayName, loadRetireRepository, matchRetire, type RetireRepository } from "./retireJs";
import { noSuchRecord } from "./dnsAnswer";
import { type Baseline, normaliseBody, fetchBaseline, matchesBaselineHeaders, isCatchAllBody, isNoAnswer } from "./httpProbe";

export type WebAppResult =
  | {
      status: "checked";
      robots: RobotsData | null;
      httpMethods: HttpMethodsData;
      errorDisclosure: ErrorDisclosureData;
      wordpress: WordPressData | null;
      joomla: JoomlaData | null;
      drupal: DrupalData | null;
      magento: MagentoData | null;
      shopify: ShopifyData | null;
      corsReflected: CorsReflectedData;
      jsLibraries: JsLibraryFinding[];
      unprotectedResources: UnprotectedResource[];
      /** checkIds whose request got no answer (findingLifecycle.ts). Some belong to checks fed by this one: see FED. */
      incompleteChecks?: string[];
    }
  | { status: "error"; note: string; incompleteChecks?: string[] };

export type CmsFlags = {
  isWordPress: boolean;
  isJoomla: boolean;
  isDrupal: boolean;
  isMagento: boolean;
  isShopify: boolean;
  /** The site's software couldn't be read, so no flag set means "unknown", not "no CMS". */
  unread?: boolean;
};

// ── Requests that got no answer ───────────────────────────────────────────────
// A dropped or refused request proves nothing, so the findings it could have
// raised are collected here and reported as incomplete (CLAUDE.md rule 7).

type Unread = Set<string>;
const mark = (unread: Unread, ids: readonly string[]) => ids.forEach((id) => unread.add(id));

const eolIds = (product: string) => [`eol.unsupported:${product}`, `eol.approaching:${product}`];

/** Findings other checks make from what this one reads: endOfLife.ts and wpvdb.ts see only the versions found here. */
const FED = {
  libraries: ["jquery", "bootstrap", "angular"].flatMap(eolIds),
  drupal: eolIds("drupal"),
  joomla: eolIds("joomla"),
  wordpress: ["wpvdb.plugin-vulnerability", "wpvdb.theme-vulnerability"],
};
/** Libraries read from scripts that endOfLife.ts also judges. Angular's version comes from the page. */
const SCRIPT_EOL: Record<string, string> = { jQuery: "jquery", Bootstrap: "bootstrap" };
const LIBRARY_IDS = ["webapp.vulnerable-js-lib", ...FED.libraries];
const WP_PAGE_IDS = ["webapp.wp-plugin-detected", "webapp.wp-plugins-unversioned", ...FED.wordpress];
const DRUPAL_VERSION_IDS = ["webapp.drupal-version-disclosed", ...FED.drupal];
const JOOMLA_VERSION_IDS = ["webapp.joomla-version-disclosed", ...FED.joomla];

/** Every finding that depends on knowing which CMS the site runs. */
const CMS_IDS = [
  ...["xmlrpc", "user-enum", "debug-log", "readme", "cron"].map((id) => `webapp.wp-${id}`),
  ...WP_PAGE_IDS,
  ...JOOMLA_VERSION_IDS,
  "webapp.joomla-install-files",
  ...DRUPAL_VERSION_IDS,
  "webapp.drupal-update-php",
  "webapp.drupal-jsonapi-exposed",
  "webapp.drupal-uid1-enumerable",
  "webapp.magento-env-php-exposed",
  "webapp.magento-downloader-accessible",
  "webapp.magento-default-admin-path",
  "webapp.shopify-admin-token-exposed",
];

/** The response, or null when there was none worth reading: `ids` are then unread. */
async function ask(url: string, init: RequestInit, unread: Unread, ids: readonly string[]): Promise<Response | null> {
  const res = await fetch(url, init).catch(() => null);
  if (res && !isNoAnswer(res.status)) return res;
  mark(unread, ids);
  return null;
}

/** The body, or "" when it was cut off: `ids` are then unread. */
async function bodyOf(res: Response, unread: Unread, ids: readonly string[]): Promise<string> {
  return res.text().catch(() => {
    mark(unread, ids);
    return "";
  });
}

export type RobotsData = {
  accessible: boolean;
  interestingPaths: string[];
  allDisallowed: string[];
  sitemapUrls: string[];
};

export type HttpMethodsData = {
  allowHeader: string | null;
  dangerousMethods: string[];
};

export type ErrorDisclosureData = {
  probed: boolean;
  disclosesFramework: boolean;
  disclosedStrings: string[];
};

export type WordPressData = {
  xmlRpcEnabled: boolean;
  userEnumerationPossible: boolean;
  debugLogAccessible: boolean;
  readmeAccessible: boolean;
  wpCronAccessible: boolean;
  enumeratedUsers: string[];
  plugins: DetectedPlugin[];
  /** Plugin slugs the page loads assets from whose version couldn't be read. Optional: older stored scans lack it. */
  pluginsWithoutVersion?: string[];
  /** Themes the page loads, versioned from their style.css header. Optional: older stored scans lack it. */
  themes?: DetectedPlugin[];
};

// A plugin name + version pair read from the plugin's own public readme.txt.
// See the "WordPress plugin version detection" section below for how this is
// produced and why no cveIds field exists here (OSV.dev has no WordPress
// plugin ecosystem — see src/lib/scanners/osv.ts's ecosystem comment).
export type DetectedPlugin = {
  slug: string;
  name: string;
  version: string;
};

export type JoomlaData = {
  // From the administrator manifest — null if unreadable or version absent.
  version: string | null;
  // htaccess.txt / web.config.txt: shipped by Joomla core, meant to be
  // renamed after install. Left in place, they're a signal the install was
  // never hardened — not a vulnerability in themselves.
  installFilesPresent: boolean;
};

export type DrupalData = {
  // From CHANGELOG.txt — null if unreadable or version absent.
  version: string | null;
  updatePhpAccessible: boolean;
  jsonApiExposed: boolean;
  // uid 1 is Drupal's built-in superuser account — a public profile page
  // there confirms the admin account exists and is reachable by URL.
  uid1ProfileAccessible: boolean;
};

export type MagentoData = {
  // app/etc/env.php holds the database credentials and the crypt key used
  // to encrypt every other stored secret — reading it is close to full
  // compromise. Content-checked (a "'db' =>" marker), not just a 200,
  // since a misconfigured server can 200 anything.
  envPhpExposed: boolean;
  // /downloader/ is Magento Connect Manager — deprecated, historically a
  // compromise vector, meant to be disabled in production.
  downloaderAccessible: boolean;
  // The admin panel reachable at Magento's own default path, rather than
  // the customised path every hardening guide recommends. Not a
  // vulnerability by itself — matches Joomla's installFilesPresent framing.
  defaultAdminPathAccessible: boolean;
};

export type ShopifyData = {
  // shpat_/shpca_/shppa_-prefixed tokens are Shopify's own Admin API /
  // custom-app / legacy-private-app formats — unlike the public,
  // intentionally client-side Storefront API token, these should never
  // appear in page source or a loaded script. Capped and redacted to the
  // prefix + a few characters; the full token is never stored in a finding.
  exposedAdminTokens: string[];
};

export type CorsReflectedData = {
  reflectsOrigin: boolean;
  credentialsAllowed: boolean;
  testedOrigin: string;
};

// A cross-origin <script> or <link rel="stylesheet"> the page loads without
// a Subresource Integrity hash. Same-origin resources are never checked —
// SRI protects against a *third party* being compromised or MITM'd, not
// against the site's own origin, so flagging a same-origin asset would be
// noise with no real protection story attached.
export type UnprotectedResource = { kind: "script" | "stylesheet"; url: string };

export type JsLibraryFinding = {
  name: string;
  version: string;
  isVulnerable: boolean;
  reason: string;
  // Populated for vulnerable libraries only. Best-effort: a live OSV.dev
  // lookup first, falling back to whatever CVE ids are already named in
  // `reason` if OSV is unreachable or has nothing for this exact version.
  // See src/lib/scanners/osv.ts for why this covers JS libraries specifically
  // and not every risky-software finding in the scanner suite.
  cveIds?: string[];
  /** Highest published severity among the matched vulnerabilities (retire.js data). Absent from the legacy path. */
  severity?: "low" | "medium" | "high" | "critical";
};

// ── Robots.txt ────────────────────────────────────────────────────────────────

const INTERESTING_PATH_PATTERNS = [
  /admin/i,   /backup/i,    /config/i,   /api/i,      /secret/i,
  /private/i, /internal/i,  /staging/i,  /dev/i,      /test/i,
  /dashboard/i, /upload/i,  /install/i,  /phpMyAdmin/i, /wp-admin/i,
  /\.env/i,   /\.git/i,    /database/i,
];

async function checkRobots(origin: string, unread: Unread): Promise<RobotsData | null> {
  const ids = ["webapp.robots-sensitive-paths"];
  try {
    const res = await ask(`${origin}/robots.txt`, { signal: AbortSignal.timeout(6_000) }, unread, ids);
    if (!res) return null;
    if (!res.ok) return { accessible: false, interestingPaths: [], allDisallowed: [], sitemapUrls: [] };

    const text = await res.text();
    if (!text.trim() || text.length > 100_000) {
      return { accessible: true, interestingPaths: [], allDisallowed: [], sitemapUrls: [] };
    }

    const lines = text.split(/\r?\n/);
    const disallowed: string[] = [];
    const sitemapUrls: string[] = [];

    for (const line of lines) {
      const trimmed = line.trim();
      const lower = trimmed.toLowerCase();
      if (lower.startsWith("disallow:")) {
        const path = trimmed.slice("disallow:".length).trim();
        if (path) disallowed.push(path);
      }
      if (lower.startsWith("sitemap:")) {
        const url = trimmed.slice("sitemap:".length).trim();
        if (url) sitemapUrls.push(url);
      }
    }

    const interestingPaths = disallowed.filter((p) =>
      INTERESTING_PATH_PATTERNS.some((re) => re.test(p))
    );

    return { accessible: true, interestingPaths, allDisallowed: disallowed, sitemapUrls };
  } catch {
    mark(unread, ids);
    return null;
  }
}

// ── HTTP dangerous methods ────────────────────────────────────────────────────

const DANGEROUS = ["PUT", "DELETE", "TRACE", "CONNECT", "PATCH"];

async function checkHttpMethods(targetUrl: string, unread: Unread): Promise<HttpMethodsData> {
  const res = await ask(targetUrl, { method: "OPTIONS", signal: AbortSignal.timeout(6_000) }, unread, ["webapp.dangerous-methods"]);
  // Allow only. Access-Control-Allow-Methods is a CORS preflight answer —
  // which methods a cross-origin caller may *ask* to use — and frameworks
  // send a permissive default list on every OPTIONS. It is not evidence the
  // server accepts PUT/DELETE, so it must not produce this finding.
  const allow = res?.headers.get("allow");
  if (!allow) return { allowHeader: null, dangerousMethods: [] };

  const methods = allow.toUpperCase().split(/[\s,]+/).map((m) => m.trim());
  const dangerous = methods.filter((m) => DANGEROUS.includes(m));
  return { allowHeader: allow, dangerousMethods: dangerous };
}

// ── Error page disclosure ─────────────────────────────────────────────────────

export const DISCLOSURE_PATTERNS: { re: RegExp; label: string }[] = [
  { re: /at\s+[\w.<>]+\([\w./\\:]+:\d+:\d+\)/,    label: "Node.js stack trace" },
  { re: /File ".*", line \d+, in /,                label: "Python stack trace" },
  { re: /\.(rb|py|php|java|cs):\d+:/,              label: "Source file path in error" },
  { re: /Exception in thread|java\.lang\./,        label: "Java exception" },
  // These match the framework's own error page, not a page that merely names
  // the framework: "Whoops!" is common 404 copy, and an agency's 404 page can
  // list "ASP.NET" or "Laravel" among its services.
  { re: /System\.NullReferenceException|ASP\.NET Version:|Server Error in '\/' Application/, label: "ASP.NET exception" },
  { re: /Fatal error.*PHP|Warning.*PHP\//,         label: "PHP error" },
  { re: /ActiveRecord::|ActionController::/,       label: "Rails internals" },
  { re: /Whoops! There was an error|Illuminate\\[A-Z]|vendor\/laravel\/framework/, label: "Laravel debug page" },
  { re: /Django.*Debug|Traceback \(most recent/,   label: "Django debug traceback" },
  { re: /powered by.*express/i,                    label: "Express version disclosure" },
  { re: /nginx\/\d+\.\d+/,                         label: "Nginx version in error page" },
  { re: /Apache\/\d+\.\d+/,                        label: "Apache version in error page" },
];

async function checkErrorDisclosure(origin: string, unread: Unread): Promise<ErrorDisclosureData> {
  const ids = ["webapp.error-disclosure"];
  try {
    // Request a path that almost certainly doesn't exist
    const probe = `${origin}/hc-probe-${Math.random().toString(36).slice(2, 9)}`;
    const res = await ask(probe, { signal: AbortSignal.timeout(8_000) }, unread, ids);
    if (!res) return { probed: false, disclosesFramework: false, disclosedStrings: [] };

    // Only inspect non-redirect HTML responses
    const ct = res.headers.get("content-type") ?? "";
    if (!ct.includes("text/html") && !ct.includes("text/plain")) {
      return { probed: true, disclosesFramework: false, disclosedStrings: [] };
    }

    const body = await res.text();
    const matched: string[] = [];
    for (const { re, label } of DISCLOSURE_PATTERNS) {
      if (re.test(body)) matched.push(label);
    }

    return {
      probed: true,
      disclosesFramework: matched.length > 0,
      disclosedStrings: matched,
    };
  } catch {
    mark(unread, ids);
    return { probed: false, disclosesFramework: false, disclosedStrings: [] };
  }
}

// ── WordPress deep scan ───────────────────────────────────────────────────────

/** Is there a real file here? Not a site's catch-all page, and not a redirect to somewhere else. */
async function probePath(url: string, unread: Unread, id: string, baseline: Baseline): Promise<boolean> {
  const res = await ask(url, { signal: AbortSignal.timeout(6_000) }, unread, [id]);
  if (res?.status !== 200) return false;
  const path = new URL(url).pathname;
  // Sending every unknown address to the home page also ends in a 200. A move to www or https keeps the path.
  if (res.redirected && res.url && new URL(res.url).pathname !== path) return false;
  if (baseline.unread) {
    // We don't know what this site answers for a file it hasn't got.
    unread.add(id);
    return false;
  }
  if (!baseline.servesCatchAll) return true;
  return !isCatchAllBody(baseline, normaliseBody(await bodyOf(res, unread, [id]), path));
}

/** WordPress answers a plain GET of xmlrpc.php with 405 and this sentence (200 before 5.x). */
const XMLRPC_BODY = "XML-RPC server accepts POST requests only";

async function probeXmlRpc(origin: string, unread: Unread): Promise<boolean> {
  const ids = ["webapp.wp-xmlrpc"];
  const res = await ask(`${origin}/xmlrpc.php`, { signal: AbortSignal.timeout(6_000) }, unread, ids);
  if (res?.status !== 200 && res?.status !== 405) return false;
  return (await bodyOf(res, unread, ids)).includes(XMLRPC_BODY);
}

async function checkWordPress(origin: string, unread: Unread): Promise<WordPressData> {
  // Baseline is shared by the path probes and the plugin readme.txt probes below — see the
  // "WordPress plugin version detection" section for why it's needed.
  const baseline = await fetchBaseline(origin);
  const [xmlRpc, usersRes, debugLog, readme, wpCron] = await Promise.all([
    probeXmlRpc(origin, unread),
    ask(`${origin}/wp-json/wp/v2/users`, { signal: AbortSignal.timeout(6_000) }, unread, ["webapp.wp-user-enum"]),
    probePath(`${origin}/wp-content/debug.log`, unread, "webapp.wp-debug-log", baseline),
    probePath(`${origin}/readme.html`, unread, "webapp.wp-readme", baseline),
    probePath(`${origin}/wp-cron.php`, unread, "webapp.wp-cron", baseline),
  ]);

  let enumeratedUsers: string[] = [];
  let userEnumerationPossible = false;
  if (usersRes?.ok) {
    const text = await bodyOf(usersRes, unread, ["webapp.wp-user-enum"]);
    try {
      const body = JSON.parse(text) as Array<{ name?: string; slug?: string }>;
      if (Array.isArray(body) && body.length > 0) {
        userEnumerationPossible = true;
        enumeratedUsers = body.map((u) => u.name ?? u.slug ?? "unknown").slice(0, 10);
      }
    } catch { /* not JSON: not the users list */ }
  }

  // Plugins the page itself loads assets from, not just the fixed shortlist.
  // An error page names none of them, so it counts as unread.
  const homepage = await ask(`${origin}/`, { signal: AbortSignal.timeout(8_000) }, unread, WP_PAGE_IDS);
  if (homepage && !homepage.ok) mark(unread, WP_PAGE_IDS);
  const homepageHtml = homepage?.ok ? await bodyOf(homepage, unread, WP_PAGE_IDS) : "";
  const discovered = extractWpPluginSlugs(homepageHtml);
  const [{ plugins, unversioned }, themes] = await Promise.all([
    detectPlugins(origin, baseline, unread, discovered),
    detectThemes(origin, baseline, unread, extractWpThemeSlugs(homepageHtml)),
  ]);

  return {
    xmlRpcEnabled: xmlRpc,
    userEnumerationPossible,
    debugLogAccessible: debugLog,
    readmeAccessible: readme,
    wpCronAccessible: wpCron,
    enumeratedUsers,
    plugins,
    pluginsWithoutVersion: unversioned,
    themes,
  };
}

// ── WordPress plugin version detection ──────────────────────────────────────
// Every plugin hosted on the official wordpress.org repository ships a public
// /wp-content/plugins/<slug>/readme.txt with a "Stable tag: X.Y.Z" line —
// wp.org's own directory listing reads that same line to know what version to
// serve, so it's the plugin author's own declared version, not a guess.
//
// Deliberately NOT a brute force of the thousands of slugs on wp.org: this
// list is capped to plugins that are both genuinely common and have a
// meaningful history of CVEs, so the check stays low-noise and low-volume.
// If a plugin isn't installed, its readme.txt 404s (or gets caught by the
// baseline/catch-all check below) — nothing is reported either way.
type PluginCandidate = { slug: string; name: string };

const PLUGIN_CANDIDATES: PluginCandidate[] = [
  { slug: "wordpress-seo", name: "Yoast SEO" },
  { slug: "elementor", name: "Elementor" },
  { slug: "woocommerce", name: "WooCommerce" },
  { slug: "contact-form-7", name: "Contact Form 7" },
  { slug: "jetpack", name: "Jetpack" },
  { slug: "wpforms-lite", name: "WPForms" },
  { slug: "all-in-one-seo-pack", name: "All in One SEO" },
  { slug: "updraftplus", name: "UpdraftPlus" },
  { slug: "wordfence", name: "Wordfence Security" },
  { slug: "akismet", name: "Akismet" },
  { slug: "really-simple-ssl", name: "Really Simple SSL" },
  { slug: "advanced-custom-fields", name: "Advanced Custom Fields" },
  { slug: "litespeed-cache", name: "LiteSpeed Cache" },
  { slug: "w3-total-cache", name: "W3 Total Cache" },
  { slug: "wp-super-cache", name: "WP Super Cache" },
  { slug: "wp-smushit", name: "Smush" },
  { slug: "redirection", name: "Redirection" },
  { slug: "better-wp-security", name: "iThemes/Solid Security" },
  { slug: "ninja-forms", name: "Ninja Forms" },
  { slug: "google-analytics-for-wordpress", name: "MonsterInsights" },
];

// Run readme.txt probes in small concurrent batches — bounds both total
// request volume (capped candidate list) and in-flight concurrency (this),
// so 20 candidates neither hit the target sequentially one-by-one (slow) nor
// all at once (bursty/abusive).
const PLUGIN_PROBE_CONCURRENCY = 5;

const STABLE_TAG_RE = /Stable tag:\s*([\w.\-]+)/i;

async function probePlugin(origin: string, candidate: PluginCandidate, baseline: Baseline, unread: Unread): Promise<DetectedPlugin | null> {
  const ids = [`webapp.wp-plugin-detected:${candidate.slug}`, `wpvdb.plugin-vulnerability:${candidate.slug}`];
  const path = `/wp-content/plugins/${candidate.slug}/readme.txt`;
  const res = await ask(origin + path, { redirect: "manual", signal: AbortSignal.timeout(6_000) }, unread, ids);
  if (res?.status !== 200) return null;

  // Belt-and-suspenders: same document as the site root for every path.
  if (matchesBaselineHeaders(baseline, res)) return null;

  const text = await bodyOf(res, unread, ids);
  const masked = normaliseBody(text, path);

  // Same document as a URL we know doesn't exist — this "plugin" isn't real.
  if (isCatchAllBody(baseline, masked)) return null;

  // A genuine wp.org readme.txt always declares a stable tag. A catch-all
  // shell (or an unrelated 200) will not — this is the decisive check, not
  // just a version-extraction convenience.
  const m = text.match(STABLE_TAG_RE);
  if (!m) return null;

  return { slug: candidate.slug, name: candidate.name, version: m[1] };
}

/** Most plugin slugs read from the page, so a hostile page can't make us probe hundreds. */
const MAX_DISCOVERED_PLUGINS = 40;
const WP_PLUGIN_PATH_RE = /\/wp-content\/plugins\/([a-z0-9][a-z0-9_-]{0,63})\//gi;

/**
 * Plugin slugs the page loads assets from (`/wp-content/plugins/<slug>/…`),
 * which is how every plugin that enqueues a script or stylesheet shows up.
 * The fixed shortlist below only finds 20 well-known plugins; this finds
 * whatever the site really runs. Slugs only — a slug is never a finding.
 */
export function extractWpPluginSlugs(html: string): string[] {
  const slugs = new Set<string>();
  for (const m of html.matchAll(WP_PLUGIN_PATH_RE)) {
    slugs.add(m[1].toLowerCase());
    if (slugs.size >= MAX_DISCOVERED_PLUGINS) break;
  }
  return [...slugs];
}

/** A site runs one theme, plus at most a parent theme for a child theme. */
const MAX_DISCOVERED_THEMES = 3;
const WP_THEME_PATH_RE = /\/wp-content\/themes\/([a-z0-9][a-z0-9_-]{0,63})\//gi;

/** Theme slugs the page loads assets from (`/wp-content/themes/<slug>/…`). */
export function extractWpThemeSlugs(html: string): string[] {
  const slugs = new Set<string>();
  for (const m of html.matchAll(WP_THEME_PATH_RE)) {
    slugs.add(m[1].toLowerCase());
    if (slugs.size >= MAX_DISCOVERED_THEMES) break;
  }
  return [...slugs];
}

/**
 * A theme's own style.css header is WordPress's source of truth for its name
 * and version. It counts only if it declares `Theme Name:` — a catch-all page
 * or an unrelated 200 never does, the same decisive check as `Stable tag:`.
 */
export function parseThemeHeader(css: string): { name: string; version: string } | null {
  const head = css.slice(0, 8_192);
  const name = head.match(/^[\s*/]*Theme Name:\s*(.+?)\s*$/im)?.[1];
  const version = head.match(/^[\s*/]*Version:\s*([\w.-]+)\s*$/im)?.[1];
  return name && version ? { name, version } : null;
}

async function detectThemes(origin: string, baseline: Baseline, unread: Unread, slugs: string[]): Promise<DetectedPlugin[]> {
  const results = await Promise.all(
    slugs.map(async (slug): Promise<DetectedPlugin | null> => {
      const path = `/wp-content/themes/${slug}/style.css`;
      const ids = [`wpvdb.theme-vulnerability:${slug}`];
      const res = await ask(origin + path, { redirect: "manual", signal: AbortSignal.timeout(6_000) }, unread, ids);
      if (res?.status !== 200 || matchesBaselineHeaders(baseline, res)) return null;
      const text = await bodyOf(res, unread, ids);
      if (isCatchAllBody(baseline, normaliseBody(text, path))) return null;
      const header = parseThemeHeader(text);
      return header ? { slug, name: header.name, version: header.version } : null;
    })
  );
  return results.filter((t): t is DetectedPlugin => t !== null);
}

async function detectPlugins(
  origin: string,
  baseline: Baseline,
  unread: Unread,
  discoveredSlugs: string[] = []
): Promise<{ plugins: DetectedPlugin[]; unversioned: string[] }> {
  const known = new Set(PLUGIN_CANDIDATES.map((c) => c.slug));
  const candidates: PluginCandidate[] = [
    ...PLUGIN_CANDIDATES,
    ...discoveredSlugs.filter((s) => !known.has(s)).map((slug) => ({ slug, name: slug })),
  ];

  const found: DetectedPlugin[] = [];
  for (let i = 0; i < candidates.length; i += PLUGIN_PROBE_CONCURRENCY) {
    const batch = candidates.slice(i, i + PLUGIN_PROBE_CONCURRENCY);
    const results = await Promise.all(batch.map((c) => probePlugin(origin, c, baseline, unread)));
    for (const plugin of results) if (plugin) found.push(plugin);
  }
  // Seen loading assets but the version couldn't be read (readme blocked or
  // absent). Reported separately and never matched against a CVE database:
  // without a version, a match would be a guess.
  const versioned = new Set(found.map((p) => p.slug));
  const unversioned = discoveredSlugs.filter((s) => !versioned.has(s));
  return { plugins: found, unversioned };
}

// ── Joomla deep scan ───────────────────────────────────────────────────────────

/** Joomla's own version, from its public manifest; null when it isn't shown. */
async function readJoomlaVersion(origin: string, unread: Unread = new Set()): Promise<string | null> {
  const res = await ask(`${origin}/administrator/manifests/files/joomla.xml`, { signal: AbortSignal.timeout(6_000) }, unread, JOOMLA_VERSION_IDS);
  if (!res?.ok) return null;
  const body = await bodyOf(res, unread, JOOMLA_VERSION_IDS);
  return body.match(/<version>([\d.]+)<\/version>/i)?.[1] ?? null;
}

async function checkJoomla(origin: string, unread: Unread): Promise<JoomlaData> {
  const baseline = await fetchBaseline(origin);
  const [version, htaccessTxt, webConfigTxt] = await Promise.all([
    readJoomlaVersion(origin, unread),
    probePath(`${origin}/htaccess.txt`, unread, "webapp.joomla-install-files", baseline),
    probePath(`${origin}/web.config.txt`, unread, "webapp.joomla-install-files", baseline),
  ]);

  return { version, installFilesPresent: htaccessTxt || webConfigTxt };
}

// ── Drupal deep scan ────────────────────────────────────────────────────────────

/** Drupal's own version, from its public changelog; null when it isn't shown. */
async function readDrupalVersion(origin: string, unread: Unread = new Set()): Promise<string | null> {
  const changelogs = await Promise.all(
    ["/CHANGELOG.txt", "/core/CHANGELOG.txt"].map((path) => ask(`${origin}${path}`, { signal: AbortSignal.timeout(6_000) }, unread, DRUPAL_VERSION_IDS))
  );
  for (const res of changelogs) {
    if (!res?.ok) continue;
    const body = await bodyOf(res, unread, DRUPAL_VERSION_IDS);
    const m = body.match(/Drupal (\d+\.\d+(?:\.\d+)?),/i);
    if (m) return m[1];
  }
  return null;
}

async function checkDrupal(origin: string, unread: Unread): Promise<DrupalData> {
  const baseline = await fetchBaseline(origin);
  const [version, updatePhp, jsonApiRes, uid1Res] = await Promise.all([
    readDrupalVersion(origin, unread),
    probePath(`${origin}/update.php`, unread, "webapp.drupal-update-php", baseline),
    ask(`${origin}/jsonapi`, { signal: AbortSignal.timeout(6_000) }, unread, ["webapp.drupal-jsonapi-exposed"]),
    ask(`${origin}/user/1`, { redirect: "manual", signal: AbortSignal.timeout(6_000) }, unread, ["webapp.drupal-uid1-enumerable"]),
  ]);

  const jsonApiExposed = Boolean(
    jsonApiRes?.ok && (jsonApiRes.headers.get("content-type") ?? "").includes("vnd.api+json")
  );

  return {
    version,
    updatePhpAccessible: updatePhp,
    jsonApiExposed,
    uid1ProfileAccessible: uid1Res?.status === 200,
  };
}

// ── Magento deep scan ───────────────────────────────────────────────────────────

async function checkMagento(origin: string, unread: Unread): Promise<MagentoData> {
  const [envId, downloaderId, adminId] = [["webapp.magento-env-php-exposed"], ["webapp.magento-downloader-accessible"], ["webapp.magento-default-admin-path"]];
  const [envPhpRes, downloaderRes, adminRes] = await Promise.all([
    ask(`${origin}/app/etc/env.php`, { signal: AbortSignal.timeout(6_000) }, unread, envId),
    ask(`${origin}/downloader/`, { signal: AbortSignal.timeout(6_000) }, unread, downloaderId),
    ask(`${origin}/admin`, { redirect: "manual", signal: AbortSignal.timeout(6_000) }, unread, adminId),
  ]);

  // A misconfigured server can 200 anything (a SPA catch-all, a generic
  // error page) — only call it exposed if the body actually looks like
  // Magento's own PHP config array, not just a successful status.
  let envPhpExposed = false;
  if (envPhpRes?.ok) {
    const body = await bodyOf(envPhpRes, unread, envId);
    envPhpExposed = /'db'\s*=>/.test(body) && /'crypt'\s*=>/.test(body);
  }

  let downloaderAccessible = false;
  if (downloaderRes?.ok) {
    const body = await bodyOf(downloaderRes, unread, downloaderId);
    downloaderAccessible = /Magento Connect Manager|connect\/Mage_Connect/i.test(body);
  }

  let defaultAdminPathAccessible = false;
  if (adminRes && (adminRes.status === 200 || adminRes.status === 302)) {
    const body = adminRes.status === 200 ? await bodyOf(adminRes, unread, adminId) : "";
    defaultAdminPathAccessible =
      adminRes.status === 302
        ? /\/admin(\/|$)/i.test(adminRes.headers.get("location") ?? "")
        : /admin\/auth\/login|Magento Admin/i.test(body);
  }

  return { envPhpExposed, downloaderAccessible, defaultAdminPathAccessible };
}

// ── Shopify leaked admin-token scan ─────────────────────────────────────────────

// Shopify's own token prefixes (public docs): shpat_ (Admin API access
// token), shpca_ (custom app), shppa_ (legacy private-app password). The
// Storefront API token is deliberately public/client-side by Shopify's own
// design and is never flagged here — only these admin-level formats, which
// should never reach a browser, count as a leak.
const SHOPIFY_ADMIN_TOKEN_RE = /\b(shpat|shpca|shppa)_[a-f0-9]{32}\b/gi;
const MAX_SHOPIFY_TOKENS = 5;

async function checkShopify(targetUrl: string, unread: Unread): Promise<ShopifyData> {
  const ids = ["webapp.shopify-admin-token-exposed"];
  try {
    const res = await fetch(targetUrl, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`the page answered ${res.status}`);
    const html = await res.text();

    const found = new Set<string>();
    for (const match of html.matchAll(SHOPIFY_ADMIN_TOKEN_RE)) {
      if (found.size >= MAX_SHOPIFY_TOKENS) break;
      // Redacted to the prefix + a few characters — enough to prove a real
      // token-shaped string was found, never enough to use it.
      found.add(`${match[0].slice(0, 10)}…`);
    }
    return { exposedAdminTokens: [...found] };
  } catch {
    mark(unread, ids);
    return { exposedAdminTokens: [] };
  }
}

// ── CORS reflected-origin test ────────────────────────────────────────────────

const TEST_ORIGIN = "https://evil.example.com";

async function checkCorsReflected(targetUrl: string, unread: Unread): Promise<CorsReflectedData> {
  const init = { headers: { Origin: TEST_ORIGIN }, signal: AbortSignal.timeout(6_000) };
  const res = await ask(targetUrl, init, unread, ["webapp.cors-reflected", "webapp.cors-reflected-creds"]);
  const acao = res?.headers.get("access-control-allow-origin") ?? "";
  const acac = res?.headers.get("access-control-allow-credentials") ?? "";

  const reflectsOrigin = acao === TEST_ORIGIN;
  const credentialsAllowed = reflectsOrigin && acac.toLowerCase() === "true";

  return { reflectsOrigin, credentialsAllowed, testedOrigin: TEST_ORIGIN };
}

// ── JS library version detection (Retire.js-style) ───────────────────────────

type LibPattern = {
  name: string;
  // The library's own filename, sometimes carrying a version ("jquery-3.4.1.min.js").
  re: RegExp;
  // Its package directory on the public CDNs, where the version lives in the
  // path, not the filename ("cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js").
  // That is how most sites load these libraries, and `re` alone saw only an
  // unversioned "jquery.min.js" there — or, for jQuery, nothing at all.
  cdnPackages: string[];
  // First release with the fix, compared to the patch level. A major.minor
  // threshold passed Lodash 4.17.15 and Moment 2.29.1 as current, though both
  // are inside the very CVE ranges `reason` names.
  vulnerableBelow: string;
  reason: string;
};

const LIB_PATTERNS: LibPattern[] = [
  {
    name: "jQuery",
    re: /jquery[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    cdnPackages: ["jquery"],
    vulnerableBelow: "3.5.0",
    reason: "jQuery < 3.5 has XSS vulnerabilities via jQuery.htmlPrefilter (CVE-2020-11022/23)",
  },
  {
    name: "Moment.js",
    re: /moment(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i,
    cdnPackages: ["moment.js", "moment"],
    vulnerableBelow: "2.29.4",
    reason: "Moment.js < 2.29.4 has a ReDoS vulnerability (CVE-2022-24785)",
  },
  {
    name: "Lodash",
    re: /lodash(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i,
    cdnPackages: ["lodash.js", "lodash"],
    vulnerableBelow: "4.17.21",
    reason: "Lodash < 4.17.21 has prototype pollution vulnerabilities (CVE-2021-23337)",
  },
  {
    name: "Underscore.js",
    re: /underscore(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i,
    cdnPackages: ["underscore.js", "underscore"],
    vulnerableBelow: "1.13.0",
    reason: "Underscore.js < 1.13 has template injection vulnerability",
  },
  {
    name: "Bootstrap",
    re: /bootstrap(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.(?:js|css)/i,
    cdnPackages: ["twitter-bootstrap", "bootstrap"],
    vulnerableBelow: "4.3.1",
    reason: "Bootstrap < 4.3.1 has XSS vulnerability in data-template attribute (CVE-2019-8331)",
  },
  {
    // npm "angular" is AngularJS; Angular 2+ is published as @angular/*, which
    // the CDN pattern can't match.
    name: "AngularJS",
    re: /angular(?:js)?[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    cdnPackages: ["angular.js", "angular"],
    vulnerableBelow: "2.0.0",
    reason: "AngularJS 1.x (all versions) is end-of-life since 2022 with no security patches",
  },
  {
    name: "Prototype.js",
    re: /prototype(?:-(\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js/i,
    cdnPackages: ["prototype"],
    vulnerableBelow: "2.0.0",
    reason: "Prototype.js is abandoned — no security patches since 2010",
  },
];

const CDN_PACKAGE_RE = /(?:cdnjs\.cloudflare\.com\/ajax\/libs\/|cdn\.jsdelivr\.net\/npm\/|unpkg\.com\/)([\w.-]+)[@/](\d+\.\d+(?:\.\d+)?)\//gi;

function cdnVersion(html: string, packages: string[]): string | null {
  for (const m of html.matchAll(CDN_PACKAGE_RE)) {
    if (packages.includes(m[1].toLowerCase())) return m[2];
  }
  return null;
}

export function isVersionBelow(version: string, fixedIn: string): boolean {
  const a = version.split(".").map(Number);
  const b = fixedIn.split(".").map(Number);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i] ?? 0;
    const y = b[i] ?? 0;
    if (Number.isNaN(x) || Number.isNaN(y)) return false;
    if (x !== y) return x < y;
  }
  return false;
}

/** Script bodies read for retire.js's content/hash extractors: few and bounded. */
const MAX_SCRIPT_BODIES = 10;
const MAX_SCRIPT_BYTES = 1_000_000;
const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 } as const;

/** The script bodies that could be read, and the URLs of those that gave no answer. */
async function fetchScriptBodies(urls: string[]): Promise<{ bodies: string[]; silent: string[] }> {
  const silent: string[] = [];
  const bodies = await Promise.all(
    urls.slice(0, MAX_SCRIPT_BODIES).map(async (url) => {
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(6_000) });
        if (isNoAnswer(res.status)) silent.push(url);
        if (!res.ok) return "";
        const text = await res.text();
        return text.length > MAX_SCRIPT_BYTES ? text.slice(0, MAX_SCRIPT_BYTES) : text;
      } catch (err) {
        // A hostname that doesn't exist is an answer: nobody can load the
        // script, so nothing in it runs on the page.
        if (!noSuchRecord((err as { cause?: unknown } | null)?.cause)) silent.push(url);
        return "";
      }
    })
  );
  return { bodies: bodies.filter(Boolean), silent };
}

/**
 * The findings that scripts with no answer leave undecided: any library not
 * read elsewhere on the page could be in one of them. A library that was read
 * is settled, though a silent script could hold a second, older copy:
 * otherwise one tag that never loads would keep it open for good, and
 * matchRetire reports one version per library even when every script loads. The
 * exception is a silent script whose own address names the library but not its
 * version.
 */
function undecidedLibraries(repo: RetireRepository, silent: string[], read: string[]): string[] {
  if (silent.length === 0) return [];
  const mayHoldCopy = (component: string) =>
    silent.some((url) => url.toLowerCase().includes(component.toLowerCase().replace(/\.?js$/, "")) && !matchRetire(repo, [url]).some((m) => m.component === component));
  const settled = new Set(read.filter((component) => !mayHoldCopy(component)).map(displayName));

  const names = new Set([...Object.keys(repo).map(displayName), ...LIB_PATTERNS.map((p) => p.name)]);
  return [...names].filter((name) => !settled.has(name)).flatMap((name) => [`webapp.vulnerable-js-lib:${name}`, ...(SCRIPT_EOL[name] ? eolIds(SCRIPT_EOL[name]) : [])]);
}

/**
 * retire.js path: every library its extractors recognise in the page's
 * script URLs and bodies, with published vulnerable ranges. Exported for
 * tests with an injected repository. What scripts with no answer leave
 * undecided goes in `unread`.
 */
export async function jsLibrariesFromRetire(repo: RetireRepository, html: string, pageUrl: string, unread: Unread = new Set()): Promise<JsLibraryFinding[]> {
  const urls: string[] = [];
  for (const { src } of extractScriptTags(html)) {
    try {
      const u = new URL(src, pageUrl);
      if (u.protocol === "http:" || u.protocol === "https:") urls.push(u.href);
    } catch {
      /* unparseable src: skip */
    }
  }
  const { bodies, silent } = await fetchScriptBodies(urls);
  const matches = matchRetire(repo, urls, bodies);
  mark(unread, undecidedLibraries(repo, silent, matches.map((m) => m.component)));

  return Promise.all(
    matches.map(async (m) => {
      const name = displayName(m.component);
      const vulnerable = m.vulnerabilities.length > 0;
      let cveIds = [...new Set(m.vulnerabilities.flatMap((v) => v.cveIds))];
      // retire.js lists most CVEs itself; OSV fills gaps for npm-mapped libraries.
      if (vulnerable && cveIds.length === 0) {
        const npmName = npmPackageNameFor(name);
        if (npmName) cveIds = await lookupNpmCveIds(npmName, m.version);
      }
      const top = m.vulnerabilities.reduce<JsLibraryFinding["severity"]>(
        (acc, v) => (!acc || SEVERITY_RANK[v.severity] > SEVERITY_RANK[acc] ? v.severity : acc),
        undefined
      );
      // The highest "below" bound is the first version clear of every match.
      const fixedIn = m.vulnerabilities
        .map((v) => v.below)
        .filter((b): b is string => Boolean(b))
        .reduce<string | undefined>((max, b) => (!max || (compareRetireVersions(b, max) ?? 0) > 0 ? b : max), undefined);
      return {
        name,
        version: m.version,
        isVulnerable: vulnerable,
        reason: vulnerable
          ? `${name} ${m.version} has ${m.vulnerabilities.length} published vulnerabilit${m.vulnerabilities.length === 1 ? "y" : "ies"}: ${[...new Set(m.vulnerabilities.map((v) => v.summary))].slice(0, 3).join("; ")}${fixedIn ? `. Fixed in ${fixedIn} or later.` : "."}`
          : `${name} ${m.version}: no published vulnerabilities for this version`,
        ...(vulnerable ? { cveIds, severity: top } : {}),
      };
    })
  );
}

async function checkJsLibraries(targetUrl: string, unread: Unread): Promise<JsLibraryFinding[]> {
  try {
    return await readJsLibraries(targetUrl, unread);
  } catch {
    mark(unread, LIBRARY_IDS);
    return [];
  }
}

/** The page's JavaScript libraries and their versions. Throws when the page can't be read. */
async function readJsLibraries(targetUrl: string, unread: Unread = new Set()): Promise<JsLibraryFinding[]> {
  const res = await fetch(targetUrl, { signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error(`the page answered ${res.status}`);
  const html = await res.text();

  // retire.js data when it loads (76 libraries, published ranges); the
  // hand-kept pattern list below otherwise, so a data outage narrows
  // detection rather than dropping it. What only retire.js knows then goes
  // unseen, so nothing it found before can be called fixed.
  const repo = await loadRetireRepository();
  if (repo) return await jsLibrariesFromRetire(repo, html, targetUrl, unread);
  mark(unread, LIBRARY_IDS);

  const findings: JsLibraryFinding[] = [];
  const seen = new Set<string>();

  for (const pattern of LIB_PATTERNS) {
    const fromCdn = cdnVersion(html, pattern.cdnPackages);
    const m = fromCdn ? null : html.match(pattern.re);
    if ((!fromCdn && !m) || seen.has(pattern.name)) continue;
    seen.add(pattern.name);

    const version = fromCdn ?? m?.[1] ?? null;
    if (!version) {
      // Library detected but version unknown — report as info only
      findings.push({
        name: pattern.name,
        version: "unknown",
        isVulnerable: false,
        reason: `${pattern.name} detected in page HTML (version could not be determined)`,
      });
      continue;
    }

    const vuln = isVersionBelow(version, pattern.vulnerableBelow);
    findings.push({
      name: pattern.name,
      version,
      isVulnerable: vuln,
      reason: vuln ? pattern.reason : `${pattern.name} ${version} appears to be a current version`,
    });
  }

  // CVE enrichment, in parallel, only for libraries actually flagged —
  // no point spending a network round-trip confirming a current version
  // has no known issues.
  await Promise.all(
    findings.map(async (finding) => {
      if (!finding.isVulnerable) return;

      const npmName = npmPackageNameFor(finding.name);
      const liveIds = npmName ? await lookupNpmCveIds(npmName, finding.version) : [];
      finding.cveIds = liveIds.length > 0 ? liveIds : extractCveIdsFromText(finding.reason);
    })
  );

  return findings;
}

// ── Subresource Integrity ─────────────────────────────────────────────────────
//
// A cross-origin <script>/<link rel="stylesheet"> with no integrity="..."
// hash means the page trusts that third party completely — if the CDN is
// compromised, has its DNS hijacked, or is MITM'd, it can serve arbitrary
// JS/CSS to every visitor with no way for the browser to notice. This only
// checks whether the attribute is *present*, never whether the hash is
// correct — validating that would mean fetching and hashing every external
// resource, a meaningfully heavier check than reading one HTML attribute,
// and out of scope here. Presence alone is still real, evidenced signal:
// a resource with no integrity attribute at all has zero SRI protection
// regardless of what a correctness check might additionally find.
//
// Same regex-over-raw-HTML approach as checkJsLibraries below, not a real
// HTML parser — consistent with the rest of this file, and sufficient for
// pulling src/href + integrity out of a tag without needing a DOM.

const SCRIPT_TAG_RE = /<script\b[^>]*>/gi;
const LINK_STYLESHEET_RE = /<link\b[^>]*rel=["']stylesheet["'][^>]*>/gi;
// Also matches <link ... href="..." rel="stylesheet" ...> where href comes
// before rel — LINK_STYLESHEET_RE above only requires rel=stylesheet to
// appear somewhere in the tag, order-independent.
const SRC_ATTR_RE = /\bsrc=["']([^"']+)["']/i;
const HREF_ATTR_RE = /\bhref=["']([^"']+)["']/i;
const INTEGRITY_ATTR_RE = /\bintegrity=["'][^"']+["']/i;

// Cap matches how every other module in this codebase bounds worst-case
// output — a page with 200 third-party script tags must not produce 200
// individual findings; see remediationText.ts's sriRemediation for the
// rolled-up wording used once this cap is hit.
const MAX_UNPROTECTED_RESOURCES = 15;

export function isCrossOrigin(rawUrl: string, pageOrigin: string): boolean {
  try {
    const resolved = new URL(rawUrl, pageOrigin);
    return resolved.origin !== pageOrigin;
  } catch {
    return false; // unparseable (e.g. a data: URI) — not a cross-origin asset to flag
  }
}

export type ScriptTag = { src: string; hasIntegrity: boolean };

/**
 * Every `<script src>` tag in raw HTML, in document order: the src exactly as
 * written (unresolved) and whether the tag carries an integrity attribute.
 * Inline scripts are skipped. Shared with scriptInventory.ts, which lists
 * every third-party script origin rather than only the unprotected ones.
 */
export function extractScriptTags(html: string): ScriptTag[] {
  const tags: ScriptTag[] = [];
  for (const tag of html.match(SCRIPT_TAG_RE) ?? []) {
    const src = tag.match(SRC_ATTR_RE)?.[1];
    if (src) tags.push({ src, hasIntegrity: INTEGRITY_ATTR_RE.test(tag) });
  }
  return tags;
}

async function checkSubresourceIntegrity(targetUrl: string, unread: Unread): Promise<UnprotectedResource[]> {
  try {
    const res = await fetch(targetUrl, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) throw new Error(`the page answered ${res.status}`);
    const html = await res.text();
    const pageOrigin = new URL(targetUrl).origin;

    const unprotected: UnprotectedResource[] = [];

    for (const { src, hasIntegrity } of extractScriptTags(html)) {
      if (unprotected.length >= MAX_UNPROTECTED_RESOURCES) break;
      if (!isCrossOrigin(src, pageOrigin)) continue; // same-origin script — not this check's concern
      if (!hasIntegrity) unprotected.push({ kind: "script", url: src });
    }

    for (const tag of html.match(LINK_STYLESHEET_RE) ?? []) {
      if (unprotected.length >= MAX_UNPROTECTED_RESOURCES) break;
      const href = tag.match(HREF_ATTR_RE)?.[1];
      if (!href || !isCrossOrigin(href, pageOrigin)) continue;
      if (!INTEGRITY_ATTR_RE.test(tag)) unprotected.push({ kind: "stylesheet", url: href });
    }

    return unprotected;
  } catch {
    mark(unread, ["webapp.missing-sri"]);
    return [];
  }
}

// ── Main export ───────────────────────────────────────────────────────────────

export async function checkWebApp(targetUrl: string, cms: CmsFlags): Promise<WebAppResult> {
  try {
    const origin = new URL(targetUrl).origin;
    const unread: Unread = new Set();

    const [robots, httpMethods, errorDisclosure, corsReflected, jsLibraries, unprotectedResources] =
      await Promise.all([
        checkRobots(origin, unread),
        checkHttpMethods(targetUrl, unread),
        checkErrorDisclosure(origin, unread),
        checkCorsReflected(targetUrl, unread),
        checkJsLibraries(targetUrl, unread),
        checkSubresourceIntegrity(targetUrl, unread),
      ]);
    // One id per request above. The error status covers webapp.* findings; the
    // checks this one feeds need theirs named.
    if (["robots-sensitive-paths", "dangerous-methods", "error-disclosure", "cors-reflected", "vulnerable-js-lib", "missing-sri"].every((id) => unread.has(`webapp.${id}`))) {
      return { status: "error", note: "The site didn't answer, so web app checks didn't run.", incompleteChecks: Object.values(FED).flat() };
    }

    const cmsKnown = cms.isWordPress || cms.isJoomla || cms.isDrupal || cms.isMagento || cms.isShopify;
    if (cms.unread && !cmsKnown) mark(unread, CMS_IDS);

    const [wordpress, joomla, drupal, magento, shopify] = await Promise.all([
      cms.isWordPress ? checkWordPress(origin, unread) : Promise.resolve(null),
      cms.isJoomla ? checkJoomla(origin, unread) : Promise.resolve(null),
      cms.isDrupal ? checkDrupal(origin, unread) : Promise.resolve(null),
      cms.isMagento ? checkMagento(origin, unread) : Promise.resolve(null),
      cms.isShopify ? checkShopify(targetUrl, unread) : Promise.resolve(null),
    ]);

    return {
      status: "checked",
      robots,
      httpMethods,
      errorDisclosure,
      wordpress,
      joomla,
      drupal,
      magento,
      shopify,
      corsReflected,
      jsLibraries,
      unprotectedResources,
      ...(unread.size ? { incompleteChecks: [...unread] } : {}),
    };
  } catch (err) {
    return { status: "error", note: `Web app check failed: ${(err as Error).message}` };
  }
}

// ── Versions only ──────────────────────────────────────────────────────────────

/** The part of WebAppResult that collectTechInventory() reads. */
export type WebVersions =
  | { status: "checked"; jsLibraries: JsLibraryFinding[]; drupal: { version: string | null } | null; joomla: { version: string | null } | null; /** As WebAppResult's: the libraries it couldn't decide on. */ incompleteChecks?: string[] }
  | { status: "error"; note: string };

/**
 * The software versions a site shows, and nothing else: what a recheck runs
 * instead of checkWebApp() (versionRecheck.ts). Only GETs the page, its scripts
 * and the detected CMS's own version file.
 */
export async function readWebVersions(targetUrl: string, cms: string | null): Promise<WebVersions> {
  try {
    const origin = new URL(targetUrl).origin;
    const unread: Unread = new Set();
    const [jsLibraries, drupal, joomla] = await Promise.all([
      readJsLibraries(targetUrl, unread),
      cms === "drupal" ? readDrupalVersion(origin) : null,
      cms === "joomla" ? readJoomlaVersion(origin) : null,
    ]);
    return { status: "checked", jsLibraries, drupal: cms === "drupal" ? { version: drupal } : null, joomla: cms === "joomla" ? { version: joomla } : null, ...(unread.size ? { incompleteChecks: [...unread] } : {}) };
  } catch (err) {
    return { status: "error", note: `Could not read the site's versions: ${(err as Error).message}` };
  }
}
