// Headless browser check — launches Chromium via Playwright and inspects
// the rendered page for load errors, mixed content, and console violations.
// It also records the scripts the page actually loads, for
// scriptInventory.ts: a tag manager injects most of a site's third-party
// scripts at runtime, where a plain HTML fetch can't see them.
import { chromium, type Page, type Request } from "playwright";
import { keepBrowserOut } from "../leftOut";
import type { SiteHealth } from "../siteHealth";
import { collectSiteHealth, visitAsPhone, warmUp, watchRequests } from "./siteHealth";
import { refuseIfPaced } from "../testPace";
import { confirmDomXss, type DomXssVerdict } from "./xssConfirm";

export type RuntimeScripts = {
  /** Script URLs the page's main frame requested while loading (resourceType
   *  "script"), deduplicated. Scripts inside a third-party iframe — a payment
   *  provider's hosted card fields, say — run in that provider's page, not
   *  this one, and are left out. */
  requested: string[];
  /** `<script src>` elements in the DOM once the page settled, including ones
   *  other scripts injected; `integrity` is whether the element carries an
   *  integrity attribute. */
  elements: Array<{ src: string; integrity: boolean }>;
};

/** A cookie present in the browser after the initial page load, with no
 *  consent interaction. Only the fields the consent check needs — never a
 *  cookie value (which can carry a session token). */
export type CapturedCookie = { name: string; domain: string };

export type PlaywrightResult =
  | {
      status: "checked";
      loadedOk: boolean;
      httpStatus: number | null;
      title: string;
      consoleErrors: string[];
      mixedContentUrls: string[];
      finalUrl: string;
      redirected: boolean;
      /** Optional because scans stored before this was recorded lack it. */
      scripts?: RuntimeScripts;
      /** DOM-based XSS probe (see xssConfirm.ts's confirmDomXss) — optional
       *  because scans stored before this existed lack it, and because a
       *  probe failure shouldn't turn an otherwise-successful page load into
       *  an "error" result. */
      domXss?: DomXssVerdict;
      /** Cookies set after the initial load with no consent interaction, for
       *  cookieConsent.ts (PECR/GDPR). Names + domains only, never values.
       *  Optional: scans stored before this existed lack it, and a capture
       *  failure must not fail the page load. */
      cookies?: CapturedCookie[];
      /**
       * What the page looked like when it loaded: a small JPEG as a data URI,
       * so an analyst (and the owner) sees a forgotten test site, a default
       * server page or an exposed login at a glance. Stored with the scan and
       * deleted with it. Optional: older scans lack it, and a capture failure
       * or an image over SCREENSHOT_MAX_BYTES leaves it out.
       */
      screenshot?: string;
      /** Speed, outside sources and accessibility (siteHealth.ts). Never a
       *  finding and never in the score. Absent on older scans and when the
       *  page answered with an error. */
      siteHealth?: SiteHealth;
      /** checkIds this load couldn't settle (findingLifecycle.ts). */
      incompleteChecks?: string[];
    }
  | { status: "error"; loadedOk: false; note: string };

/** Bounds memory on a page that loads an absurd number of scripts. */
export const MAX_RUNTIME_SCRIPTS = 500;
/** Kept small on purpose: it lives in the scan's stored results. */
export const SCREENSHOT_MAX_BYTES = 150_000;

/** A JPEG buffer as a data URI, or undefined when it's missing or too big to store. */
export function screenshotDataUri(jpeg: Buffer | null | undefined): string | undefined {
  if (!jpeg || jpeg.length === 0 || jpeg.length > SCREENSHOT_MAX_BYTES) return undefined;
  return `data:image/jpeg;base64,${jpeg.toString("base64")}`;
}

// Tag managers inject most of their scripts after the load event. Give the
// page a short window to go quiet; one that never does (analytics polling)
// just costs this timeout.
const NETWORK_IDLE_WAIT_MS = 5_000;

function fromMainFrame(page: Page, req: Request): boolean {
  try {
    return req.frame() === page.mainFrame();
  } catch {
    // Service-worker requests have no frame. Keep them: first-party ones are
    // filtered out downstream, and anything else is still a script the site loads.
    return true;
  }
}

export async function checkPlaywrightPageLoad(targetUrl: string): Promise<PlaywrightResult> {
  let browser;
  try {
    refuseIfPaced("playwright");
    browser = await chromium.launch({ args: ["--no-sandbox", "--disable-setuid-sandbox"] });
    const page = await browser.newPage();
    await keepBrowserOut(page, targetUrl);
    const warm = await warmUp(page);
    const finished = watchRequests(page);

    const consoleErrors: string[] = [];
    const mixedContentUrls: string[] = [];
    const scriptUrls = new Set<string>();

    page.on("console", (msg) => {
      if (msg.type() === "error") {
        const text = msg.text();
        consoleErrors.push(text);
      }
    });

    // Intercept requests to detect mixed content (HTTP assets on HTTPS page).
    if (new URL(targetUrl).protocol === "https:") {
      page.on("request", (req) => {
        if (req.url().startsWith("http://") && !req.url().startsWith("http://localhost")) {
          mixedContentUrls.push(req.url());
        }
      });
    }

    page.on("request", (req) => {
      if (req.resourceType() !== "script" || scriptUrls.size >= MAX_RUNTIME_SCRIPTS) return;
      if (fromMainFrame(page, req)) scriptUrls.add(req.url());
    });

    const response = await page.goto(targetUrl, { waitUntil: "load", timeout: 20_000 });
    await page.waitForLoadState("networkidle", { timeout: NETWORK_IDLE_WAIT_MS }).catch(() => undefined);
    const title = await page.title();
    const finalUrl = page.url();
    const redirected = finalUrl !== targetUrl;

    // Cookies present after the initial load, with no consent interaction —
    // the raw material for the PECR/GDPR cookie-consent check. Names + domains
    // only (never values). Best-effort: a failure here must not fail the load.
    const cookies = await page
      .context()
      .cookies()
      .then((list) => list.map((c) => ({ name: c.name, domain: c.domain })))
      .catch(() => [] as CapturedCookie[]);

    // Best-effort, like the cookie read: the viewport only (1280x720), low quality.
    let screenshot: string | undefined;
    try {
      screenshot = screenshotDataUri(await page.screenshot({ type: "jpeg", quality: 45, timeout: 5_000 }));
    } catch {
      screenshot = undefined; // a failed capture must not fail the page load
    }

    // The DOM read is best-effort: without it the inventory still has every
    // requested URL, just not which ones carry an integrity hash.
    const elements = await page
      .$$eval("script[src]", (nodes) =>
        nodes.map((node) => {
          const script = node as HTMLScriptElement;
          return { src: script.src, integrity: script.integrity !== "" };
        })
      )
      .catch(() => [] as RuntimeScripts["elements"]);

    // Last of this page's reads: the accessibility check adds a script to it.
    const siteHealth = response?.ok() ? await collectSiteHealth(page, finished, [targetUrl, finalUrl], warm) : undefined;

    // A separate page on the same browser (one extra navigation, no second
    // Chromium launch) loaded fresh with the marker already in the URL
    // fragment — covers a script reading location.hash on initial load,
    // the common DOM-XSS shape (hash routers, OAuth-implicit-flow handlers,
    // tracking snippets). Never throws: a failed probe just means untested.
    const domXss = await confirmDomXss(targetUrl, async (probeUrl, tag) => {
      const probePage = await browser!.newPage();
      try {
        await keepBrowserOut(probePage, targetUrl);
        await probePage.goto(probeUrl, { waitUntil: "load", timeout: 10_000 });
        return (await probePage.locator(tag).count()) > 0;
      } finally {
        await probePage.close();
      }
    }).catch((err): DomXssVerdict => ({ status: "error", note: `DOM XSS probe failed: ${(err as Error).message}` }));

    // After everything else, so a slow phone visit can't take time from a check.
    if (siteHealth) siteHealth.phone = await visitAsPhone(browser, targetUrl);

    const loadedOk = Boolean(response?.ok());
    // A firewall's or error page isn't the customer's page, and a probe that
    // failed tested nothing: neither says an earlier finding is gone.
    const incompleteChecks = [...(loadedOk && domXss.status !== "error" ? [] : ["playwright.dom-xss"]), ...(loadedOk ? [] : ["playwright.mixed-content", "playwright.console-errors"])];
    return {
      status: "checked",
      loadedOk,
      httpStatus: response?.status() ?? null,
      title,
      consoleErrors: consoleErrors.slice(0, 10),
      mixedContentUrls: [...new Set(mixedContentUrls)].slice(0, 10),
      finalUrl,
      domXss,
      redirected,
      scripts: { requested: [...scriptUrls], elements: elements.slice(0, MAX_RUNTIME_SCRIPTS) },
      cookies,
      ...(screenshot ? { screenshot } : {}),
      ...(siteHealth ? { siteHealth } : {}),
      ...(incompleteChecks.length ? { incompleteChecks } : {}),
    };
  } catch (err) {
    return { status: "error", loadedOk: false, note: `Headless page load failed: ${(err as Error).message}` };
  } finally {
    await browser?.close();
  }
}
