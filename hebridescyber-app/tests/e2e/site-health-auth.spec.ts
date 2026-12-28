import { test, expect, type Page } from "@playwright/test";
import type { SiteHealth } from "../../src/lib/siteHealth";
import { LATEST_SCAN, SCAN_ID, SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { phoneProblems } from "./helpers/phone";
import { signIn } from "./helpers/session";
import { triageApi } from "./helpers/triage";

// The Site health part of a scan report. Every number is made up; the measuring
// is tested in src/lib/scanners/siteHealth.test.ts, in a real browser.

const issue = (id: string, impact: "critical" | "serious" | "moderate" | "minor", help: string, count: number, example: string) => ({ id, impact, help, helpUrl: `https://dequeuniversity.com/rules/axe/4.13/${id}`, count, examples: [example] });
const health: SiteHealth = {
  speed: { firstResponseMs: 210, firstPaintMs: 1100, largestPaintMs: 3400, loadMs: 5200, requests: 96, bytes: 3_900_000, layoutShift: 0.18, blockedMs: 120, mainContent: { what: "img.hero-banner.is-wide", answerMs: 210, waitMs: 700, downloadMs: 1900, drawMs: 590 } },
  phone: { firstResponseMs: 900, firstPaintMs: 3100, largestPaintMs: 6200, loadMs: 14_000, requests: 90, bytes: 3_700_000, layoutShift: 0.31, blockedMs: 740, mainContent: null },
  savings: [
    { id: "blocking", total: 5, files: [{ host: "www.example.com", path: "/assets/a-very-long-stylesheet-name-from-a-page-builder.min.css", bytes: 180_000 }, { host: "fonts.example.net", path: "/css2", bytes: 2_000 }, { host: "www.example.com", path: "/theme.css", bytes: 1_900 }, { host: "www.example.com", path: "/print.css", bytes: 900 }] },
    { id: "heavy-image", total: 1, files: [{ host: "www.example.com", path: "/images/hero.jpg", bytes: 1_400_000 }] },
  ],
  timeline: { total: 96, files: Array.from({ length: 20 }, (_, i) => ({ host: "www.example.com", path: i === 0 ? "/" : `/assets/file-${i}.js`, kind: i === 0 ? ("page" as const) : ("script" as const), startMs: i * 200, ms: 300 + i * 20, bytes: 20_000, blocking: i === 1 })) },
  missing: { total: 1, files: [{ host: "www.example.com", path: "/images/old-logo.png", kind: "image", status: 404 }] },
  basics: { titleLength: 82, descriptionLength: 0, headings: 1, language: true, fitsPhones: true, canonical: true, sharePreview: false, hiddenFromSearch: false },
  accessibility: {
    rules: 38,
    issues: [
      issue("color-contrast", "serious", "Elements must meet minimum color contrast ratio thresholds", 23, ".product-card:nth-child(4) > .product-card__description-and-price > .price--was"),
      issue("image-alt", "critical", "Images must have alternative text", 6, "img.hero"),
      issue("link-name", "serious", "Links must have discernible text", 4, "a.social"),
      issue("html-has-lang", "serious", "<html> element must have a lang attribute", 1, "html"),
      issue("list", "moderate", "<ul> and <ol> must only directly contain <li>, <script> or <template> elements", 2, "ul.menu"),
      issue("label", "critical", "Form elements must have labels", 2, "#newsletter-email"),
    ],
  },
  outside: {
    total: 4,
    sources: [
      { host: "a-very-long-tag-manager-hostname.eu-west-2.measurement.example-analytics-provider.com", requests: 14, scripts: 11, bytes: 900_000, slowestMs: 2100 },
      { host: "fonts.example.net", requests: 4, scripts: 0, bytes: 160_000, slowestMs: 320 },
      { host: "chat.example.org", requests: 1, scripts: 1, bytes: 88_000, slowestMs: 640 },
      { host: "pixel.example.org", requests: 1, scripts: 0, bytes: 1_000, slowestMs: null },
    ],
  },
};

const day = (n: number) => `2026-09-${String(n).padStart(2, "0")}T09:00:00.000Z`;
const result = { ...LATEST_SCAN.scan_results[0], results: { ...LATEST_SCAN.scan_results[0].results, playwright: { finalUrl: "https://example.com/", siteHealth: health }, crawl: { status: "partial", tracksLinks: true, pages: [{ url: "https://example.com/", status: 200 }, { url: "https://example.com/products/a-discontinued-product-with-a-very-long-address-that-has-to-wrap", status: 404, linkedFrom: "https://example.com/" }] } } };
const earlier = [1900, 1800, 2000, 1700, 2100, 1900, 3300].map((ms, i) => ({ ...LATEST_SCAN, id: `earlier-${i}`, created_at: day(i + 10), scan_results: [{ ...LATEST_SCAN.scan_results[0], id: `r-${i}`, ms, created_at: day(i + 10) }] }));

async function open(page: Page, theme: "light" | "dark", results: Record<string, unknown> = result) {
  await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scan_results: [results], scans: [LATEST_SCAN, ...earlier.toReversed()], ticket_integrations: [], repo_connections: [] });
  await mockApi(page, { ...triageApi(), [`GET /api/scans/${SCAN_ID}/shares`]: { json: { shares: [] } } });
  await page.goto(`/dashboard/scans/${SCAN_ID}`);
  await expect(page.getByRole("heading", { name: "https://example.com", level: 1 })).toBeVisible();
}

test.beforeEach(async ({ context }) => signIn(context));

for (const [width, theme] of [[1280, "dark"], [1280, "light"], [360, "light"], [360, "dark"]] as const) {
  test(`site health fits ${width}px in ${theme}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await open(page, theme);
    await expect(page.getByRole("heading", { name: /site health/ })).toBeVisible();
    await expect(page.getByText("3.4 s", { exact: true })).toBeVisible();
    await expect(page.getByText("The page loads files from 4 outside addresses, 29% of its size. Each one can slow it down.")).toBeVisible();
    const chart = page.getByRole("slider", { name: /^Seconds until the main content is shown/ });
    await expect(chart).toHaveAttribute("aria-valuemax", "8");
    await chart.focus();
    await expect(chart).toHaveAttribute("aria-valuetext", /3\.4 seconds/);
    await page.getByRole("button", { name: "Show all 6" }).click();
    await expect(page.getByText("<ul> and <ol> must only directly contain").first()).toBeVisible();
    for (const part of ["On a phone", "What would make it faster", "How it loaded", "Broken links and missing files", "Search engines and sharing"]) await expect(page.getByRole("heading", { name: part })).toBeVisible();
    await page.getByRole("button", { name: "Show 20 files" }).click();
    await expect(page.getByText("file-19.js")).toBeVisible();
    if (width === 360) expect(await phoneProblems(page, "main")).toEqual([]);
    if (process.env.SHOTS) await page.getByRole("heading", { name: /site health/ }).locator("xpath=ancestor::div[contains(@class,'rounded-xl')][1]").screenshot({ path: `${process.env.SHOTS}/site-health-${width}-${theme}.png` });
  });
}

test("a scan from before this was measured has no such section", async ({ page }) => {
  await open(page, "dark", LATEST_SCAN.scan_results[0]);
  await expect(page.getByRole("heading", { name: /third-party scripts|findings/ }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: /site health/ })).toHaveCount(0);
});
