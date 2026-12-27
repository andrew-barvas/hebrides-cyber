import { test, expect } from "@playwright/test";

// Public threat advisories (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md).
// The fake Supabase project answers only sign-in (helpers/supabase-auth-preload.cjs), so the
// kill-switch read fails here. These tests pin that the pages then fail closed: 404, no advisory
// text, nothing in the feed. A rendered advisory is covered by src/app/threats/[slug]/page.test.tsx,
// because a server-rendered page's data can't be mocked from the browser.

test("the advisory list and an advisory page are not found while the switch can't be read", async ({ page }) => {
  for (const path of ["/threats", "/threats/nemesiis"]) {
    const res = await page.goto(path);
    expect(res?.status(), path).toBe(404);
    await expect(page.getByRole("heading", { name: "Threat advisories" })).toHaveCount(0);
    await expect(page.getByText("Is your business affected?")).toHaveCount(0);
  }
});

test("no page links to the advisories while they are off", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("banner").getByRole("button", { name: "Resources" }).click();
  await expect(page.getByRole("banner").getByRole("link", { name: /^Blog/ })).toBeVisible();
  await expect(page.locator('a[href="/threats"]')).toHaveCount(0);
});

test("the threats feed asks readers to come back while the switch can't be read", async ({ request }) => {
  for (const path of ["feed.xml", "list.json", "list.csv", "csaf/hc-nemesiis.json"]) expect((await request.get(`/threats/${path}`)).status(), path).toBe(503);
});

test("the page an email's stop link opens asks before it stops, on a phone too", async ({ page }) => {
  const token = "11111111-2222-4333-8444-555555555555";
  const asked: string[] = [];
  await page.route("**/api/threat-follows/**", async (route) => {
    asked.push(`${new URL(route.request().url()).pathname} ${route.request().postData()}`);
    await route.fulfill({ json: { ok: true } });
  });
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto(`/threats/follow#stop=${token}`);
  await page.getByRole("button", { name: "Decline" }).click();
  await expect(page.getByRole("button", { name: "Stop all of them" })).toBeVisible();
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/follow-stop-360.png` });
  expect(asked).toEqual([]);
  await page.getByRole("button", { name: "Stop these emails" }).click();
  await expect(page.getByRole("main").getByRole("status")).toContainText("Stopped.");
  expect(asked).toEqual([`/api/threat-follows/stop {"token":"${token}"}`]);
});

test("the RSS feed still works, with no advisory in it", async ({ request }) => {
  const res = await request.get("/feed.xml");
  expect(res.status()).toBe(200);
  const xml = await res.text();
  expect(xml).toContain("<rss");
  expect(xml).not.toContain("/threats/");
});
