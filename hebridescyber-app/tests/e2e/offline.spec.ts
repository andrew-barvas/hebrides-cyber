import { expect, test } from "@playwright/test";
import { SCAN_ROWS, SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// The offline page (public/sw.js) in a real browser: shown when there's no
// connection, and nothing about the customer kept on the device to show instead.
test.use({ serviceWorkers: "allow" });

test("with no connection, a signed-in page says so and shows nothing old", async ({ page, context }) => {
  await signIn(context);
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: SCAN_ROWS });
  await mockApi(page, { "GET /api/emerging-threats": { json: { available: true, alerts: [] } } });
  await page.goto("/dashboard");
  await page.evaluate(async () => {
    await navigator.serviceWorker.ready;
    if (!navigator.serviceWorker.controller) await new Promise((done) => navigator.serviceWorker.addEventListener("controllerchange", done, { once: true }));
  });

  await context.setOffline(true);
  await page.goto("/dashboard/findings", { waitUntil: "load" });
  await expect(page.getByRole("heading", { name: "We can't reach Hebrides Cyber" })).toBeVisible();

  const stored = await page.evaluate(async () => {
    const out: string[] = [];
    for (const name of await caches.keys()) for (const request of await (await caches.open(name)).keys()) out.push(`${name} ${new URL(request.url).pathname}`);
    return out;
  });
  expect(stored).toEqual(["hc-offline-v1 /offline.html"]);

  await context.setOffline(false);
  await page.getByRole("link", { name: "Try again" }).click();
  await expect(page.getByRole("heading", { name: "We can't reach Hebrides Cyber" })).toHaveCount(0);
  await expect(page).toHaveURL(/\/dashboard\/findings$/);
});

test("the public site puts no worker on a visitor's device", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  expect(await page.evaluate(async () => (await navigator.serviceWorker.getRegistrations()).length)).toBe(0);
});
