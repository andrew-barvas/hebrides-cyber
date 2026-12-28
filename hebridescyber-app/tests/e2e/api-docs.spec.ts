import { test, expect } from "@playwright/test";

// /docs/api is public, and made from the same contract as /openapi.json.
for (const width of [360, 1280]) test(`the API reference fits at ${width}px, and a route's link reaches it`, async ({ page, request }) => {
  await page.setViewportSize({ width, height: 800 });
  await page.goto("/docs/api");
  await expect(page.getByRole("heading", { level: 1, name: "API reference" })).toBeVisible();

  const file = (await (await request.get("/openapi.json")).json()) as { paths: Record<string, Record<string, { operationId: string }>> };
  const ids = Object.values(file.paths).flatMap((ops) => Object.values(ops).map((o) => o.operationId));
  expect(ids.length).toBeGreaterThan(15);
  for (const id of ids) await expect(page.locator(`#${id}`)).toHaveCount(1);

  await page.getByRole("navigation", { name: "Routes" }).getByRole("link", { name: "Open findings across your sites" }).click();
  await expect(page.locator("#listFindings")).toBeInViewport();
  for (const d of await page.locator("details").all()) await d.evaluate((e) => ((e as HTMLDetailsElement).open = true));
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/api-docs-${width}.png` });
});
