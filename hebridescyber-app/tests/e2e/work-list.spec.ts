import { expect, test } from "@playwright/test";
import type { WorkItem } from "../../src/lib/workList";
import { SCAN_ROWS, SUBSCRIPTION } from "./helpers/fixtures";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { signIn } from "./helpers/session";

// The work list (docs/WORK-LIST.md), signed in with the API mocked. What is in the
// list is src/lib/workList.test.ts's job; this checks a person can use it, on a
// computer and a phone.
const base = { checkId: null, severity: "high" as const, reason: "High severity", state: "open" as const, assignee: null, dueAt: null, overdue: false, ticket: null, score: 20 };
const START: WorkItem[] = [
  { ...base, key: "test-t1", product: "test", id: "t1", title: "Any customer can open another customer's order", host: "shop.example.com", href: "/dashboard/engagements/g1", reason: "Proved in a penetration test. High severity", dueAt: "2026-12-20", overdue: true },
  { ...base, key: "threat-e1", product: "threat", id: "e1", title: "VPN sign-in bypass", host: "a-very-long-host-name-for-the-remote-access-gateway.example.com", href: "/dashboard/threats/vpn", dueAt: "2027-01-02T00:00:00Z" },
  { ...base, key: "scan-1", product: "scan", id: null, checkId: "tls.old", title: "Old TLS version accepted", host: "shop.example.com", href: "/dashboard/scans/s1", severity: "medium", ticket: { key: "SEC-1", url: "https://j.example/SEC-1" } },
];

for (const [name, size] of [["a computer", { width: 1280, height: 900 }], ["a phone", { width: 360, height: 800 }]] as const) {
  test(`a penetration-test finding is given out and marked fixed from the list on ${name}`, async ({ page, context }) => {
    const items = START.map((i) => ({ ...i }));
    await signIn(context);
    await page.setViewportSize(size);
    await mockSupabase(page, { subscriptions: [SUBSCRIPTION], scans: SCAN_ROWS });
    const api = await mockApi(page, {
      "GET /api/work/given": { json: { findings: [] } },
      "GET /api/work": (call) => {
        const waiting = items.filter((i) => i.state === "fixed_unchecked");
        const todo = items.filter((i) => i.state !== "fixed_unchecked");
        const shown = call.query.view === "waiting" ? waiting : todo;
        return { json: { items: shown, counts: { total: 3, scan: 1, threat: 1, test: 1, todo: todo.length, waiting: waiting.length }, matching: shown.length, page: 1, pages: 1, people: [{ id: "sam", email: "sam@example.com", role: "developer" }], me: "me", complete: false, couldNotCheck: ["tickets"] } };
      },
      "PATCH /api/work/test-finding": (call) => {
        const change = call.body as { assignee?: string; status?: string };
        if (change.assignee) Object.assign(items[0], { assignee: { id: "sam", email: "sam@example.com" }, state: "assigned" });
        if (change.status === "fixed") items[0].state = "fixed_unchecked";
        return { json: { ok: true } };
      },
    });
    await page.goto("/dashboard/work");

    const row = page.getByRole("listitem").filter({ hasText: "another customer's order" });
    await row.getByLabel("Who is fixing it").selectOption({ label: "sam@example.com" });
    await expect(row.getByText("Assigned", { exact: true })).toBeVisible();
    await expect(page.getByText(/couldn.t read tickets/)).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    if (process.env.PULSE_SHOTS) await page.screenshot({ path: `${process.env.PULSE_SHOTS}/work-${size.width}.png`, fullPage: true });

    await row.getByLabel("Where it stands").selectOption({ label: "Fixed, please check" });
    await expect(row).toHaveCount(0);
    await page.getByRole("button", { name: "Waiting for a check (1)" }).click();
    await expect(row.getByText("Fixed, not checked yet")).toBeVisible();
    expect(api.to("PATCH", "/api/work/test-finding").map((c) => c.body)).toEqual([{ id: "t1", assignee: "sam" }, { id: "t1", status: "fixed" }]);
  });
}
