import { test, expect, type Page } from "@playwright/test";
import { signIn, ACCESS_TOKEN, TEST_USER } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { SUBSCRIPTION } from "./helpers/fixtures";
import { phoneProblems } from "./helpers/phone";

// Finding statuses, comments and the board (migration 091,
// docs/FINDING-WORKFLOW.md), driven by keyboard only: every step below is a
// key press or typed text, never a click, so the controls are proven usable
// without a mouse. Every API call is mocked.

const row = (over: Record<string, unknown>) => ({
  key: "a.example headers.hsts", host: "a.example", checkId: "headers.hsts", checkBase: "headers.hsts", category: "headers",
  severity: "medium", title: "Missing HSTS", detail: null, firstSeenAt: "2026-10-01T00:00:00Z", ageDays: 50, slaState: null, slaDueAt: null,
  knownExploited: false, ransomware: false, epss: null, cvssScore: null, cveIds: [], scanId: null, triage: null, exploitabilityAssessment: null,
  assignee: null, status: "open", statusSince: null, stillDetected: false,
  ...over,
});

function listBody(rows: Array<ReturnType<typeof row>>) {
  return {
    available: true, readOnly: false, triageAvailable: true, workAvailable: true, slaEnabled: false, detailComplete: true, truncated: false,
    facets: { sites: [{ value: "a.example", count: rows.length }], categories: [{ value: "headers", count: rows.length }], severities: { critical: 0, high: 0, medium: rows.length, low: 0, info: 0 }, knownExploited: 0 },
    view: "rows", sort: "severity", totalFindings: rows.length, items: rows, groups: [], page: 1, pageSize: 50, total: rows.length, pageCount: 1,
  };
}

const card = (over: Record<string, unknown>) => ({
  key: "a.example headers.hsts", host: "a.example", checkId: "headers.hsts", title: "Missing HSTS", severity: "medium", status: "open",
  statusSince: null, stillDetected: false, previous: null, reason: null, expiresAt: null, firstSeenAt: "2026-10-01T00:00:00Z",
  assigneeEmail: null, knownExploited: false, scanId: null, commentCount: 0, ...over,
});

function boardBody(placed: Record<string, Array<ReturnType<typeof card>>>) {
  const columns = [
    ["open", "Open"], ["in_progress", "In progress"], ["mitigated", "Mitigated"], ["awaiting_validation", "Awaiting validation"],
    ["closed", "Closed without a fix"], ["resolved", "Resolved by a scan"],
  ].map(([id, label]) => ({ id, label, total: placed[id]?.length ?? 0, cards: placed[id] ?? [] }));
  return { available: true, workAvailable: true, canAct: true, truncated: false, resolvedWindowDays: 30, columns };
}

/** Presses Tab until `target` has focus (at most `max` times), the way a keyboard user gets there. */
async function tabTo(page: Page, target: ReturnType<Page["getByRole"]>, max = 40) {
  for (let i = 0; i < max; i++) {
    if (await target.evaluate((el) => el === document.activeElement)) return;
    await page.keyboard.press("Tab");
  }
  await expect(target).toBeFocused();
}

test.beforeEach(async ({ context, page }) => {
  await signIn(context);
  await mockSupabase(page, { subscriptions: [SUBSCRIPTION] });
});

test("a finding's status changes and a comment is added from the keyboard in the Findings list", async ({ page }) => {
  let status = "open";
  const comments: Array<Record<string, unknown>> = [];
  const api = await mockApi(page, {
    "GET /api/findings": () => ({ json: listBody([row({ status, statusSince: status === "open" ? null : "2026-12-14T09:00:00Z" })]) }),
    "GET /api/findings/accounts": { json: { accounts: [{ ownerId: TEST_USER.id, email: null, role: "owner", own: true }] } },
    "GET /api/findings/assign": { json: { available: true, assignees: [] } },
    "GET /api/findings/comments": () => ({ json: { available: true, canAct: true, items: comments } }),
    "POST /api/findings/comments": (call) => {
      const item = { id: `c${comments.length + 1}`, body: (call.body as { body: string }).body, createdAt: "2026-12-14T10:00:00Z", authorEmail: TEST_USER.email, mine: true };
      comments.push(item);
      return { status: 201, json: { item } };
    },
    "GET /api/findings/files": { json: { available: true, canAct: true, items: [] } },
    "PUT /api/findings/status": (call) => {
      status = (call.body as { status: string }).status;
      return { json: { item: { targetHost: "a.example", checkId: "headers.hsts", status, since: "2026-12-14T09:00:00Z", stillDetected: false } } };
    },
  });

  await page.goto("/dashboard/findings");
  const toggle = page.getByRole("button", { name: "Status and comments for Missing HSTS on a.example" });
  await expect(toggle).toBeVisible();
  await tabTo(page, toggle);
  await page.keyboard.press("Enter");
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByText("No comments yet.")).toBeVisible();

  // Status: Move to… opens a form whose select takes focus.
  const moveTo = page.getByRole("button", { name: /^Move to… a new status for Missing HSTS/ });
  await tabTo(page, moveTo);
  await page.keyboard.press("Enter");
  const select = page.getByLabel("Move to", { exact: true });
  await expect(select).toBeFocused();
  await page.keyboard.type("Awaiting");
  await expect(select).toHaveValue("awaiting_validation");
  await tabTo(page, page.getByRole("button", { name: "Move", exact: true }));
  await page.keyboard.press("Enter");
  await expect(page.getByText("Missing HSTS on a.example: moved to Awaiting validation.")).toBeVisible();
  const [put] = api.to("PUT", "/api/findings/status");
  expect(put.authorization).toBe(`Bearer ${ACCESS_TOKEN}`);
  expect(put.body).toEqual({ targetHost: "a.example", checkId: "headers.hsts", status: "awaiting_validation", from: "open" });

  // Comment: typed, sent with the keyboard, shown as plain text.
  const box = page.getByLabel("Add a comment");
  await tabTo(page, box);
  await page.keyboard.type("<b>Deployed</b> the HSTS header");
  await tabTo(page, page.getByRole("button", { name: "Add comment" }));
  await page.keyboard.press("Enter");
  await expect(page.getByText("<b>Deployed</b> the HSTS header")).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "Comment added." })).toBeVisible();
  expect(api.to("POST", "/api/findings/comments")[0].body).toEqual({ targetHost: "a.example", checkId: "headers.hsts", body: "<b>Deployed</b> the HSTS header" });
});

test("a card moves to another column on the board from the keyboard", async ({ page }) => {
  let placed: Record<string, Array<ReturnType<typeof card>>> = { open: [card({})] };
  const api = await mockApi(page, {
    "GET /api/findings/board": () => ({ json: boardBody(placed) }),
    "PUT /api/findings/status": (call) => {
      const to = (call.body as { status: string }).status;
      placed = { [to]: [card({ status: to, statusSince: "2026-12-14T09:00:00Z" })] };
      return { json: { item: { targetHost: "a.example", checkId: "headers.hsts", status: to, since: "2026-12-14T09:00:00Z", stillDetected: false } } };
    },
  });

  await page.goto("/dashboard/findings/board");
  const openColumn = page.getByRole("region", { name: /^Open/ });
  await expect(openColumn.getByRole("heading", { name: "Missing HSTS" })).toBeVisible();

  const moveTo = openColumn.getByRole("button", { name: /^Move to…/ });
  await tabTo(page, moveTo);
  await page.keyboard.press("Enter");
  await expect(moveTo).toHaveAttribute("aria-expanded", "true");
  const select = page.getByLabel("Move to", { exact: true });
  await expect(select).toBeFocused();
  await page.keyboard.type("In");
  await expect(select).toHaveValue("in_progress");
  await tabTo(page, page.getByRole("button", { name: "Move", exact: true }));
  await page.keyboard.press("Enter");

  await expect(page.getByText("Missing HSTS on a.example: moved to In progress.")).toBeVisible();
  const inProgress = page.getByRole("region", { name: /^In progress/ });
  await expect(inProgress.getByRole("heading", { name: "Missing HSTS" })).toBeVisible();
  // Focus follows the card to its new column.
  await expect(inProgress.getByRole("button", { name: /^Move to…/ })).toBeFocused();
  expect(api.to("PUT", "/api/findings/status")[0].body).toEqual({ targetHost: "a.example", checkId: "headers.hsts", status: "in_progress", from: "open" });

  // Escape closes the form and gives focus back to the card's button.
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Move to", { exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(page.getByLabel("Move to", { exact: true })).toHaveCount(0);
  await expect(inProgress.getByRole("button", { name: /^Move to…/ })).toBeFocused();
});

test("the list and board link to each other", async ({ page }) => {
  await mockApi(page, {
    "GET /api/findings": { json: listBody([row({})]) },
    "GET /api/findings/accounts": { json: { accounts: [{ ownerId: TEST_USER.id, email: null, role: "owner", own: true }] } },
    "GET /api/findings/assign": { json: { available: true, assignees: [] } },
    "GET /api/findings/board": { json: boardBody({ open: [card({})] }) },
  });
  await page.goto("/dashboard/findings");
  await page.getByRole("link", { name: "Board view" }).click();
  await expect(page).toHaveURL(/\/dashboard\/findings\/board$/);
  await expect(page.getByRole("heading", { name: "Findings board" })).toBeVisible();
  await page.getByRole("link", { name: "List view" }).click();
  await expect(page).toHaveURL(/\/dashboard\/findings$/);
});

for (const width of [1280, 360]) {
  for (const theme of ["dark", "light"] as const) {
    test(`files are attached to a finding at ${width}px in ${theme}`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.addInitScript((t) => localStorage.setItem("hc-theme", t), theme);
      const old = { id: "f1", name: `${"change-request-".repeat(6)}approved.pdf`, size: 1_400_000, createdAt: "2026-12-14T10:00:00Z", addedByEmail: "a-colleague-with-a-long-name@accounts-department.example-holdings-group.co.uk", canDelete: true };
      const api = await mockApi(page, {
        "GET /api/findings": { json: listBody([row({})]) },
        "GET /api/findings/accounts": { json: { accounts: [{ ownerId: TEST_USER.id, email: null, role: "owner", own: true }] } },
        "GET /api/findings/assign": { json: { available: true, assignees: [] } },
        "GET /api/findings/comments": { json: { available: true, canAct: true, items: [] } },
        "GET /api/findings/files": { json: { available: true, canAct: true, items: [old] } },
        "POST /api/findings/files": (call) => ({ status: 201, json: { item: { ...old, id: "f2", name: (call.body as { name: string }).name, size: 5, addedByEmail: TEST_USER.email } } }),
        "DELETE /api/findings/files": { json: { deleted: 1 } },
      });
      await page.goto("/dashboard/findings");
      await page.getByRole("button", { name: "Status and comments for Missing HSTS on a.example" }).click();
      const files = page.getByRole("region", { name: /^Files on Missing HSTS/ });

      // A real picture, redrawn here by the page itself before it is sent.
      await files.getByLabel("Attach a file").setInputFiles("public/icon-192.png");
      await expect(files.getByText("File attached.")).toBeVisible();
      const [sent] = api.to("POST", "/api/findings/files").map((c) => c.body as { name: string; dataUrl: string });
      expect(sent.name).toBe("icon-192.png");
      expect(sent.dataUrl).toMatch(/^data:image\/jpeg;base64,\/9j\//);

      await files.getByRole("button", { name: `Delete ${old.name}` }).click();
      await expect(files.getByRole("button", { name: `Yes, delete ${old.name}` })).toBeVisible();
      if (width === 360) expect(await phoneProblems(page, "main")).toEqual([]);
      await files.evaluate((el) => el.scrollIntoView({ block: "center", behavior: "instant" }));
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/finding-files-${width}-${theme}.png` });
      await files.getByRole("button", { name: `Yes, delete ${old.name}` }).click();
      await expect(files.getByText("File deleted.")).toBeVisible();
    });
  }
}
