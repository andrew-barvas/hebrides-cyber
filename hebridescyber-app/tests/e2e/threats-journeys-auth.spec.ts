import { test, expect, type Page } from "@playwright/test";
import { signIn, TEST_USER } from "./helpers/session";
import { mockApi, mockSupabase } from "./helpers/mocks";
import { COLLEAGUE, ME, OPENED, exposure, mockThreatWatch, openTracker, refused, threatCard, trackerPath, trackerView } from "./helpers/threats";
import { STATUS_LABELS } from "@/lib/threatWatch/transitions";
import type { ThreatFixEvidence } from "@/lib/threatWatch/fixEvidence";
import type { TrackerView } from "@/lib/threatWatch/tracker";

// Threat Watch's longer journeys (docs/THREAT-WATCH.md §3, §4.1, §6, §8): what
// a customer sees when something fails, taking a fix through to confirmed,
// accepting a risk, a team's account, alert settings, the Cyber Essentials
// evidence, and an admin's curation. threats-auth.spec.ts has the first visit
// and the keyboard paths; threats.mobile.spec.ts the phone layout.
//
// Two promises run through all of it: a failure is never shown as "nothing
// found", and nothing is called fixed until a check has confirmed it.

const EXPOSURES = "/api/threats/nemesiis/exposures";
const board = (page: Page) => page.getByRole("article", { name: "NemesIIS" });
const assets = (page: Page) => page.getByRole("table", { name: "Each of your assets and whether this threat affects it" });

test.beforeEach(async ({ context }) => {
  await signIn(context);
});

test.describe("when something fails", () => {
  test("a board that can't load says so, never that there are no threats, and recovers", async ({ page }) => {
    let broken = true;
    await mockThreatWatch(page, { handlers: { "GET /api/threats": () => (broken ? refused(500, "Something went wrong.") : { json: { threats: [threatCard()] } }) } });
    await page.goto("/dashboard/threats");
    await expect(page.getByText("We couldn't load the threat board")).toBeVisible();
    await expect(page.getByText("No major threats on the board")).toHaveCount(0);
    broken = false;
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(board(page)).toBeVisible();
  });

  test("a paused board says it's paused, on the board and on a threat's page", async ({ page }) => {
    const paused = refused(503, "The threat board is paused for a moment. Try again later.", "paused");
    await mockThreatWatch(page, { handlers: { "GET /api/threats": paused, "GET /api/threats/nemesiis": paused } });
    for (const path of ["/dashboard/threats", "/dashboard/threats/nemesiis"]) {
      await page.goto(path);
      await expect(page.getByText("The threat board is paused", { exact: true })).toBeVisible();
      await expect(page.getByText("No major threats on the board")).toHaveCount(0);
    }
  });

  test("a threat that isn't on the board says so, with a way back", async ({ page }) => {
    await mockThreatWatch(page, { handlers: { "GET /api/threats/retired-one": refused(404, "Threat not found") } });
    await page.goto("/dashboard/threats/retired-one");
    await expect(page.getByRole("heading", { level: 1, name: "Threat not found" })).toBeVisible();
    await page.getByRole("link", { name: "All threats" }).click();
    await expect(board(page)).toBeVisible();
  });

  test("assets that can't load are an error with a retry, never an empty all-clear", async ({ page }) => {
    let broken = true;
    const rows = { exposures: [exposure(1, "www.example.test", "version_in_range", { version: "10.0" })], nextCursor: null };
    await mockThreatWatch(page, { handlers: { [`GET ${EXPOSURES}`]: () => (broken ? refused(500, "Something went wrong.") : { json: rows }) } });
    await page.goto("/dashboard/threats/nemesiis");
    await expect(page.getByText("We couldn't load your assets")).toBeVisible();
    await expect(page.getByText(/We have nothing to check yet/)).toHaveCount(0);
    broken = false;
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(assets(page).getByText("www.example.test")).toBeVisible();
  });

  test("a long list says when the rest of it didn't load", async ({ page }) => {
    let broken = true;
    const api = await mockThreatWatch(page, {
      handlers: {
        [`GET ${EXPOSURES}`]: ({ query }) => {
          if (!query.cursor) return { json: { exposures: [exposure(1, "www.example.test", "version_in_range", { version: "10.0" })], nextCursor: "page-2" } };
          return broken ? refused(500, "Something went wrong.") : { json: { exposures: [exposure(2, "shop.example.test", "version_in_range", { version: "10.0" })], nextCursor: null } };
        },
      },
    });
    await page.goto("/dashboard/threats/nemesiis");
    const more = page.getByRole("button", { name: "Show more" });
    await more.click();
    await expect(page.getByText(/This list isn't complete/)).toBeVisible();
    await expect(assets(page).getByText("www.example.test")).toBeVisible();
    broken = false;
    await more.click();
    await expect(assets(page).getByText("shop.example.test")).toBeVisible();
    await expect(page.getByText(/This list isn't complete/)).toHaveCount(0);
    await expect(more).toHaveCount(0);
    expect(api.to("GET", EXPOSURES).at(-1)?.query).toEqual({ cursor: "page-2" });
  });
});

test("each verdict says what we know, the worst first, and none says safe", async ({ page }) => {
  await mockThreatWatch(page, {
    handlers: {
      [`GET ${EXPOSURES}`]: {
        json: {
          exposures: [
            exposure(4, "blog.example.test", "not_seen"),
            exposure(3, "mail.example.test", "source_failed"),
            exposure(2, "shop.example.test", "version_unknown"),
            exposure(1, "www.example.test", "version_in_range", { version: "10.0" }, { checkError: { text: "The last check failed, so this is the last result we could confirm.", at: "2026-12-14T06:00:00Z" } }),
          ],
          nextCursor: null,
        },
      },
    },
  });
  await page.goto("/dashboard/threats/nemesiis");
  const rows = assets(page).locator("tbody > tr");
  await expect(rows).toHaveCount(4);
  await expect(rows.nth(0)).toContainText(/www\.example\.test.*Exposed.*The last check failed/);
  await expect(rows.nth(1)).toContainText(/shop\.example\.test.*Possibly exposed.*not which version/);
  await expect(rows.nth(2)).toContainText(/mail\.example\.test.*Couldn't check/);
  await expect(rows.nth(3)).toContainText(/blog\.example\.test.*Not seen.*That isn't proof it's absent/);
  // Only something to fix has a fix tracker.
  await expect(page.getByRole("button", { name: /^Fix tracker for/ })).toHaveCount(2);
  await expect(page.getByText(/\bsafe\b/i)).toHaveCount(0);
});

test.describe("working a fix", () => {
  test("patched isn't fixed until a check confirms it", async ({ page }) => {
    await page.clock.install();
    let now: TrackerView = trackerView();
    const patchedAt = new Date(Date.now() - 24 * 3600_000).toISOString().slice(0, 10);
    const api = await mockThreatWatch(page, {
      tracker: () => now,
      handlers: {
        [`PATCH ${trackerPath}`]: () => {
          now = trackerView("patched_unverified", { nextStatuses: ["in_progress"], patchedAt, timeline: { ...now.timeline, patchedAt, state: "patched", within14: "unconfirmed" } });
          return { json: { tracker: now } };
        },
        [`POST ${trackerPath}/recheck`]: () => {
          now = { ...now, recheck: { ...now.recheck, latest: { id: "r1", state: "queued", requestedAt: OPENED, settledAt: null, outcome: null, outcomeLabel: null, note: null } } };
          return { status: 202, json: { message: "The check is queued." } };
        },
      },
    });
    const panel = await openTracker(page);
    await panel.getByRole("button", { name: "I've patched it" }).click();
    await panel.getByLabel("Patched on").fill(patchedAt);
    await panel.getByRole("button", { name: "Save" }).click();
    await expect(panel.getByText(STATUS_LABELS.patched_unverified, { exact: true })).toBeVisible();
    await expect(panel.getByText("We count this as fixed once a check confirms it.")).toBeVisible();
    await expect(panel.getByText("Not confirmed", { exact: true })).toBeVisible();
    await expect(page.getByText(STATUS_LABELS.verified_fixed)).toHaveCount(0);
    expect(api.to("PATCH", trackerPath)[0].body).toEqual({ status: "patched_unverified", patched_at: `${patchedAt}T23:59:59.000Z` });

    await panel.getByRole("button", { name: "Check it's fixed on www.example.test" }).click();
    await expect(panel.getByText(/Waiting to start/)).toBeVisible();

    // The check finishes, and the page finds out by itself.
    const done = "2026-12-14T09:00:00Z";
    now = trackerView("verified_fixed", {
      nextStatuses: [],
      patchedAt,
      timeline: { ...now.timeline, verifiedAt: done, state: "fixed", within14: "yes" },
      risk: { ...now.risk, canRequest: false },
      recheck: { ...now.recheck, latest: { id: "r1", state: "done", requestedAt: OPENED, settledAt: done, outcome: "fixed", outcomeLabel: "Confirmed fixed", note: null } },
    });
    await page.clock.runFor(16_000);
    await expect(panel.getByText(STATUS_LABELS.verified_fixed, { exact: true })).toBeVisible();
    await expect(panel.getByText(/Last check, .*: Confirmed fixed\./)).toBeVisible();
    await expect(assets(page).getByText(`Fix: ${STATUS_LABELS.verified_fixed}`)).toBeVisible();
  });

  test("a check that couldn't run changes nothing and says so", async ({ page }) => {
    const latest = { id: "r1", state: "done", requestedAt: OPENED, settledAt: "2026-12-14T09:00:00Z", outcome: "couldnt_check", outcomeLabel: "Couldn't check", note: "The site didn't answer." } as const;
    await mockThreatWatch(page, { tracker: () => trackerView("patched_unverified", { nextStatuses: ["in_progress"], recheck: { ...trackerView().recheck, latest } }) });
    const panel = await openTracker(page);
    await expect(panel.getByText(/Couldn't check\. The site didn't answer\./)).toBeVisible();
    await expect(panel.getByText(STATUS_LABELS.patched_unverified, { exact: true })).toBeVisible();
    await expect(panel.getByRole("button", { name: "Check it's fixed on www.example.test" })).toBeEnabled();
    await expect(page.getByText(STATUS_LABELS.verified_fixed)).toHaveCount(0);
  });

  test("assigning it and ticking off the after-patch steps are saved", async ({ page }) => {
    let now = trackerView("in_progress", { people: [ME, COLLEAGUE], checklist: [{ position: 0, text: "Check the server's logs for unexpected new accounts.", linkUrl: null, done: null }] });
    const api = await mockThreatWatch(page, {
      tracker: () => now,
      handlers: {
        [`PATCH ${trackerPath}`]: ({ body }) => {
          now = { ...now, assignee: (body as { assignee: string }).assignee };
          return { json: { tracker: now } };
        },
        [`PUT ${trackerPath}/checklist`]: () => {
          now = { ...now, checklist: now.checklist!.map((c) => ({ ...c, done: { by: ME.id, at: "2026-12-14T09:00:00Z" } })) };
          return { json: { ok: true } };
        },
      },
    });
    const panel = await openTracker(page);
    await panel.getByLabel("Who's fixing it").selectOption({ label: COLLEAGUE.email });
    await expect(panel.getByText(`Assigned to ${COLLEAGUE.email}.`)).toBeVisible();
    expect(api.to("PATCH", trackerPath)[0].body).toEqual({ assignee: COLLEAGUE.id });

    await panel.getByLabel("Check the server's logs for unexpected new accounts.").click();
    await expect(panel.getByText(`Done by ${ME.email}`, { exact: false })).toBeVisible();
    expect(api.to("PUT", `${trackerPath}/checklist`)[0].body).toEqual({ position: 0, done: true });
  });

  test("a change the server refuses says why and shows where the fix really stands", async ({ page }) => {
    let now = trackerView("open");
    await mockThreatWatch(page, {
      tracker: () => now,
      handlers: {
        [`PATCH ${trackerPath}`]: () => {
          now = trackerView("patched_unverified", { nextStatuses: ["in_progress"] }); // a colleague got there first
          return refused(409, "Someone else changed this a moment ago.");
        },
      },
    });
    const panel = await openTracker(page);
    await panel.getByRole("button", { name: "Start work" }).click();
    await expect(panel.getByText("Someone else changed this a moment ago.")).toBeVisible();
    await expect(panel.getByText(STATUS_LABELS.patched_unverified, { exact: true })).toBeVisible();
    await expect(panel.getByText("Moved to In progress.")).toHaveCount(0);
  });
});

test.describe("accepting a risk", () => {
  const REASON = "The supplier ends support in January and the server goes then.";
  const until = "2027-01-15T12:00:00.000Z";
  const risk = (over: Partial<TrackerView["risk"]>) => ({ ...trackerView().risk, canRequest: false, ...over });

  test("whoever asks can't approve it, and is told who can", async ({ page }) => {
    let now = trackerView("open", { people: [ME, COLLEAGUE] });
    const api = await mockThreatWatch(page, {
      tracker: () => now,
      handlers: {
        [`POST ${trackerPath}/risk`]: () => {
          now = trackerView("risk_requested", { nextStatuses: [], people: [ME, COLLEAGUE], risk: risk({ pending: { kind: "accept_risk", requester: ME.id, reason: REASON, requestedAt: OPENED, until, mine: true, justification: null } }) });
          return { json: { status: "risk_requested" } };
        },
      },
    });
    const panel = await openTracker(page);
    await panel.getByRole("button", { name: /Ask to accept the risk/ }).click();
    const ask = panel.getByRole("button", { name: "Ask for approval" });
    await expect(ask).toBeDisabled(); // not without a reason
    await panel.getByLabel(/Why it can't be fixed yet/).fill(REASON);
    await ask.click();
    await expect(panel.getByText(/Asked\. It needs approving/)).toBeVisible();
    expect(api.to("POST", `${trackerPath}/risk`)[0].body).toMatchObject({ action: "request", reason: REASON });

    await expect(panel.getByText(/and not the person who asked/)).toBeVisible();
    await expect(panel.getByText(`/dashboard/threats/nemesiis?account=${ME.id}`)).toBeVisible();
    await expect(panel.getByRole("button", { name: "Approve" })).toHaveCount(0);
    await expect(panel.getByRole("button", { name: "Withdraw" })).toBeVisible();
  });

  test("a second person approves it from the link, and it's never called a fix", async ({ page }) => {
    const pending = { kind: "accept_risk" as const, requester: COLLEAGUE.id, reason: REASON, requestedAt: OPENED, until, mine: false, justification: null };
    let now = trackerView("risk_requested", { ownerId: COLLEAGUE.id, nextStatuses: [], people: [ME, COLLEAGUE], risk: risk({ pending }) });
    const api = await mockThreatWatch(page, {
      tracker: () => now,
      handlers: {
        [`POST ${trackerPath}/risk`]: () => {
          now = trackerView("risk_accepted", { nextStatuses: [], people: [ME, COLLEAGUE], risk: risk({ accepted: { approver: ME.id, requester: COLLEAGUE.id, reason: REASON, until, selfApproved: false } }) });
          return { json: { status: "risk_accepted" } };
        },
      },
    });
    const panel = await openTracker(page, `?account=${COLLEAGUE.id}`);
    await expect(panel.getByText(`${COLLEAGUE.email} asked to accept this risk until 15 Jan 2027. Reason: ${REASON}`)).toBeVisible();
    await panel.getByRole("button", { name: "Approve" }).click();
    await expect(panel.getByText("Risk accepted until 15 Jan 2027")).toBeVisible();
    await expect(panel.getByText(/An accepted risk isn't a fix/)).toBeVisible();
    await expect(panel.getByText(`Asked for by ${COLLEAGUE.email}, approved by ${ME.email}.`, { exact: false })).toBeVisible();
    expect(api.to("POST", `${trackerPath}/risk`)[0].body).toEqual({ action: "approve" });
    await expect(page.getByText(STATUS_LABELS.verified_fixed)).toHaveCount(0);
  });

  test("someone alone on the account has to type it out", async ({ page }) => {
    const pending = { kind: "accept_risk" as const, requester: ME.id, reason: REASON, requestedAt: OPENED, until, mine: true, justification: null };
    const api = await mockThreatWatch(page, {
      tracker: () => trackerView("risk_requested", { nextStatuses: [], risk: risk({ pending, selfApproval: true }) }),
      handlers: { [`POST ${trackerPath}/risk`]: { json: { status: "risk_accepted" } } },
    });
    const panel = await openTracker(page);
    const approve = panel.getByRole("button", { name: "Approve" });
    await expect(approve).toBeDisabled();
    await panel.getByLabel("Type ACCEPT THE RISK").fill("accept");
    await expect(approve).toBeDisabled();
    await panel.getByLabel("Type ACCEPT THE RISK").fill("ACCEPT THE RISK");
    await approve.click();
    await expect.poll(() => api.to("POST", `${trackerPath}/risk`).map((c) => c.body)).toEqual([{ action: "approve", confirmation: "ACCEPT THE RISK" }]);
  });
});

test("a teammate sees the team's threats on the team's plan, and a viewer can't change them", async ({ page }) => {
  const team = { ownerId: COLLEAGUE.id, email: COLLEAGUE.email, own: false };
  const api = await mockThreatWatch(page, {
    tracker: () => trackerView("open", { ownerId: COLLEAGUE.id, people: [COLLEAGUE], canAct: false, nextStatuses: [], risk: { ...trackerView().risk, canRequest: false, canDecide: false }, recheck: { ...trackerView().recheck, available: false } }),
    handlers: { "GET /api/findings/accounts": { json: { accounts: [{ ownerId: ME.id, email: ME.email, own: true }, team] } } },
  });
  await mockSupabase(page, { subscriptions: [] }); // no plan of their own
  await page.goto("/dashboard/threats");
  await expect(page.getByRole("link", { name: "View plans" })).toBeVisible();
  await page.getByLabel("Account").selectOption({ label: COLLEAGUE.email });
  await board(page).getByRole("link", { name: "NemesIIS", exact: true }).click();
  await expect(page).toHaveURL(`/dashboard/threats/nemesiis?account=${COLLEAGUE.id}`);

  await page.getByRole("button", { name: "Fix tracker for www.example.test" }).click();
  const panel = page.getByRole("region", { name: "Fix tracker for www.example.test" });
  await expect(panel.getByText("With: nobody yet")).toBeVisible();
  await expect(panel.getByRole("button")).toHaveCount(0);
  // Every answer on the page is about the team's account, not the viewer's own.
  for (const path of ["/api/threats", "/api/threats/nemesiis", EXPOSURES, "/api/threats/nemesiis/timeline"]) {
    expect(api.to("GET", path).map((c) => c.query.account), path).toEqual([COLLEAGUE.id]);
  }
});

test("alert settings save what was chosen, and a refused save says so", async ({ page }) => {
  const on = { email: true, slack: true, teams: false, webhooks: true, siem: false };
  const routing = { urgent: on, exposed: on, possibly: on };
  const settings = { routing, defaults: routing, extra_recipients: [], escalate_first_hours: 24, escalate_second_hours: 168, team: [], plan: { email: true, chat: true, webhooks: true, siem: false, escalation: false } };
  let broken = true;
  const api = await mockThreatWatch(page, {
    handlers: {
      "GET /api/threats/alert-routes": { json: settings },
      "PUT /api/threats/alert-routes": ({ body }) => (broken ? refused(500, "Could not save alert routes") : { json: { ...settings, routing: (body as { channels: typeof routing }).channels } }),
    },
  });
  await page.goto("/dashboard/integrations");
  const teams = page.getByRole("checkbox", { name: "Exposed, urgent: Microsoft Teams" });
  await expect(page.getByRole("checkbox", { name: "Exposed, urgent: SIEM" })).toBeDisabled(); // Agency and up
  await teams.check();
  await page.getByRole("button", { name: "Save alert routes" }).click();
  await expect(page.getByText("Could not save alert routes")).toBeVisible();
  await expect(page.getByText("Saved.", { exact: true })).toHaveCount(0);
  await expect(teams).toBeChecked(); // the choice isn't lost

  broken = false;
  await page.getByRole("button", { name: "Save alert routes" }).click();
  await expect(page.getByText("Saved.", { exact: true })).toBeVisible();
  await expect(teams).toBeChecked();
  expect(api.to("PUT", "/api/threats/alert-routes").at(-1)?.body).toMatchObject({ channels: { ...routing, urgent: { ...on, teams: true } } });
});

test.describe("Cyber Essentials evidence", () => {
  // The page asks for this account's own scans, not a team owner's.
  const scan = { id: "s1", owner: TEST_USER.id, status: "completed", created_at: OPENED, scan_results: [{ results: { findings: [] } }] };
  async function openEvidence(page: Page, answer: { status?: number; json: unknown }) {
    await mockSupabase(page, { subscriptions: [{ plan: "pro", status: "active" }], scans: [scan] });
    await mockApi(page, { "GET /api/threats/ce-evidence": answer, "GET /api/account/ce-assessment": { json: { available: true, answers: [] } } });
    await page.goto("/dashboard/cyber-essentials");
  }

  test("a late fix and an accepted risk count against the 14 days", async ({ page }) => {
    const evidence: ThreatFixEvidence = { fixedInWindow: 0, fixedLate: 0, openInWindow: 0, openLate: 1, possiblyLate: 0, patchedUnconfirmed: 0, accepted: 1, acceptedLate: 0, notAffected: 0, gone: 0 };
    await openEvidence(page, { json: { evidence } });
    await expect(page.getByText(/1 asset still exposed to a major threat more than 14 days/)).toBeVisible();
    await expect(page.getByText(/Accepting a risk doesn't meet the 14-day requirement/)).toBeVisible();
  });

  test("a record we couldn't read is said, not left out", async ({ page }) => {
    await openEvidence(page, refused(500, "Something went wrong."));
    await expect(page.getByText(/We couldn't read your Threat Watch record/)).toBeVisible();
  });
});

test.describe("an admin", () => {
  const ID = "dddddddd-0000-4000-8000-000000000002";
  type Status = "draft" | "published" | "retired";

  async function openAdmin(page: Page, start: Status | null, problems: string[] = []) {
    const now = { status: start, boardOff: false };
    const row = () => ({ id: ID, slug: "example-flaw", name: "Example flaw", status: now.status, severity: "high", origin: "curated", current_version: now.status === "draft" ? 0 : 1, published_at: null, retired_at: null, updated_at: OPENED, created_at: OPENED, cves: ["CVE-2026-140097"], kevDateAdded: null, sources: [], score: null, exploited: false });
    const draft = { slug: "example-flaw", name: "Example flaw", severity: "high", summary: "", affectedText: "", fixText: "", mitigationText: null, blogSlug: null, disclosedAt: null, cves: ["CVE-2026-140097"], rules: [], safeChecks: [], guidance: [], sources: [] };
    let metricsCalls = 0;
    await mockSupabase(page, {});
    const api = await mockApi(page, {
      "GET /api/admin/metrics": () => (metricsCalls++ === 0 ? { json: {} } : refused(503, "metrics not mocked")),
      "GET /api/admin/threats": () => ({ json: { enabled: true, switchesReadable: true, switches: [{ name: "threat_watch.board", label: "Customer board", help: "Shows published threats to customers.", disabled: now.boardOff }], threats: now.status ? [row()] : [], factsNote: null } }),
      "POST /api/admin/threats": () => {
        now.status = "draft";
        return { status: 201, json: { id: ID } };
      },
      [`GET /api/admin/threats/${ID}`]: () => ({ json: { threat: row(), draft, cves: [], versions: [], problems, safeCheckAllowlist: [], facts: [], factsNote: null } }),
      [`POST /api/admin/threats/${ID}/publish`]: refused(400, "Not ready to publish: Write a summary."),
      [`POST /api/admin/threats/${ID}/retire`]: () => {
        now.status = "retired";
        return { json: { ok: true } };
      },
      "PATCH /api/admin/threats/switches": ({ body }) => {
        now.boardOff = (body as { disabled: boolean }).disabled;
        return { json: { ok: true } };
      },
    });
    await page.goto("/admin");
    await page.getByRole("button", { name: "Threats", exact: true }).click();
    return api;
  }
  const list = (page: Page) => page.getByRole("navigation", { name: "Threats" });

  test("writes a new threat, and can't publish it half-finished", async ({ page }) => {
    const api = await openAdmin(page, null, ["Write a summary."]);
    await list(page).getByRole("button", { name: "New threat" }).click();
    const editor = page.getByRole("form", { name: "Threat editor" });
    await editor.getByLabel("Name").fill("Example flaw");
    await editor.getByLabel("Slug", { exact: true }).fill("example-flaw");
    await editor.getByLabel("CVEs, one per line").fill("CVE-2026-140097");
    await editor.getByRole("button", { name: "Create draft" }).click();
    await expect(page.getByText("Draft created.")).toBeVisible();
    expect(api.to("POST", "/api/admin/threats")[0].body).toMatchObject({ draft: { slug: "example-flaw", name: "Example flaw", cves: ["CVE-2026-140097"] } });

    await expect(editor.getByText("Write a summary.", { exact: true })).toBeVisible();
    // Publishing asks first, naming the public page.
    page.once("dialog", (dialog) => {
      expect(dialog.message()).toContain("/threats/");
      void dialog.accept();
    });
    await editor.getByRole("button", { name: "Publish saved draft" }).click();
    await expect(page.getByText("Not ready to publish: Write a summary.")).toBeVisible();
    await expect(page.getByText(/Published as version/)).toHaveCount(0);
    await expect(list(page).getByRole("heading", { name: "Drafts (1)" })).toBeVisible();
  });

  test("takes a threat off the board, and can switch the whole board off", async ({ page }) => {
    const api = await openAdmin(page, "published");
    await list(page).getByRole("button", { name: /^Example flaw/ }).click();
    const editor = page.getByRole("form", { name: "Threat editor" });
    await editor.getByLabel("Reason for retiring (optional)").fill("Fixed everywhere");
    await editor.getByRole("button", { name: "Retire" }).click();
    await expect(page.getByText("Retired: it is off the board.")).toBeVisible();
    await expect(list(page).getByRole("heading", { name: "Retired (1)" })).toBeVisible();
    expect(api.to("POST", `/api/admin/threats/${ID}/retire`)[0].body).toEqual({ reason: "Fixed everywhere" });

    const board = page.getByRole("button", { name: /\(Customer board\)/ });
    await expect(board).toHaveAttribute("aria-pressed", "true");
    await board.click();
    await expect(board).toHaveAttribute("aria-pressed", "false");
    expect(api.to("PATCH", "/api/admin/threats/switches")[0].body).toEqual({ name: "threat_watch.board", disabled: true });
  });
});
