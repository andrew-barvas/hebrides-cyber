import { describe, expect, it, vi } from "vitest";
import type { SendEmailInput, SendEmailResult } from "../email";
import { readPhishingConfig } from "./config";
import { handleInboundReport, handleLessonEvent, loadLessonPage, recordEvent, recordReport, tokensInReport, wellSpottedEmail } from "./events";
import { runPhishingJobs } from "./job";
import { LESSON_INTRO, REPORTED_INTRO } from "./lesson";
import { signAssignmentToken, signRecipientToken, signTestToken, tokenHash } from "./links";
import { STARTERS } from "./starters";
import { checkTemplate } from "./templateChecks";
import { fakeSupabase, has, type FakeCall, type FakeResult } from "./testFixtures";
import { assignmentEmail, assignmentForToken, createAssignments, escalationEmail } from "./trainingStore";

type Send = (mail: SendEmailInput) => Promise<SendEmailResult>;
const NOW = new Date("2026-12-01T10:00:00Z");
const SECRET = "s".repeat(40);
const OFF = readPhishingConfig({ PHISHING_TOKEN_SECRET: SECRET });
const LIVE = readPhishingConfig({ PHISHING_ENABLED: "true", PHISHING_SIMULATION_DOMAINS: "practice-mail.example", PHISHING_TOKEN_SECRET: SECRET });
const BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
const R1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const R2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const TOKEN1 = signRecipientToken(SECRET, R1);
const ok = () => vi.fn<Send>(async () => ({ ok: true }));

const recipient = (id = R1, token = TOKEN1, over: Record<string, unknown> = {}) => ({
  id,
  campaign_id: "camp-1",
  owner: "owner-1",
  email: "ann@acme.example",
  sent_at: new Date(NOW.getTime() - 60 * 60_000).toISOString(),
  token_hash: tokenHash(token),
  ...over,
});

/** A small world for the lesson page: one recipient, one campaign, one template. */
function lessonWorld(opts: { landing?: "lesson" | "form"; reported?: boolean; recipient?: unknown; campaign?: unknown; eventError?: { code?: string; message: string } } = {}) {
  return fakeSupabase((c: FakeCall): FakeResult => {
    if (c.table === "phishing_recipients") return { data: opts.recipient === undefined ? recipient() : opts.recipient };
    if (c.table === "phishing_campaigns") return { data: opts.campaign === undefined ? { template_id: "dddddddd-dddd-4ddd-8ddd-000000000001" } : opts.campaign };
    if (c.table === "phishing_templates") return { data: { lesson_clues: ["Check the sender"], landing: opts.landing ?? "lesson" } };
    if (c.table === "phishing_events" && c.op === "select") return { data: opts.reported ? { id: "e1" } : null };
    if (c.table === "phishing_events" && c.op === "insert") return opts.eventError ? { error: opts.eventError } : {};
    if (c.table === "users") return { data: { company_name: "Acme Ltd" } };
    return {};
  });
}

describe("lesson page", () => {
  it("shows the lesson for a genuine recipient link, and the thank-you once reported", async () => {
    expect(await loadLessonPage(lessonWorld().client, TOKEN1, OFF, NOW)).toEqual({ kind: "lesson", preview: false, intro: LESSON_INTRO, clues: ["Check the sender"], landing: "lesson", reported: false, companyName: "Acme Ltd" });
    expect(await loadLessonPage(lessonWorld({ reported: true }).client, TOKEN1, OFF, NOW)).toMatchObject({ intro: REPORTED_INTRO, reported: true });
  });

  it("shows a test link as a preview and records nothing", async () => {
    const f = lessonWorld();
    const t = signTestToken(SECRET, "dddddddd-dddd-4ddd-8ddd-000000000001", NOW);
    expect(await loadLessonPage(f.client, t, OFF, NOW)).toMatchObject({ kind: "lesson", preview: true });
    expect(await loadLessonPage(fakeSupabase(() => ({ data: null })).client, t, OFF, NOW)).toEqual({ kind: "invalid" });
    expect(await handleLessonEvent(f.client, { token: t, event: "loaded", ua: BROWSER, webdriver: false }, OFF, NOW)).toEqual({ status: "ignored" });
    expect(f.calls.filter((c) => c.op === "insert")).toHaveLength(0);
  });

  it("refuses forged, retained-away and unrelated links", async () => {
    expect(await loadLessonPage(lessonWorld().client, "r.nope.nope", OFF, NOW)).toEqual({ kind: "invalid" });
    expect(await loadLessonPage(lessonWorld().client, signAssignmentToken(SECRET, R1), OFF, NOW)).toEqual({ kind: "invalid" });
    expect(await loadLessonPage(lessonWorld({ recipient: null }).client, TOKEN1, OFF, NOW)).toEqual({ kind: "invalid" });
    expect(await loadLessonPage(lessonWorld({ recipient: recipient(R1, TOKEN1, { token_hash: "0".repeat(64) }) }).client, TOKEN1, OFF, NOW)).toEqual({ kind: "invalid" });
    expect(await loadLessonPage(lessonWorld({ campaign: null }).client, TOKEN1, OFF, NOW)).toEqual({ kind: "invalid" });
    const throwing = { from: () => { throw new Error("db down"); } } as never;
    expect(await loadLessonPage(throwing, TOKEN1, OFF, NOW)).toEqual({ kind: "invalid" });
  });

  it("records a real browser load as a click, and a scanner's as a scan", async () => {
    const f = lessonWorld();
    expect(await handleLessonEvent(f.client, { token: TOKEN1, event: "loaded", ua: BROWSER, webdriver: false }, OFF, NOW)).toEqual({ status: "recorded", type: "clicked" });
    expect(f.calls.find((c) => c.op === "insert")?.values).toMatchObject({ recipient_id: R1, type: "clicked", source: "lesson_page", ua_class: "desktop" });
    expect(await handleLessonEvent(lessonWorld().client, { token: TOKEN1, event: "loaded", ua: BROWSER, webdriver: true }, OFF, NOW)).toEqual({ status: "recorded", type: "scanned" });
    expect(await handleLessonEvent(lessonWorld({ eventError: { message: "x" } }).client, { token: TOKEN1, event: "loaded", ua: BROWSER, webdriver: false }, OFF, NOW)).toMatchObject({ status: "error" });
    expect(await handleLessonEvent(lessonWorld().client, { token: "junk", event: "loaded", ua: BROWSER, webdriver: false }, OFF, NOW)).toEqual({ status: "invalid" });
    expect(await handleLessonEvent(lessonWorld().client, { token: signAssignmentToken(SECRET, R1), event: "loaded", ua: BROWSER, webdriver: false }, OFF, NOW)).toEqual({ status: "invalid" });
    expect(await handleLessonEvent(lessonWorld({ recipient: null }).client, { token: TOKEN1, event: "loaded", ua: BROWSER, webdriver: false }, OFF, NOW)).toEqual({ status: "invalid" });
  });

  it("counts a form submit only for a form template, from a person, and never stores what was typed", async () => {
    const f = lessonWorld({ landing: "form" });
    expect(await handleLessonEvent(f.client, { token: TOKEN1, event: "submitted", ua: BROWSER, webdriver: false }, OFF, NOW)).toEqual({ status: "recorded", type: "submitted" });
    const inserts = f.calls.filter((c) => c.op === "insert").map((c) => c.values as Record<string, unknown>);
    expect(inserts.map((v) => v.type)).toEqual(["clicked", "submitted"]);
    for (const v of inserts) expect(Object.keys(v).sort()).toEqual(["at", "campaign_id", "owner", "recipient_id", "source", "type", "ua_class"]);
    expect(await handleLessonEvent(lessonWorld({ landing: "lesson" }).client, { token: TOKEN1, event: "submitted", ua: BROWSER, webdriver: false }, OFF, NOW)).toEqual({ status: "ignored" });
    expect(await handleLessonEvent(lessonWorld({ landing: "form" }).client, { token: TOKEN1, event: "submitted", ua: "curl/8.0", webdriver: false }, OFF, NOW)).toEqual({ status: "ignored" });
    expect(await handleLessonEvent(lessonWorld({ landing: "form", eventError: { message: "x" } }).client, { token: TOKEN1, event: "submitted", ua: BROWSER, webdriver: false }, OFF, NOW)).toMatchObject({ status: "error" });
  });

  it("treats a repeated event as already recorded", async () => {
    const r = { id: R1, campaign_id: "c", owner: "o" };
    expect(await recordEvent(fakeSupabase().client, r, "clicked")).toBe("recorded");
    expect(await recordEvent(fakeSupabase(() => ({ error: { code: "23505", message: "dup" } })).client, r, "clicked")).toBe("already");
    expect(await recordEvent(fakeSupabase(() => ({ error: { message: "x" } })).client, r, "clicked")).toBe("error");
  });
});

describe("reports", () => {
  it("finds lesson tokens in a forwarded email", () => {
    const t2 = signRecipientToken(SECRET, R2);
    const text = `see https://www.example.co.uk/lesson/${TOKEN1} and again /lesson/${TOKEN1}, also <a href="/lesson/${t2}">`;
    expect(tokensInReport(text)).toEqual([TOKEN1, t2]);
    expect(tokensInReport("nothing here /lesson/r.bad")).toEqual([]);
    const many = Array.from({ length: 8 }, (_, i) => `/lesson/${signRecipientToken(SECRET, `aaaaaaaa-aaaa-4aaa-8aaa-00000000000${i}`)}`).join(" ");
    expect(tokensInReport(many)).toHaveLength(5);
  });

  it("thanks the reporter warmly and escapes the company name", () => {
    const m = wellSpottedEmail("A&B <Ltd>");
    expect(m.subject).toMatch(/Well spotted/);
    expect(m.html).toContain("A&amp;B &lt;Ltd&gt;");
    expect(m.html.toLowerCase()).not.toContain("fail");
    expect(wellSpottedEmail(null).html).toContain("your organisation");
  });

  it("records a report, and thanks the person only while live sending is on", async () => {
    const send = ok();
    expect(await recordReport(lessonWorld().client, R1, "engineer", OFF, { now: NOW, send })).toEqual({ status: "recorded", thanked: false });
    expect(send).not.toHaveBeenCalled();
    expect(await recordReport(lessonWorld().client, R1, "report_address", LIVE, { now: NOW, send })).toEqual({ status: "recorded", thanked: true });
    expect(send).toHaveBeenCalledWith(expect.objectContaining({ to: "ann@acme.example" }));
    expect(await recordReport(lessonWorld({ eventError: { code: "23505", message: "dup" } }).client, R1, "engineer", LIVE, { send })).toEqual({ status: "already", thanked: false });
    expect(await recordReport(lessonWorld({ recipient: null }).client, R1, "engineer", LIVE, { send })).toEqual({ status: "not_found", thanked: false });
  });

  it("counts each genuine token in an inbound report", async () => {
    const forged = `r.${R2}.${"A".repeat(43)}`;
    expect(await handleInboundReport(lessonWorld().client, `/lesson/${TOKEN1} /lesson/${forged}`, OFF, { now: NOW })).toEqual({ recorded: 1 });
    expect(await handleInboundReport(lessonWorld({ recipient: null }).client, `/lesson/${TOKEN1}`, OFF)).toEqual({ recorded: 0 });
  });
});

describe("when a read fails", () => {
  const down = () => fakeSupabase((c) => (c.op === "select" ? { error: { message: "timeout" } } : {})).client;

  it("a staff report isn't thrown away: the mail provider is told to send it again", async () => {
    await expect(handleInboundReport(down(), `https://www.example.co.uk/lesson/${TOKEN1}`, OFF, { now: NOW })).rejects.toThrow(/timeout/);
    expect((await recordReport(down(), R1, "engineer", OFF, { now: NOW })).status).toBe("error");
  });

  it("nor is one that couldn't be saved", async () => {
    const f = lessonWorld({ eventError: { message: "timeout" } });
    await expect(handleInboundReport(f.client, `https://www.example.co.uk/lesson/${TOKEN1}`, OFF, { now: NOW })).rejects.toThrow(/could not be saved/);
  });

  it("a course link isn't called expired", async () => {
    await expect(assignmentForToken(down(), signAssignmentToken(SECRET, R1), OFF)).rejects.toThrow(/timeout/);
  });
});

describe("training store", () => {
  const base = { course_id: "spotting-phishing", required: true, due_at: "2026-12-15T00:00:00Z", recipient_name: "Ann Lee" };

  it("writes supportive assignment and reminder emails", () => {
    const m = assignmentEmail(base, "https://www.example.co.uk/training/a.x", "Acme <Ltd>", null);
    expect(m.subject).toMatch(/^A short course for you/);
    expect(m.html).toContain("Hello Ann,");
    expect(m.html).toContain("Acme &lt;Ltd&gt;");
    expect(m.html).toContain("15 December 2026");
    expect(m.html.toLowerCase()).not.toMatch(/fail/);
    const opt = assignmentEmail({ ...base, required: false, recipient_name: null, course_id: "unknown" }, "l", null, 2);
    expect(opt.subject).toMatch(/^Reminder: Phishing awareness training/);
    expect(opt.html).toContain("optional");
    expect(opt.html).toContain("Hello,");
  });

  it("writes a gentle escalation to the named contact", () => {
    const m = escalationEmail({ ...base, recipient_email: "ann@acme.example" }, "Sam");
    expect(m.html).toContain("Hello Sam,");
    expect(m.html).toContain("Ann Lee (ann@acme.example)");
    expect(m.html).toContain("waiver");
    expect(escalationEmail({ ...base, recipient_name: null, due_at: null, recipient_email: "a@b.example" }, null).html).toContain("its due date");
  });

  const planned = [
    { email: "ann@acme.example", name: "Ann", courseId: "spotting-phishing", ruleId: "rule-1", required: true, dueAt: new Date("2026-12-15T00:00:00Z") },
    { email: "bob@acme.example", name: null, courseId: "spotting-phishing", ruleId: "rule-1", required: false, dueAt: null },
  ];

  it("creates assignments without emailing anyone while live sending is off", async () => {
    const f = fakeSupabase((c) => (c.op === "insert" ? { data: c.values } : {}));
    const send = ok();
    const r = await createAssignments(f.client, "owner-1", planned, { campaignId: "camp-1", assignedBy: null, config: OFF, companyName: null, now: NOW, send });
    expect(r.created).toHaveLength(2);
    expect(r.emailed).toBe(0);
    expect(send).not.toHaveBeenCalled();
    const v = f.calls[0].values as Record<string, string>;
    expect(v).toMatchObject({ owner: "owner-1", recipient_email: "ann@acme.example", due_at: "2026-12-15T00:00:00.000Z", campaign_id: "camp-1" });
    expect(v.token_hash).toBe(tokenHash(signAssignmentToken(SECRET, v.id)));
  });

  it("emails each person when live, skips existing ones and reports other errors", async () => {
    let n = 0;
    const f = fakeSupabase((c) => {
      if (c.op !== "insert") return {};
      n++;
      if (n === 1) return { error: { code: "23505", message: "dup" } };
      if (n === 2) return { error: { message: "boom" } };
      return { data: c.values };
    });
    const send = ok();
    const r = await createAssignments(f.client, "owner-1", [...planned, { ...planned[0], email: "cat@acme.example" }], { campaignId: null, assignedBy: "u1", config: LIVE, companyName: "Acme", send });
    expect(r.created.map((a) => a.recipient_email)).toEqual(["cat@acme.example"]);
    expect(r.errors).toEqual(["bob@acme.example: boom"]);
    expect(r.emailed).toBe(1);
    expect(send).toHaveBeenCalledWith(expect.objectContaining({ to: "cat@acme.example" }));
  });

  it("stores no token and sends nothing without a signing secret", async () => {
    const f = fakeSupabase((c) => (c.op === "insert" ? { data: c.values } : {}));
    const send = ok();
    await createAssignments(f.client, "o", planned.slice(0, 1), { campaignId: null, assignedBy: null, config: { ...LIVE, tokenSecret: null }, companyName: null, send });
    expect((f.calls[0].values as { token_hash: unknown }).token_hash).toBeNull();
    expect(send).not.toHaveBeenCalled();
  });

  it("finds the assignment behind a genuine course link only", async () => {
    const id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    const token = signAssignmentToken(SECRET, id);
    const row = { id, owner: "o", recipient_email: "a@b.example", token_hash: tokenHash(token) };
    const got = await assignmentForToken(fakeSupabase(() => ({ data: row })).client, token, OFF);
    expect(got).toEqual({ id, owner: "o", recipient_email: "a@b.example" });
    expect(await assignmentForToken(fakeSupabase(() => ({ data: { ...row, token_hash: "x" } })).client, token, OFF)).toBeNull();
    expect(await assignmentForToken(fakeSupabase(() => ({ data: null })).client, token, OFF)).toBeNull();
    expect(await assignmentForToken(fakeSupabase(() => ({ data: row })).client, TOKEN1, OFF)).toBeNull();
  });
});

// ── the scheduled job ──

const starter = STARTERS[0];
const checked = checkTemplate(
  { name: starter.name, subject: starter.subject, senderName: starter.sender_name, senderLocalPart: starter.sender_local_part, bodyHtml: starter.body_html, lessonClues: starter.lesson_clues },
  { hostedImageBase: "https://www.example.co.uk/phishing-assets/", companyName: null, now: NOW },
);
const TEMPLATE = { id: "dddddddd-dddd-4ddd-8ddd-000000000001", owner: null, status: "approved", sender_name: starter.sender_name, sender_local_part: starter.sender_local_part, subject: starter.subject, body_html: checked.bodyHtml, body_text: checked.bodyText, lesson_clues: checked.lessonClues };
const AUTH = { id: "auth-1", owner: "owner-1", domains: ["acme.example"], window_start: "2026-11-01T00:00:00Z", window_end: "2026-12-31T00:00:00Z", expires_at: "2027-01-31T00:00:00Z", revoked_at: null };
const SENDING = { id: "camp-1", owner: "owner-1", authorization_id: "auth-1", template_id: "dddddddd-dddd-4ddd-8ddd-000000000001", status: "sending", window_start: "2026-12-01T09:00:00Z", window_end: "2026-12-05T17:00:00Z", summary: null };
const ENDED = { ...SENDING, id: "camp-0", window_start: "2026-11-20T09:00:00Z", window_end: "2026-11-25T17:00:00Z" };
const DAY = 86_400_000;

const jobWorld = (over: World = {}) => fakeSupabase(jobAnswers(over));
type World = { auth?: unknown; rules?: unknown[]; open?: unknown[]; fail?: (c: FakeCall) => boolean };
function jobAnswers(over: World) {
  return (c: FakeCall): FakeResult => {
    if (over.fail?.(c)) return { error: { message: "connection reset" } };
    // Paged reads (pagedRead.ts) ask for the rows after the last id.
    if (c.filters.some((x) => x[0] === "gt" && x[1] === "id")) return { data: [] };
    const f = (k: string) => c.filters.find((x) => x[1] === k)?.[2];
    switch (c.table) {
      case "phishing_campaigns":
        if (c.op === "update" && f("status") === "scheduled") return { data: [{ id: "camp-2" }] };
        if (c.op !== "select") return {};
        if (f("status") === "sending") return { data: [SENDING] };
        if (c.filters.some((x) => x[0] === "in" && x[1] === "status")) return { data: [ENDED] };
        if (f("status") === "done" && c.filters.some((x) => x[1] === "training_evaluated_at")) return { data: [ENDED] };
        if (f("status") === "done") return { data: [{ id: "camp-old", window_start: "2026-10-01T00:00:00Z" }] };
        return {};
      case "phishing_templates":
        return { data: TEMPLATE };
      case "phishing_authorizations":
        return { data: over.auth === undefined ? AUTH : over.auth };
      case "phishing_recipients":
        if (c.op !== "select") return {};
        if (f("delivery_status") === "pending")
          return {
            data: [
              { id: "dddddddd-dddd-4ddd-8ddd-0000000000a1", email: "ann@acme.example", first_name: "Ann", last_name: null, department: null, send_after: "2026-12-01T09:30:00Z", delivery_status: "pending" },
              { id: "dddddddd-dddd-4ddd-8ddd-0000000000a2", email: "eve@outside.example", first_name: null, last_name: null, department: null, send_after: "2026-12-01T09:40:00Z", delivery_status: "pending" },
            ],
          };
        if (c.filters.some((x) => x[0] === "in" && x[1] === "campaign_id")) return { data: [{ id: "old-ann", campaign_id: "camp-old", email: "ann@acme.example" }] };
        return { data: [{ id: "e1", email: "ann@acme.example", first_name: "Ann", last_name: "Lee", department: "Sales", delivery_status: "sent" }, { id: "e2", email: "bob@acme.example", first_name: null, last_name: null, department: null, delivery_status: "sent" }] };
      case "phishing_events":
        if (c.filters.some((x) => x[1] === "recipient_id")) return { data: [{ id: "ev0", recipient_id: "old-ann", type: "clicked" }] };
        return { data: [{ id: "ev1", recipient_id: "e1", type: "clicked" }, { id: "ev2", recipient_id: "e2", type: "reported" }] };
      case "training_rules":
        if (c.filters.some((x) => x[1] === "id"))
          return { data: { id: "rule-1", trigger: "clicked", course_id: "practice-email-refresher", required: true, due_days: 7, reminder_days: [3], skip_if_reported: true, escalate_to_name: "Sam", escalate_to_email: "sam@acme.example", enabled: true } };
        return {
          data: over.rules ?? [
            { id: "rule-1", trigger: "clicked", course_id: "practice-email-refresher", required: true, due_days: 7, reminder_days: [3], skip_if_reported: true, escalate_to_name: "Sam", escalate_to_email: "sam@acme.example", enabled: true },
            { id: "rule-2", trigger: "repeat", course_id: "phishing-in-depth", required: false, due_days: null, reminder_days: [], skip_if_reported: true, escalate_to_name: null, escalate_to_email: null, enabled: true },
          ],
        };
      case "training_assignments":
        if (c.op === "insert") return { data: c.values };
        if (c.op !== "select") return {};
        if (c.filters.some((x) => x[1] === "recipient_email")) return { data: [] };
        return {
          data: over.open ?? [
            { id: "dddddddd-dddd-4ddd-8ddd-0000000000b1", owner: "owner-1", recipient_email: "old@acme.example", recipient_name: null, course_id: "spotting-phishing", rule_id: "rule-1", required: true, assigned_at: new Date(NOW.getTime() - 4 * DAY).toISOString(), due_at: new Date(NOW.getTime() + 3 * DAY).toISOString(), reminder_count: 0, escalated_at: null, completed_at: null, waived_at: null },
            { id: "dddddddd-dddd-4ddd-8ddd-0000000000b2", owner: "owner-1", recipient_email: "late@acme.example", recipient_name: "Late Person", course_id: "spotting-phishing", rule_id: "rule-1", required: true, assigned_at: new Date(NOW.getTime() - 20 * DAY).toISOString(), due_at: new Date(NOW.getTime() - DAY).toISOString(), reminder_count: 1, escalated_at: null, completed_at: null, waived_at: null },
            { id: "dddddddd-dddd-4ddd-8ddd-0000000000b3", owner: "owner-1", recipient_email: "new@acme.example", recipient_name: null, course_id: "spotting-phishing", rule_id: null, required: false, assigned_at: NOW.toISOString(), due_at: null, reminder_count: 0, escalated_at: null, completed_at: null, waived_at: null },
          ],
        };
      case "users":
        return { data: { company_name: "Acme Ltd" } };
    }
    return {};
  };
}

describe("runPhishingJobs", () => {
  it("does nothing at all while live sending is off or links can't be signed", async () => {
    const f = fakeSupabase();
    const send = ok();
    expect((await runPhishingJobs(f.client, OFF, { now: NOW, send })).skipped).toMatch(/Live sending is off/);
    expect((await runPhishingJobs(f.client, { ...LIVE, tokenSecret: null }, { now: NOW, send })).skipped).toMatch(/PHISHING_TOKEN_SECRET/);
    expect(f.calls).toHaveLength(0);
    expect(send).not.toHaveBeenCalled();
  });

  it("sends due mail from a simulation domain only to covered staff, closes, assigns and reminds", async () => {
    const f = jobWorld();
    const send = ok();
    const audit = vi.fn(async () => {});
    const r = await runPhishingJobs(f.client, LIVE, { now: NOW, send, audit });
    expect(r).toMatchObject({ skipped: null, started: 1, sent: 1, failed: 0, skippedRecipients: 1, finished: 1, assigned: 2, reminded: 1, escalated: 1, errors: [] });

    const simulations = send.mock.calls.map((x) => x[0] as unknown as { to: string; from?: string; html: string }).filter((m) => m.from);
    expect(simulations).toHaveLength(1);
    expect(simulations[0].to).toBe("ann@acme.example");
    expect(simulations[0].from).toMatch(/@practice-mail\.example>$/);
    expect(simulations[0].html).toContain(`/lesson/${signRecipientToken(SECRET, "dddddddd-dddd-4ddd-8ddd-0000000000a1")}`);
    expect(send.mock.calls.some((x) => (x[0] as unknown as { to: string }).to === "eve@outside.example")).toBe(false);

    const updates = f.calls.filter((c) => c.op === "update");
    expect(updates.find((c) => c.table === "phishing_recipients" && c.filters.some((x) => x[2] === "dddddddd-dddd-4ddd-8ddd-0000000000a2"))?.values).toMatchObject({ delivery_status: "skipped" });
    expect(updates.find((c) => c.table === "phishing_campaigns" && (c.values as { status?: string }).status === "done")?.values).toMatchObject({ summary: expect.objectContaining({ delivered: 2 }) });

    // Ann clicked (and clicked last time too); Bob reported, so the clicked rule skips him.
    const assigned = f.calls.filter((c) => c.table === "training_assignments" && c.op === "insert").map((c) => c.values as { recipient_email: string; course_id: string });
    expect(assigned.map((a) => `${a.recipient_email}:${a.course_id}`).sort()).toEqual(["ann@acme.example:phishing-in-depth", "ann@acme.example:practice-email-refresher"]);
    expect(audit).toHaveBeenCalledWith("training_assignment.assigned", "training_assignment", expect.any(String), expect.objectContaining({ campaign_id: "camp-0" }));
    expect(audit).toHaveBeenCalledWith("training_assignment.reminded", "training_assignment", "dddddddd-dddd-4ddd-8ddd-0000000000b1", { reminder: 1 });
    expect(audit).toHaveBeenCalledWith("training_assignment.escalated", "training_assignment", "dddddddd-dddd-4ddd-8ddd-0000000000b2", { to: "sam@acme.example" });
    expect(send).toHaveBeenCalledWith(expect.objectContaining({ to: "sam@acme.example", subject: expect.stringMatching(/past its due date/) }));
  });

  it("pauses a campaign whose authorisation has lapsed", async () => {
    const f = jobWorld({ auth: { ...AUTH, revoked_at: "2026-11-30T00:00:00Z" }, rules: [], open: [] });
    const send = ok();
    const audit = vi.fn(async () => {});
    const r = await runPhishingJobs(f.client, LIVE, { now: NOW, send, audit });
    expect(r.sent).toBe(0);
    expect(r.errors[0]).toMatch(/camp-1 paused/);
    expect(audit).toHaveBeenCalledWith("phishing_campaign.paused", "phishing_campaign", "camp-1", expect.objectContaining({ by: "job" }));
    expect(send).not.toHaveBeenCalled();
  });

  it("stops when it can't record a sent email, or the next run would send everyone's again", async () => {
    const saveFails = (table: string) => (c: FakeCall) => c.table === table && c.op === "update";
    const reminders = jobWorld({ rules: [], fail: saveFails("training_assignments") });
    const send = ok();
    const r = await runPhishingJobs(reminders.client, LIVE, { now: NOW, send });
    expect(r.errors.join(" ")).toMatch(/could not save a sent reminder/);
    expect(r.reminded + r.escalated).toBe(1);

    const campaign = await runPhishingJobs(jobWorld({ rules: [], open: [], fail: saveFails("phishing_recipients") }).client, LIVE, { now: NOW, send: ok() });
    expect(campaign.errors.join(" ")).toMatch(/camp-1: could not save a sent email/);
  }, 20_000);

  it("marks a failed send and carries on", async () => {
    const f = jobWorld({ rules: [], open: [] });
    const send = vi.fn<Send>(async () => ({ ok: false, error: "rejected" }));
    const r = await runPhishingJobs(f.client, LIVE, { now: NOW, send });
    expect(r.failed).toBe(1);
    expect(f.calls.find((c) => c.table === "phishing_recipients" && c.op === "update" && c.filters.some((x) => x[2] === "dddddddd-dddd-4ddd-8ddd-0000000000a1"))?.values).toMatchObject({ delivery_status: "failed", delivery_error: "rejected" });
  });

  // A read that fails returns no rows. Taken at face value, that closed a
  // campaign as "nobody clicked", skipped its training for good, or paused it.
  describe("when a read fails", () => {
    const updatesTo = (f: ReturnType<typeof jobWorld>, column: string) =>
      f.calls.filter((c) => c.table === "phishing_campaigns" && c.op === "update" && column in (c.values as object));

    it.each(["phishing_recipients", "phishing_events"])("leaves a campaign open for the next run rather than store an empty summary (%s)", async (table) => {
      const f = jobWorld({ rules: [], open: [], fail: (c) => c.table === table && c.op === "select" && has(c, "eq", "campaign_id", "camp-0") });
      const r = await runPhishingJobs(f.client, LIVE, { now: NOW, send: ok() });
      expect(updatesTo(f, "completed_at")).toEqual([]);
      expect(r.finished).toBe(0);
      expect(r.errors.join()).toMatch(/finish camp-0/);
    });

    it.each<[string, (c: FakeCall) => boolean]>([
      ["who clicked", (c) => c.table === "phishing_events" && has(c, "eq", "campaign_id")],
      ["who was sent it", (c) => c.table === "phishing_recipients" && has(c, "eq", "delivery_status", "sent")],
      ["earlier campaigns", (c) => c.table === "phishing_campaigns" && has(c, "lt", "window_start")],
      ["who clicked last time", (c) => c.table === "phishing_events" && has(c, "in", "recipient_id")],
      ["who was sent the last one", (c) => c.table === "phishing_recipients" && has(c, "in", "campaign_id")],
      ["courses already given", (c) => c.table === "training_assignments" && has(c, "in", "recipient_email")],
    ])("tries the training rules again next run when it can't read %s", async (_what, fail) => {
      const f = jobWorld({ open: [], fail: (c) => c.op === "select" && fail(c) });
      const r = await runPhishingJobs(f.client, LIVE, { now: NOW, send: ok() });
      expect(updatesTo(f, "training_evaluated_at")).toEqual([]);
      expect(f.calls.filter((c) => c.table === "training_assignments" && c.op === "insert")).toEqual([]);
      expect(r.errors.join()).toMatch(/training for camp-0/);
    });

    it.each(["phishing_authorizations", "phishing_templates"])("neither sends nor pauses a campaign when %s can't be read", async (table) => {
      const send = ok();
      const f = jobWorld({ rules: [], open: [], fail: (c) => c.table === table });
      const r = await runPhishingJobs(f.client, LIVE, { now: NOW, send });
      expect(send).not.toHaveBeenCalled();
      expect(updatesTo(f, "status").filter((c) => (c.values as { status: string }).status === "paused")).toEqual([]);
      expect(r.errors.join()).toMatch(/camp-1: connection reset/);
    });

    it("says so when it can't list the campaigns or assignments to work on", async () => {
      const f = jobWorld({ fail: (c) => c.op === "select" && (has(c, "lt", "window_end") || has(c, "is", "training_evaluated_at") || has(c, "is", "completed_at")) });
      const r = await runPhishingJobs(f.client, LIVE, { now: NOW, send: ok() });
      expect(r.errors).toHaveLength(3);
    });

    it("sends no reminder under a rule it couldn't read", async () => {
      const send = ok();
      const f = jobWorld({ rules: [], fail: (c) => c.table === "training_rules" && has(c, "eq", "id") });
      const r = await runPhishingJobs(f.client, LIVE, { now: NOW, send });
      expect([r.reminded, r.escalated]).toEqual([0, 0]);
      expect(r.errors.join()).toMatch(/rule-1/);
    });
  });

  it("looks up a large campaign's people in parts, so no address is too long for the server", async () => {
    const people = Array.from({ length: 250 }, (_, i) => ({ id: `p${i}`, email: `p${i}@acme.example`, first_name: null, last_name: null, department: null, delivery_status: "sent" }));
    const answers = jobAnswers({ open: [] });
    const f = fakeSupabase((c) => {
      if (c.table === "phishing_recipients" && c.op === "select" && has(c, "eq", "delivery_status", "sent") && has(c, "eq", "campaign_id")) return { data: c.filters.some((x) => x[0] === "gt") ? [] : people };
      return answers(c);
    });
    await runPhishingJobs(f.client, LIVE, { now: NOW, send: ok() });
    const sizes = f.calls.flatMap((c) => c.filters.filter((x) => x[0] === "in" && (x[1] === "email" || x[1] === "recipient_email")).map((x) => (x[2] as unknown[]).length));
    expect(Math.max(...sizes)).toBeLessThanOrEqual(100);
    expect(sizes.reduce((a, b) => a + b, 0)).toBeGreaterThanOrEqual(500);
  });
});
