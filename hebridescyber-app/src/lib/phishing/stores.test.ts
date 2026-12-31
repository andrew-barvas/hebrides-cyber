import { describe, expect, it, vi } from "vitest";
import type { SendEmailInput, SendEmailResult } from "../email";
import { authorizationInputProblems, campaignTransition, changeCampaignStatus, createAuthorization, createCampaign, loadCampaignResults, revokeAuthorization, type AuthorizationRow, type CampaignRow } from "./campaignStore";
import { readPhishingConfig } from "./config";
import { signRecipientToken, tokenHash } from "./links";
import { STARTERS } from "./starters";
import { checkTemplate } from "./templateChecks";
import {
  approveTemplate,
  companyNameOf,
  createTemplate,
  customerApprovers,
  engineerCount,
  hostedImageBase,
  retireTemplate,
  sendTemplateTest,
  templatePreviewHtml,
  updateTemplate,
  type TemplateFields,
  type TemplateRow,
} from "./templateStore";
import { fakeSupabase, type FakeCall, type FakeResult } from "./testFixtures";

type Send = (mail: SendEmailInput) => Promise<SendEmailResult>;
const NOW = new Date("2026-12-01T10:00:00Z");
const SECRET = "s".repeat(40);
const OFF = readPhishingConfig({ PHISHING_TOKEN_SECRET: SECRET });
const LIVE = readPhishingConfig({ PHISHING_ENABLED: "true", PHISHING_SIMULATION_DOMAINS: "practice-mail.example", PHISHING_TOKEN_SECRET: SECRET });
const NO_SECRET = readPhishingConfig({});
const ok = () => vi.fn<Send>(async () => ({ ok: true }));

const starter = STARTERS[0];
const FIELDS: TemplateFields = { name: starter.name, subject: starter.subject, senderName: starter.sender_name, senderLocalPart: starter.sender_local_part, bodyHtml: starter.body_html, lessonClues: starter.lesson_clues, difficulty: starter.difficulty, landing: "lesson" };

function templateRow(over: Partial<TemplateRow> = {}): TemplateRow {
  const checked = checkTemplate(
    { name: FIELDS.name, subject: FIELDS.subject, senderName: FIELDS.senderName, senderLocalPart: FIELDS.senderLocalPart, bodyHtml: FIELDS.bodyHtml, lessonClues: FIELDS.lessonClues },
    { hostedImageBase: hostedImageBase(OFF), companyName: null, now: NOW },
  );
  return {
    id: "11111111-1111-4111-8111-111111111111",
    owner: null,
    family_id: "fam-1",
    version: 1,
    name: FIELDS.name,
    subject: FIELDS.subject,
    sender_name: FIELDS.senderName,
    sender_local_part: FIELDS.senderLocalPart,
    body_html: checked.bodyHtml,
    body_text: checked.bodyText,
    lesson_clues: checked.lessonClues,
    difficulty: FIELDS.difficulty,
    landing: "lesson",
    status: "draft",
    check_results: checked.results,
    created_by: "eng-1",
    updated_by: "eng-1",
    approved_by: null,
    approved_at: null,
    sole_approver: false,
    reviewed_by: null,
    reviewed_at: null,
    retired_at: null,
    created_at: NOW.toISOString(),
    updated_at: NOW.toISOString(),
    ...over,
  };
}

const echo = (c: FakeCall): FakeResult => (c.op === "insert" || c.op === "update" ? { data: { ...(c.values as object), id: "new-id" } } : {});

describe("templateStore", () => {
  it("knows where hosted images live and reads the company name", async () => {
    expect(hostedImageBase({ siteUrl: "https://www.example.co.uk" })).toBe("https://www.example.co.uk/phishing-assets/");
    const f = fakeSupabase(() => ({ data: { company_name: "Acme Ltd" } }));
    expect(await companyNameOf(f.client, null)).toBeNull();
    expect(f.calls).toHaveLength(0);
    expect(await companyNameOf(f.client, "owner-1")).toBe("Acme Ltd");
    expect(await companyNameOf(fakeSupabase(() => ({ data: { company_name: "" } })).client, "owner-1")).toBeNull();
  });

  it("refuses an invalid sender before saving anything", async () => {
    const f = fakeSupabase(echo);
    const r = await createTemplate(f.client, { owner: null, fields: { ...FIELDS, senderLocalPart: "-bad-" }, actorId: "eng-1", config: OFF, now: NOW });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(400);
    expect(f.calls.filter((c) => c.op === "insert")).toHaveLength(0);
    const u = await updateTemplate(f.client, templateRow(), { fields: { ...FIELDS, senderLocalPart: "a b" }, actorId: "eng-1", config: OFF, now: NOW });
    expect(u.ok).toBe(false);
  });

  it("creates a checked draft", async () => {
    const f = fakeSupabase(echo);
    const r = await createTemplate(f.client, { owner: "owner-1", fields: FIELDS, actorId: "eng-1", config: OFF, now: NOW });
    expect(r.ok).toBe(true);
    const insert = f.calls.find((c) => c.op === "insert")?.values as Record<string, unknown>;
    expect(insert).toMatchObject({ owner: "owner-1", status: "draft", created_by: "eng-1" });
    expect((insert.check_results as { passed: boolean }).passed).toBe(true);
    expect(String(insert.body_html)).toContain('href="{{link}}"');
    const bad = await createTemplate(fakeSupabase((c) => (c.op === "insert" ? { error: { message: "boom" } } : {})).client, { owner: null, fields: FIELDS, actorId: "eng-1", config: OFF });
    expect(bad).toEqual({ ok: false, status: 500, error: "boom" });
  });

  it("edits a draft in place and clears any approval", async () => {
    const f = fakeSupabase(echo);
    const r = await updateTemplate(f.client, templateRow(), { fields: { ...FIELDS, name: "Renamed" }, actorId: "eng-2", config: OFF, now: NOW });
    expect(r.ok && r.value.newVersion).toBe(false);
    const upd = f.calls.find((c) => c.op === "update");
    expect(upd?.values).toMatchObject({ name: "Renamed", approved_by: null, sole_approver: false, reviewed_by: null });
    expect(upd?.filters).toContainEqual(["eq", "status", "draft"]);

    const gone = await updateTemplate(fakeSupabase(() => ({ data: null })).client, templateRow(), { fields: FIELDS, actorId: "eng-2", config: OFF });
    expect(gone.ok || gone.status).toBe(409);
    const err = await updateTemplate(fakeSupabase((c) => (c.op === "update" ? { error: { message: "x" } } : {})).client, templateRow(), { fields: FIELDS, actorId: "e", config: OFF });
    expect(err.ok || err.status).toBe(500);
  });

  it("saves an edit to an approved template as a new draft version", async () => {
    const f = fakeSupabase((c) => (c.op === "select" && c.columns === "version" ? { data: { version: 3 } } : echo(c)));
    const r = await updateTemplate(f.client, templateRow({ status: "approved", approved_by: "eng-2" }), { fields: FIELDS, actorId: "eng-1", config: OFF, now: NOW });
    expect(r.ok && r.value.newVersion).toBe(true);
    expect(f.calls.find((c) => c.op === "insert")?.values).toMatchObject({ family_id: "fam-1", version: 4, status: "draft" });

    const vErr = await updateTemplate(fakeSupabase((c) => (c.columns === "version" ? { error: { message: "v" } } : {})).client, templateRow({ status: "approved" }), { fields: FIELDS, actorId: "e", config: OFF });
    expect(vErr.ok || vErr.status).toBe(500);
    const iErr = await updateTemplate(fakeSupabase((c) => (c.op === "insert" ? { error: { message: "i" } } : {})).client, templateRow({ status: "retired" }), { fields: FIELDS, actorId: "e", config: OFF });
    expect(iErr.ok || iErr.status).toBe(500);
  });

  it("counts engineers and finds a customer's approvers", async () => {
    expect(await engineerCount(fakeSupabase(() => ({ count: 2 })).client)).toBe(2);
    // No count isn't one engineer: that would let the author approve their own work.
    await expect(engineerCount(fakeSupabase(() => ({})).client)).rejects.toThrow();
    const f = fakeSupabase((c) => (c.table === "teams" ? { data: { id: "team-1" } } : c.table === "team_members" ? { data: [{ user_id: "admin-a" }, { user_id: "owner-1" }] } : {}));
    expect(await customerApprovers(f.client, "owner-1")).toEqual(["owner-1", "admin-a"]);
    expect(await customerApprovers(fakeSupabase().client, "owner-1")).toEqual(["owner-1"]);
  });

  it.each([
    ["users", templateRow({ created_by: "eng-1" }), { userId: "eng-1", isEngineer: true }],
    ["teams", templateRow({ owner: "owner-1", created_by: "owner-1", status: "in_review" }), { userId: "owner-1", isEngineer: false }],
    ["team_members", templateRow({ owner: "owner-1", created_by: "owner-1", status: "in_review" }), { userId: "owner-1", isEngineer: false }],
  ])("never lets an author approve their own template because %s couldn't be read", async (table, template, approver) => {
    const f = fakeSupabase((c) => (c.table === table ? { error: { message: "timeout" } } : c.table === "teams" ? { data: { id: "t1" } } : c.op === "update" ? { data: templateRow({ status: "approved" }) } : {}));
    await expect(approveTemplate(f.client, template, approver, NOW)).rejects.toThrow(/timeout/);
    expect(f.calls.some((c) => c.op === "update")).toBe(false);
  });

  it("approves a library template by a second engineer, and refuses while checks fail", async () => {
    const f = fakeSupabase((c) => (c.table === "users" ? { count: 2 } : echo(c)));
    const r = await approveTemplate(f.client, templateRow(), { userId: "eng-2", isEngineer: true }, NOW);
    expect(r.ok).toBe(true);
    expect(f.calls.find((c) => c.op === "update")?.values).toMatchObject({ status: "approved", approved_by: "eng-2", sole_approver: false });

    const failing = templateRow({ check_results: { ...templateRow().check_results, passed: false, blocking: ["x"] } as TemplateRow["check_results"] });
    const no = await approveTemplate(fakeSupabase((c) => (c.table === "users" ? { count: 2 } : {})).client, failing, { userId: "eng-2", isEngineer: true });
    expect(no.ok || no.status).toBe(409);

    const raced = await approveTemplate(fakeSupabase((c) => (c.table === "users" ? { count: 2 } : { data: null })).client, templateRow(), { userId: "eng-2", isEngineer: true });
    expect(raced.ok || raced.status).toBe(409);
    const dbErr = await approveTemplate(fakeSupabase((c) => (c.table === "users" ? { count: 2 } : c.op === "update" ? { error: { message: "e" } } : {})).client, templateRow(), { userId: "eng-2", isEngineer: true });
    expect(dbErr.ok || dbErr.status).toBe(500);
  });

  it("records an engineer's review of a customer's template", async () => {
    const f = fakeSupabase((c) => (c.table === "users" ? { count: 2 } : echo(c)));
    const r = await approveTemplate(f.client, templateRow({ owner: "owner-1", created_by: "owner-1", status: "in_review" }), { userId: "eng-2", isEngineer: true }, NOW);
    expect(r.ok).toBe(true);
    expect(f.calls.find((c) => c.op === "update")?.values).toMatchObject({ status: "approved", reviewed_by: "eng-2" });
  });

  it("retires a template once", async () => {
    const f = fakeSupabase(echo);
    expect((await retireTemplate(f.client, templateRow({ status: "approved" }), "eng-1", NOW)).ok).toBe(true);
    expect(f.calls[0].values).toMatchObject({ status: "retired", retired_at: NOW.toISOString() });
    const again = await retireTemplate(f.client, templateRow({ status: "retired" }), "eng-1");
    expect(again.ok || again.status).toBe(409);
    const err = await retireTemplate(fakeSupabase(() => ({ error: { message: "e" } })).client, templateRow(), "eng-1");
    expect(err.ok || err.status).toBe(500);
  });

  it("sends a test only to the signed-in author", async () => {
    const send = ok();
    const r = await sendTemplateTest(templateRow(), { callerEmail: "Me@Example.com", config: OFF, companyName: "Acme", now: NOW, send });
    expect(r).toEqual({ ok: true, value: { to: "me@example.com" } });
    const mail = send.mock.calls[0][0] as unknown as { to: string; subject: string; html: string; from?: string };
    expect(mail.to).toBe("me@example.com");
    expect(mail.subject).toMatch(/^\[Test preview\]/);
    expect(mail.html).toContain("/lesson/t.");
    expect(mail.from).toBeUndefined();

    expect(await sendTemplateTest(templateRow(), { callerEmail: null, config: OFF, companyName: null, send })).toMatchObject({ ok: false, status: 400 });
    expect(await sendTemplateTest(templateRow(), { callerEmail: "me@example.com", config: NO_SECRET, companyName: null, send })).toMatchObject({ ok: false, status: 503 });
    const failing = vi.fn<Send>(async () => ({ ok: false, error: "provider down" }));
    expect(await sendTemplateTest(templateRow(), { callerEmail: "me@example.com", config: OFF, companyName: null, send: failing })).toMatchObject({ ok: false, status: 502 });
  });

  it("previews with sample details and a dead link", () => {
    const html = templatePreviewHtml({ body_html: '<p>Hi {{first_name}} {{ last_name }} of {{department}} at {{company_name}} on {{date}}</p><a href="{{link}}">x</a>' }, "A<b>", NOW);
    expect(html).toContain("Hi Alex Sample of Operations at Ab on 1 December 2026");
    expect(html).toContain('href="#lesson-link"');
    expect(templatePreviewHtml({ body_html: "{{company_name}}" }, null)).toBe("your organisation");
  });
});

// ── campaignStore ──

const AUTH: AuthorizationRow = {
  id: "22222222-2222-4222-8222-222222222222",
  owner: "owner-1",
  authorised_by_name: "Pat Director",
  authorised_by_email: "pat@acme.example",
  domains: ["acme.example"],
  scope: "listed",
  window_start: "2026-11-01T00:00:00Z",
  window_end: "2026-12-31T00:00:00Z",
  signed_at: "2026-10-30T00:00:00Z",
  expires_at: "2027-01-31T00:00:00Z",
  revoked_at: null,
  revoked_reason: null,
  notes: null,
  recorded_by: "eng-1",
  created_at: "2026-10-30T00:00:00Z",
};

const CAMPAIGN: CampaignRow = {
  id: "33333333-3333-4333-8333-333333333333",
  owner: "owner-1",
  authorization_id: AUTH.id,
  template_id: "11111111-1111-4111-8111-111111111111",
  template_version: 1,
  name: "December",
  difficulty: "medium",
  window_start: "2026-12-01T09:00:00Z",
  window_end: "2026-12-05T17:00:00Z",
  status: "draft",
  summary: null,
  training_evaluated_at: null,
  created_by: "eng-1",
  created_at: NOW.toISOString(),
  updated_at: NOW.toISOString(),
  completed_at: null,
};

const authInput = (over: Record<string, unknown> = {}) => ({
  authorisedByName: "Pat Director",
  authorisedByEmail: "pat@acme.example",
  domains: ["Acme.Example", "acme.example"],
  scope: "listed" as const,
  windowStart: new Date("2026-11-01T00:00:00Z"),
  windowEnd: new Date("2026-12-31T00:00:00Z"),
  signedAt: new Date("2026-10-30T00:00:00Z"),
  expiresAt: new Date("2027-01-31T00:00:00Z"),
  notes: null,
  ...over,
});

describe("campaignStore", () => {
  it("checks an authorisation as recorded", () => {
    expect(authorizationInputProblems(authInput())).toEqual([]);
    const bad = authorizationInputProblems(
      authInput({ authorisedByName: " ", authorisedByEmail: "nope", domains: ["hebridescyber.co.uk", "not a domain"], windowEnd: new Date("2026-10-01T00:00:00Z"), expiresAt: new Date("2028-01-01T00:00:00Z") }),
    );
    expect(bad.join(" ")).toMatch(/Name the person/);
    expect(bad.join(" ")).toMatch(/email address isn't valid/);
    expect(bad.join(" ")).toMatch(/isn't a valid domain/);
    expect(bad.join(" ")).toMatch(/Our own domains/);
    expect(bad.join(" ")).toMatch(/end after it starts/);
    expect(bad.join(" ")).toMatch(/at most a year/);
    expect(authorizationInputProblems(authInput({ domains: [] }))[0]).toMatch(/at least one/);
    expect(authorizationInputProblems(authInput({ expiresAt: new Date("2026-10-01T00:00:00Z") })).join(" ")).toMatch(/expire after it was signed/);
    expect(authorizationInputProblems(authInput({ windowStart: new Date("2026-10-01T00:00:00Z") })).join(" ")).toMatch(/can't start before/);
    expect(authorizationInputProblems(authInput({ expiresAt: new Date("2026-12-01T00:00:00Z") })).join(" ")).toMatch(/before the authorisation expires/);
  });

  it("records an authorisation with normalised, deduplicated domains", async () => {
    const f = fakeSupabase(echo);
    expect((await createAuthorization(f.client, "owner-1", authInput(), "eng-1")).ok).toBe(true);
    expect(f.calls[0].values).toMatchObject({ owner: "owner-1", domains: ["acme.example"], recorded_by: "eng-1" });
    expect(await createAuthorization(f.client, "owner-1", authInput({ domains: [] }), "eng-1")).toMatchObject({ ok: false, status: 400 });
    expect(await createAuthorization(fakeSupabase(() => ({ error: { message: "e" } })).client, "owner-1", authInput(), "eng-1")).toMatchObject({ ok: false, status: 500 });
  });

  it("revokes an authorisation and cancels unfinished campaigns under it", async () => {
    const f = fakeSupabase(echo);
    expect((await revokeAuthorization(f.client, AUTH, "  Customer asked  ", NOW)).ok).toBe(true);
    expect(f.calls[0].values).toMatchObject({ revoked_at: NOW.toISOString(), revoked_reason: "Customer asked" });
    expect(f.calls[1]).toMatchObject({ table: "phishing_campaigns", op: "update", values: { status: "cancelled" } });
    expect(f.calls[1].filters).toContainEqual(["eq", "authorization_id", AUTH.id]);
    expect(await revokeAuthorization(f.client, { ...AUTH, revoked_at: NOW.toISOString() }, "x")).toMatchObject({ ok: false, status: 409 });
    expect(await revokeAuthorization(fakeSupabase(() => ({ error: { message: "e" } })).client, AUTH, "x")).toMatchObject({ ok: false, status: 500 });
  });

  it("moves a campaign only along allowed transitions", () => {
    expect(campaignTransition("draft", "schedule", false)).toMatchObject({ ok: false });
    expect(campaignTransition("draft", "schedule", true)).toEqual({ ok: true, status: "scheduled" });
    expect(campaignTransition("paused", "schedule", true)).toMatchObject({ ok: false });
    expect(campaignTransition("sending", "pause", false)).toEqual({ ok: true, status: "paused" });
    expect(campaignTransition("draft", "pause", true)).toMatchObject({ ok: false });
    expect(campaignTransition("paused", "resume", true)).toEqual({ ok: true, status: "scheduled" });
    expect(campaignTransition("paused", "resume", false)).toMatchObject({ ok: false });
    expect(campaignTransition("draft", "resume", true)).toMatchObject({ ok: false });
    expect(campaignTransition("paused", "cancel", false)).toEqual({ ok: true, status: "cancelled" });
    expect(campaignTransition("done", "cancel", false)).toMatchObject({ ok: false });
  });

  it("schedules only with live sending on and a current authorisation", async () => {
    expect(await changeCampaignStatus(fakeSupabase(echo).client, CAMPAIGN, "schedule", OFF, NOW)).toMatchObject({ ok: false, status: 409 });
    const f = fakeSupabase((c) => (c.table === "phishing_authorizations" ? { data: AUTH } : echo(c)));
    const r = await changeCampaignStatus(f.client, CAMPAIGN, "schedule", LIVE, NOW);
    expect(r.ok).toBe(true);
    expect(f.calls.at(-1)?.filters).toContainEqual(["eq", "status", "draft"]);
    const revoked = fakeSupabase((c) => (c.table === "phishing_authorizations" ? { data: { ...AUTH, revoked_at: NOW.toISOString() } } : echo(c)));
    expect(await changeCampaignStatus(revoked.client, CAMPAIGN, "schedule", LIVE, NOW)).toMatchObject({ ok: false, status: 409 });
    expect(await changeCampaignStatus(fakeSupabase(() => ({ data: null })).client, { ...CAMPAIGN, status: "sending" }, "pause", OFF)).toMatchObject({ ok: false, status: 409 });
    expect(await changeCampaignStatus(fakeSupabase(() => ({ error: { message: "e" } })).client, { ...CAMPAIGN, status: "sending" }, "pause", OFF)).toMatchObject({ ok: false, status: 500 });
    expect((await changeCampaignStatus(fakeSupabase(echo).client, CAMPAIGN, "cancel", OFF)).ok).toBe(true);
  });

  const campaignInput = (over: Record<string, unknown> = {}) => ({
    owner: "owner-1",
    authorizationId: AUTH.id,
    templateId: CAMPAIGN.template_id,
    name: " December ",
    windowStart: new Date("2026-12-01T09:00:00Z"),
    windowEnd: new Date("2026-12-05T17:00:00Z"),
    recipientsText: "email,first,last,dept\nann@acme.example,Ann,Lee,Sales\nbob@elsewhere.example,Bob\n",
    actorId: "eng-1",
    ...over,
  });
  const world = (over: { auth?: unknown; template?: unknown; recipientsError?: boolean } = {}) =>
    fakeSupabase((c) => {
      if (c.table === "phishing_authorizations") return { data: over.auth === undefined ? AUTH : over.auth };
      if (c.table === "phishing_templates") return { data: over.template === undefined ? { id: CAMPAIGN.template_id, owner: null, version: 2, status: "approved", difficulty: "hard" } : over.template };
      if (c.table === "phishing_campaigns" && c.op === "insert") return { data: { ...CAMPAIGN, ...(c.values as object) } };
      if (c.table === "phishing_recipients" && over.recipientsError) return { error: { message: "rec" } };
      return {};
    });

  it("builds a draft campaign for covered staff only", async () => {
    const f = world();
    const r = await createCampaign(f.client, campaignInput(), OFF);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.recipients).toBe(1);
    expect(r.value.rejected).toHaveLength(1);
    expect(f.calls.find((c) => c.table === "phishing_campaigns")?.values).toMatchObject({ name: "December", template_version: 2, difficulty: "hard", status: "draft" });
    const rows = f.calls.find((c) => c.table === "phishing_recipients")?.values as Array<Record<string, string>>;
    expect(rows[0]).toMatchObject({ email: "ann@acme.example", first_name: "Ann", department: "Sales" });
    expect(rows[0].token_hash).toBe(tokenHash(signRecipientToken(SECRET, rows[0].id)));
    const at = new Date(rows[0].send_after).getTime();
    expect(at).toBeGreaterThanOrEqual(new Date("2026-12-01T09:00:00Z").getTime());
    expect(at).toBeLessThan(new Date("2026-12-05T17:00:00Z").getTime());
  });

  it("refuses a campaign it can't send safely", async () => {
    expect(await createCampaign(world().client, campaignInput(), NO_SECRET)).toMatchObject({ ok: false, status: 503 });
    expect(await createCampaign(world({ auth: null }).client, campaignInput(), OFF)).toMatchObject({ ok: false, status: 404 });
    expect(await createCampaign(world({ auth: { ...AUTH, owner: "someone-else" } }).client, campaignInput(), OFF)).toMatchObject({ ok: false, status: 404 });
    expect(await createCampaign(world().client, campaignInput({ windowEnd: new Date("2027-03-01T00:00:00Z") }), OFF)).toMatchObject({ ok: false, status: 400 });
    expect(await createCampaign(world({ template: null }).client, campaignInput(), OFF)).toMatchObject({ ok: false, status: 404 });
    expect(await createCampaign(world({ template: { id: "t", owner: "someone-else", version: 1, status: "approved", difficulty: "easy" } }).client, campaignInput(), OFF)).toMatchObject({ ok: false, status: 404 });
    expect(await createCampaign(world({ template: { id: "t", owner: null, version: 1, status: "draft", difficulty: "easy" } }).client, campaignInput(), OFF)).toMatchObject({ ok: false, status: 409 });
    expect(await createCampaign(world().client, campaignInput({ recipientsText: "bob@elsewhere.example" }), OFF)).toMatchObject({ ok: false, status: 400 });
    const aErr = fakeSupabase(() => ({ error: { message: "a" } }));
    expect(await createCampaign(aErr.client, campaignInput(), OFF)).toMatchObject({ ok: false, status: 500 });
  });

  it("removes the campaign when its recipients can't be saved", async () => {
    const f = world({ recipientsError: true });
    expect(await createCampaign(f.client, campaignInput(), OFF)).toMatchObject({ ok: false, status: 500 });
    expect(f.calls.at(-1)).toMatchObject({ table: "phishing_campaigns", op: "delete" });
  });

  it("loads results with people, trend and the stored summary after retention", async () => {
    const prevSummary = { reportRate: 10, clickRate: 30 };
    const f = fakeSupabase((c) => {
      if (c.table === "phishing_recipients")
        return {
          data: [
            { id: "r2", email: "zed@acme.example", first_name: null, last_name: null, department: null, delivery_status: "sent", sent_at: NOW.toISOString() },
            { id: "r1", email: "ann@acme.example", first_name: "Ann", last_name: "Lee", department: "Sales", delivery_status: "sent", sent_at: NOW.toISOString() },
          ],
        };
      if (c.table === "phishing_events") return { data: [{ id: "ev1", recipient_id: "r1", type: "reported" }, { id: "ev2", recipient_id: "r1", type: "clicked" }] };
      if (c.table === "phishing_campaigns") return { data: [{ id: "prev", name: "November", summary: prevSummary }] };
      return {};
    });
    const r = await loadCampaignResults(f.client, CAMPAIGN, { includePeople: true });
    expect(r.people.map((p) => p.email)).toEqual(["ann@acme.example", "zed@acme.example"]);
    expect(r.people[0]).toMatchObject({ name: "Ann Lee", events: ["reported", "clicked"] });
    expect(r.people[1]).toMatchObject({ name: null, events: [] });
    expect(r.summary.reportRate).toBe(50);
    expect(r.previous).toEqual({ id: "prev", name: "November", summary: prevSummary });
    expect(r.trend.reportRate).toBe(40);

    const stored = { ...r.summary, reportRate: 77 };
    const retained = await loadCampaignResults(fakeSupabase(() => ({ data: [] })).client, { ...CAMPAIGN, summary: stored }, { includePeople: false });
    expect(retained.summary.reportRate).toBe(77);
    expect(retained.previous).toBeNull();
    expect(retained.people).toEqual([]);
    await expect(loadCampaignResults(fakeSupabase((c) => (c.table === "phishing_campaigns" ? { error: { message: "prev" } } : { data: [] })).client, CAMPAIGN, { includePeople: false })).rejects.toMatchObject({ message: "prev" });
    await expect(loadCampaignResults(fakeSupabase((c) => (c.table === "phishing_events" ? { error: { message: "ev" } } : {})).client, CAMPAIGN, { includePeople: false })).rejects.toMatchObject({ message: "ev" });
    await expect(loadCampaignResults(fakeSupabase((c) => (c.table === "phishing_recipients" ? { error: { message: "rc" } } : {})).client, CAMPAIGN, { includePeople: false })).rejects.toMatchObject({ message: "rc" });
  });
});
