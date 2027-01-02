// @vitest-environment node
// Testers assigned to one engagement (migration 172): what they may do there, and
// that everything else stays shut. The real access checks run, against an
// in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { fakeBucket, jpegDataUrl } from "@/__tests__/helpers/screenshots";

const h = vi.hoisted(() => {
  const now: { db: null | { from: (t: string) => unknown; rpc: (n: string, a: Record<string, unknown>) => unknown }; files: null | { storage: unknown } } = { db: null, files: null };
  const read = (token: string) => JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString()) as { sub: string };
  const client = {
    from: (t: string) => now.db!.from(t),
    rpc: (n: string, a: Record<string, unknown>) => now.db!.rpc(n, a),
    get storage() { return now.files!.storage; },
    auth: { getUser: async (token: string) => { const { sub } = read(token); return { data: { user: { id: sub, email: `${sub}@example.test` } }, error: null }; } },
  };
  return { now, client, notifyTeam: vi.fn() };
});
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: h.client, getSupabaseAdmin: () => h.client }));
vi.mock("@/lib/engagementNotify", async (o) => ({ ...(await o<object>()), notifyTeam: h.notifyTeam, notifyCustomer: vi.fn(), notifyOwner: vi.fn() }));
vi.mock("@/lib/engagementAlerts", async (o) => ({ ...(await o<object>()), alertCustomer: vi.fn() }));

import { TESTER_MAY } from "@/lib/engagementStaff";

const id = (n: number, c = "e") => `${c}${String(n).padStart(7, "0")}-0000-4000-8000-000000000001`;
const MINE = id(1);
const OTHER = id(2);
const DRAFT = id(1, "f");
const CONFIRMED = id(2, "f");
const THEIRS = id(3, "f");
const TESTER = id(1, "b");
const ADMIN = id(1, "a");
const OWNER = id(1, "c");
const soon = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
let db: ReturnType<typeof fakeDb>;

const engagement = (eid: string, more: object = {}) => ({ id: eid, owner: OWNER, reference: `ENG-${eid.slice(7, 8)}`, customer_name: "Example Ltd", state: "in_window", scan_profile: "exposure", window_start: soon(-1), window_end: soon(5), expires_at: soon(9), closed_at: null, aborted_at: null, contract_signed_by_name: "Cara Signer", roe_document_ref: "SECRET-REF", evidence_retention_days: 365, ...more });
const finding = (fid: string, eid: string, status: string) => ({ id: fid, engagement_id: eid, owner: OWNER, host: "a.example", check_id: "manual:1", severity: "high", title: "T", evidence: "Seen", status, updated_at: "v1", source: "manual" });

/** Who has been recorded as changing the report. */
const noted: unknown[] = [];

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.notifyTeam.mockReset();
  db = fakeDb(
    {
      users: [{ id: TESTER, email: "tess@example.test", is_admin: false }, { id: ADMIN, email: "ada@example.test", is_admin: true }, { id: OWNER, email: "cara@customer.test", is_admin: false }],
      engagements: [engagement(MINE), engagement(OTHER)],
      engagement_scope_hosts: [MINE, OTHER].map((e) => ({ id: `scope-${e}`, engagement_id: e, host: "a.example", included: true, removed_at: null })),
      engagement_contacts: [{ id: "k1", engagement_id: MINE, kind: "authoriser", name: "Cara Signer" }, { id: "k2", engagement_id: MINE, kind: "emergency", name: "Night Desk", phone: "01851 000000" }],
      engagement_testing_windows: [],
      engagement_findings: [finding(DRAFT, MINE, "draft"), finding(CONFIRMED, MINE, "confirmed"), finding(THEIRS, OTHER, "draft")],
      engagement_activity: [
        { id: id(1, "d"), engagement_id: MINE, host: "a.example", description: "Mine", started_at: soon(-1), shared_at: null, created_by: TESTER },
        { id: id(2, "d"), engagement_id: MINE, host: "a.example", description: "Not mine", started_at: soon(-1), shared_at: null, created_by: ADMIN },
        { id: id(3, "d"), engagement_id: MINE, host: "a.example", description: "Shared", started_at: soon(-1), shared_at: soon(0), created_by: TESTER },
      ],
      engagement_tester_access: [{ id: id(1, "9"), engagement_id: MINE, owner: OWNER, tester_id: TESTER, may_open_secrets: false, ends_at: soon(4), assigned_at: soon(-1), removed_at: null }],
      engagement_screenshots: [],
      engagement_leftovers: [{ id: id(1, "6"), engagement_id: MINE, owner: OWNER, host: "a.example", kind: "account", what: "test-1", how_to_remove: "", status: "there" }],
      engagement_secrets: [],
      engagement_reports: [],
      finding_library: [{ id: id(1, "7"), title: "Old TLS", severity: "low" }],
      teams: [],
      team_members: [],
      audit_logs: [],
    },
    { engagement_screenshots: { deleted_at: null }, engagement_findings: { status: "draft" } },
  );
  db.functions.has_two_step = () => true;
  db.functions.abort_engagement = () => ({ outcome: "aborted", from: "in_window", revoked_hosts: [], simulations_withdrawn: 0 });
  db.functions.note_coverage_editor = (a) => void noted.push(a.p_by);
  noted.length = 0;
  h.now.db = db;
  h.now.files = fakeBucket();
});

const routes = (import.meta as unknown as { glob: (p: string) => Record<string, () => Promise<{ default: NextApiHandler }>> }).glob("../../pages/api/**/*.ts");
const token = (uid: string, aal = "aal2") => `h.${Buffer.from(JSON.stringify({ sub: uid, aal })).toString("base64url")}.s`;
async function call(who: string, method: string, route: string, body?: object, query: Record<string, string> = {}, bearer = token(who)) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: method as "GET", query, body: body as Record<string, unknown>, headers: { authorization: `Bearer ${bearer}` } });
  await (await routes[`../../pages/api/${route}.ts`]()).default(req, res);
  const raw = String(res._getData());
  return { status: res._getStatusCode(), raw, json: raw.startsWith("{") ? JSON.parse(raw) : {} };
}
const PROGRESS = "admin/engagement-progress";
const SHOTS = "admin/engagement-screenshots";
const HANDLING = "admin/engagement-handling";
const LEFT = "admin/engagement-leftovers";
const post = (route: string, body: object, engagementId = MINE) => call(TESTER, "POST", route, { engagementId, ...body });
const row = (fid: string) => db.tables.engagement_findings.find((f) => f.id === fid)!;
const live = () => db.tables.engagement_tester_access[0];
const ADD = { action: "add_finding", finding: { host: "a.example", title: "Weak lock-out", severity: "high" } };
const reads = (engagementId = MINE) => call(TESTER, "GET", PROGRESS, undefined, { engagementId });

it("lets a tester record what they added and clear it, on their own engagement only", async () => {
  const added = { action: "add", host: "a.example", kind: "file", what: "test.txt" };
  expect((await post(LEFT, added)).status).toBe(201);
  expect((await post(LEFT, { action: "removed", id: id(1, "6") })).status).toBe(200);
  expect(db.tables.engagement_leftovers.map((l) => l.status)).toContain("removed");
  expect((await post(LEFT, added, OTHER)).status).toBe(403);
  live().removed_at = soon(0);
  expect((await post(LEFT, added)).status).toBe(403);
}, 60_000);

describe("everything not listed is refused", () => {
  const names = Object.keys(routes).map((f) => f.replace("../../pages/api/", "").replace(/\.ts$/, ""));
  const shut = names.filter((n) => n.startsWith("admin/") || n.startsWith("engagements/"));
  const OPEN = new Set([...Object.keys(TESTER_MAY).map((r) => `admin/${r}`), "admin/finding-library", "engagements/[id]/abort", "engagements/[id]/pause"]);

  it("finds the routes", () => {
    expect(shut.length).toBeGreaterThan(55);
    for (const r of OPEN) expect(shut).toContain(r);
  });

  it.each(shut.filter((r) => !OPEN.has(r)))("%s", async (route) => {
    const before = JSON.stringify({ ...db.tables, audit_logs: [] });
    for (const method of ["GET", "POST", "PUT", "PATCH", "DELETE"]) {
      const { status, raw } = await call(TESTER, method, route, { engagementId: MINE, action: "read" }, { id: MINE, engagementId: MINE });
      // Their own engagements, of which they have none, as for any other account.
      if (route === "engagements/index" && method === "GET") expect(JSON.parse(raw).engagements).toEqual([]);
      else if (route === "engagements/fix-progress" && method === "GET") expect(JSON.parse(raw)).toMatchObject({ total: 0, tests: 0 });
      else expect([401, 403, 404, 405], `${method} ${status} ${raw.slice(0, 200)}`).toContain(status);
    }
    expect(JSON.stringify({ ...db.tables, audit_logs: [] })).toBe(before);
  }, 60_000);

  it.each([
    [PROGRESS, "coverage_lists", { lists: ["web"] }],
    [PROGRESS, "share_activity", { activityIds: [id(1, "d")] }],
    [PROGRESS, "made_up", {}],
    [HANDLING, "erase", { secretId: id(1, "8") }],
    [HANDLING, "retention", { days: 30 }],
    [SHOTS, "made_up", {}],
    [LEFT, "ask_customer", { id: id(1, "6"), howToRemove: "Delete it" }],
    [LEFT, "still_there", { id: id(1, "6") }],
    [LEFT, "delete", { id: id(1, "6") }],
  ])("%s %s", async (route, action, body) => {
    expect((await post(route, { action, ...body })).status).toBe(403);
  });

  it("saving to or deleting from the library", async () => {
    expect((await call(TESTER, "GET", "admin/finding-library")).json).toMatchObject({ entries: [{ title: "Old TLS" }], ready: expect.arrayContaining([expect.objectContaining({ area: "ATHN" })]) });
    expect((await call(TESTER, "POST", "admin/finding-library", { action: "delete", id: id(1, "7") })).status).toBe(403);
    live().removed_at = soon(0);
    expect((await call(TESTER, "GET", "admin/finding-library")).status).toBe(403);
  });
});

describe("what Threat Watch knows", () => {
  const leads = (engagementId = MINE) => call(TESTER, "GET", "admin/engagement-threats", undefined, { engagementId });
  beforeEach(() => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    Object.assign(db.tables, { threat_assets: [], threat_exposures: [] });
  });

  it("is for their own engagement, and the reading goes on the record", async () => {
    expect(await leads()).toMatchObject({ status: 200, json: { leads: [] } });
    expect(db.tables.audit_logs).toHaveLength(1);
    expect((await leads(OTHER)).status).toBe(403);
    live().removed_at = soon(0);
    expect((await leads()).status).toBe(403);
  });

  it("isn't an empty list when it can't be read, and never the database's own words", async () => {
    db.failing.threat_assets = { message: "secret detail" };
    const got = await leads();
    expect(got.status).toBe(500);
    expect(got.raw).not.toContain("secret detail");
  });

  it("is closed while Threat Watch is off", async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "false");
    expect((await leads()).status).toBe(503);
  });
});

describe("whose engagement, and for how long", () => {
  it("opens only the one they are on, and answers another as if it didn't exist", async () => {
    expect((await reads()).status).toBe(200);
    const [other, none] = [await reads(OTHER), await reads(id(9))];
    expect(other).toEqual(none);
    expect(other.status).toBe(403);
    expect((await post(PROGRESS, ADD, OTHER)).status).toBe(403);
    expect((await call(TESTER, "GET", "testing/[id]", undefined, { id: OTHER })).status).toBe(404);
    expect((await call(TESTER, "GET", "testing/[id]", undefined, { id: id(9) })).status).toBe(404);
  });

  it("refuses a record from another engagement, whatever the request says", async () => {
    expect((await post(PROGRESS, { action: "edit_finding", findingId: THEIRS, changes: { title: "Changed" } })).status).toBe(409);
    expect((await post(SHOTS, { action: "add", findingId: THEIRS, caption: "C", covered: true, dataUrl: jpegDataUrl() })).status).toBe(404);
    expect(row(THEIRS).title).toBe("T");
  });

  it.each<[string, () => void]>([
    ["taken off", () => { live().removed_at = soon(-0.01); }],
    ["past their date", () => { live().ends_at = soon(-0.01); }],
    ["closed", () => { db.tables.engagements[0].state = "closed"; }],
    ["stopped", () => { db.tables.engagements[0].state = "aborted"; }],
    ["expired", () => { db.tables.engagements[0].expires_at = soon(-0.01); }],
    ["unreadable", () => { db.failing.engagement_tester_access = { message: "down" }; }],
    ["engagement unreadable", () => { db.failing.engagements = { message: "down" }; }],
    ["not migrated yet", () => { db.failing.engagement_tester_access = { code: "42P01", message: "missing" }; }],
  ])("stops at once when %s", async (_why, end) => {
    expect((await reads()).status).toBe(200);
    end();
    expect((await reads()).status).toBe(403);
    expect((await post(PROGRESS, ADD)).status).toBe(403);
    expect((await call(TESTER, "GET", "testing/[id]", undefined, { id: MINE })).status).not.toBe(200);
  });

  it("needs two-step sign-in to have been used", async () => {
    const weak = token(TESTER, "aal1");
    expect((await call(TESTER, "GET", PROGRESS, undefined, { engagementId: MINE }, weak)).status).toBe(403);
    expect((await call(TESTER, "GET", "testing/index", undefined, {}, weak)).status).toBe(401);
  });
});

describe("findings", () => {
  it("adds and edits drafts, under their own id", async () => {
    const { status, json } = await post(PROGRESS, ADD);
    expect(status).toBe(201);
    expect(row(json.id)).toMatchObject({ created_by: TESTER, engagement_id: MINE });
    expect((await post(PROGRESS, { action: "edit_finding", findingId: DRAFT, changes: { title: "Better" } })).status).toBe(200);
    expect(row(DRAFT).title).toBe("Better");
  });

  it("can't confirm, withdraw or change a confirmed one", async () => {
    for (const status of ["confirmed", "withdrawn", "draft"]) expect((await post(PROGRESS, { action: "edit_finding", findingId: DRAFT, status, withdrawnReason: "R" })).status).toBe(403);
    expect((await post(PROGRESS, { action: "edit_finding", findingId: CONFIRMED, changes: { title: "Changed" } })).status).toBe(409);
    expect(row(CONFIRMED).title).toBe("T");
    expect(row(DRAFT).status).toBe("draft");
  });

  it("confirms only the copy the admin was looking at", async () => {
    const confirm = (seen: string) => call(ADMIN, "POST", PROGRESS, { engagementId: MINE, action: "edit_finding", findingId: DRAFT, status: "confirmed", seen });
    await post(PROGRESS, { action: "edit_finding", findingId: DRAFT, changes: { title: "Slipped in" } });
    expect((await confirm("v1")).status).toBe(409);
    expect(row(DRAFT).status).toBe("draft");
    expect((await confirm(String(row(DRAFT).updated_at))).status).toBe(200);
  });
});

describe("when the database fails", () => {
  const down = { message: 'relation "secret_table" broke', code: "XX000" };
  it.each([
    ["engagement_findings", () => reads()],
    ["engagement_findings", () => post(PROGRESS, ADD)],
    ["engagement_activity", () => post(PROGRESS, { action: "add_activity", entry: { host: "a.example", description: "D", startedAt: soon(-0.1) } })],
    ["engagement_secrets", () => call(TESTER, "GET", HANDLING, undefined, { engagementId: MINE })],
    ["engagement_secrets", () => post(HANDLING, { action: "add", host: "a.example", label: "L", secret: "not-a-real-secret" })],
    ["engagement_findings", () => post(SHOTS, { action: "add", findingId: DRAFT, caption: "C", covered: true, dataUrl: jpegDataUrl() })],
    ["finding_library", () => call(TESTER, "GET", "admin/finding-library")],
  ])("a tester isn't told its own words (%s)", async (table, ask) => {
    db.failing[table] = down;
    const { status, raw } = await ask();
    expect(status).toBe(500);
    expect(raw).not.toContain("secret_table");
  });

  it("an admin still is", async () => {
    db.failing.engagement_findings = down;
    expect((await call(ADMIN, "GET", PROGRESS, undefined, { engagementId: MINE })).raw).toContain("secret_table");
  });
});

describe("screenshots", () => {
  const shot = (findingId: string) => post(SHOTS, { action: "add", findingId, caption: "C", covered: true, dataUrl: jpegDataUrl() });

  it("go on a draft, which then has to be looked at again, and not on a confirmed finding", async () => {
    const { status, json } = await shot(DRAFT);
    expect(status).toBe(201);
    expect(row(DRAFT).updated_at).not.toBe("v1");
    expect((await shot(CONFIRMED)).status).toBe(403);
    row(DRAFT).status = "confirmed";
    expect((await post(SHOTS, { action: "remove", screenshotId: json.id })).status).toBe(403);
    row(DRAFT).status = "draft";
    expect((await post(SHOTS, { action: "remove", screenshotId: json.id })).status).toBe(200);
    expect(noted).toEqual([TESTER]);
  });

  it("are taken back when an admin confirms the finding while one is being stored", async () => {
    const from = db.from;
    db.from = (t) => {
      const q = from(t);
      if (t !== "engagement_screenshots") return q;
      const insert = q.insert as (p: unknown) => unknown;
      return { ...q, insert: (p: unknown) => { row(DRAFT).status = "confirmed"; return insert(p); } };
    };
    expect((await shot(DRAFT)).status).toBe(409);
    expect(db.tables.engagement_screenshots).toEqual([]);
  });
});

it("deletes only their own log entries that aren't shared", async () => {
  expect((await reads()).json.activity.map((a: { mine: boolean }) => a.mine).sort()).toEqual([false, true, true]);
  const remove = (n: number) => post(PROGRESS, { action: "delete_activity", activityId: id(n, "d") });
  expect((await remove(2)).status).toBe(409);
  expect((await remove(3)).status).toBe(409);
  expect((await remove(1)).status).toBe(200);
  expect(db.tables.engagement_activity).toHaveLength(2);
});

describe("passwords", () => {
  const add = () => post(HANDLING, { action: "add", host: "a.example", label: "Back office", secret: "not-a-real-secret" });
  const open = async (secretId: string) => (await post(HANDLING, { action: "open", secretId })).status;

  it("can be added, but opened only when allowed and while testing is open", async () => {
    const { status, json } = await add();
    expect(status).toBe(201);
    expect(await open(json.id)).toBe(403);
    live().may_open_secrets = true;
    expect(await open(json.id)).toBe(200);
    db.tables.engagements[0].state = "reported";
    expect(await open(json.id)).toBe(403);
    Object.assign(db.tables.engagements[0], { state: "in_window", window_end: soon(-0.01) });
    expect(await open(json.id)).toBe(403);
    const opened = db.tables.audit_logs.filter((a) => a.action === "engagement_secret.opened");
    expect(opened).toMatchObject([{ actor: TESTER }]);
  });

  it("stay shut when the opening can't be recorded first", async () => {
    live().may_open_secrets = true;
    const { json } = await add();
    db.failing.audit_logs = { message: "log detail" };
    const { status, raw } = await post(HANDLING, { action: "open", secretId: json.id });
    expect(status).toBe(500);
    expect(raw).not.toMatch(/not-a-real-secret|log detail/);
  });

  it("stay shut outside the agreed testing times, or when those can't be read", async () => {
    live().may_open_secrets = true;
    const { json } = await add();
    const times = (from: number, to: number) => { db.tables.engagement_testing_windows = [{ id: "w1", engagement_id: MINE, starts_at: soon(from), ends_at: soon(to), removed_at: null }]; };
    const now = async () => (await call(TESTER, "GET", "testing/[id]", undefined, { id: MINE })).json.notNow;
    times(1, 2);
    expect(await open(json.id)).toBe(403);
    expect(await now()).toBe("Outside today's testing times");
    times(-1, 1);
    expect(await open(json.id)).toBe(200);
    expect(await now()).toBeNull();
    db.failing.engagement_testing_windows = { message: "down" };
    expect(await open(json.id)).toBe(403);
  });

  it("lists them without naming our staff or the evidence date", async () => {
    await add();
    const { json, raw } = await call(TESTER, "GET", HANDLING, undefined, { engagementId: MINE });
    expect(Object.keys(json).sort()).toEqual(["ended", "mayOpen", "secrets"]);
    expect(raw).not.toMatch(/not-a-real-secret|enc:v1|example\.test/);
  });
});

describe("the tester's own pages", () => {
  it("list their engagements and nothing about the account behind them", async () => {
    const { json, raw } = await call(TESTER, "GET", "testing/index");
    expect(json.engagements).toMatchObject([{ id: MINE, reference: "ENG-1", customer_name: "Example Ltd", yourAccessEnds: live().ends_at }]);
    expect(raw).not.toContain(OWNER);
    expect((await call(OWNER, "GET", "testing/index")).json).toEqual({ engagements: [] });
  });

  it("show what they need to test safely, not who signed or the contract", async () => {
    const { status, json, raw } = await call(TESTER, "GET", "testing/[id]", undefined, { id: MINE });
    expect(status).toBe(200);
    expect(json.scope).toEqual([{ host: "a.example", included: true, takenOutAt: null }]);
    expect(json.contacts).toMatchObject([{ kind: "emergency", name: "Night Desk", phone: "01851 000000" }]);
    expect(raw).not.toMatch(/Cara|SECRET-REF|customer\.test/);
    expect(raw).not.toContain(OWNER);
    expect(db.tables.audit_logs).toMatchObject([{ action: "engagement_evidence.viewed", actor: TESTER }]);
  });
});

it("can stop the test they are on, and we are told", async () => {
  expect((await call(TESTER, "POST", "engagements/[id]/abort", {}, { id: OTHER })).status).toBe(404);
  expect(h.notifyTeam).not.toHaveBeenCalled();
  expect((await call(TESTER, "POST", "engagements/[id]/abort", { reason: "The site went down" }, { id: MINE })).status).toBe(200);
  expect(h.notifyTeam).toHaveBeenCalledWith("ENG-1", expect.stringContaining("A tester stopped testing"));
  expect(db.tables.audit_logs.find((a) => a.action === "engagement.aborted")).toMatchObject({ actor: TESTER });
});

it("can pause the test they are on, which tells us, but not restart it", async () => {
  expect((await call(TESTER, "POST", "engagements/[id]/pause", {}, { id: OTHER })).status).toBe(404);
  expect((await call(TESTER, "POST", "engagements/[id]/pause", { reason: "The site is slow" }, { id: MINE })).status).toBe(200);
  expect(db.tables.engagements[0]).toMatchObject({ team_pause_reason: "The site is slow", state: "in_window" });
  expect(db.tables.engagements[0].customer_paused_at ?? null).toBeNull();
  expect(h.notifyTeam).toHaveBeenCalledWith("ENG-1", expect.stringContaining("A tester paused testing"));
  const view = await call(TESTER, "GET", "testing/[id]", undefined, { id: MINE });
  expect(view.json).toMatchObject({ notNow: "Testing is paused", pauses: [{ by: "team", reason: "The site is slow" }] });
  expect((await call(TESTER, "DELETE", "engagements/[id]/pause", undefined, { id: MINE })).status).toBe(403);
  expect(db.tables.engagements[0].team_paused_at).toBeTruthy();
});

describe("assigning", () => {
  const ROUTE = "admin/engagement-tester-access";
  const assign = (over: object = {}) => call(ADMIN, "POST", ROUTE, { engagementId: MINE, action: "assign", email: "tess@example.test", endsAt: soon(3), agreed: true, ...over });
  beforeEach(() => {
    db.tables.engagement_tester_access = [];
  });

  it("gives access, changes it, and takes it away, all on the record without an address", async () => {
    expect((await reads()).status).toBe(403);
    const first = await assign();
    expect(first.status).toBe(201);
    expect((await reads()).status).toBe(200);
    expect(await assign({ mayOpenSecrets: true })).toMatchObject({ status: 200, json: { id: first.json.id } });
    const listed = await call(ADMIN, "GET", ROUTE, undefined, { engagementId: MINE });
    expect(listed.json.testers).toMatchObject([{ email: "tess@example.test", may_open_secrets: true, removed_at: null }]);
    const remove = () => call(ADMIN, "POST", ROUTE, { engagementId: MINE, action: "remove", testerId: first.json.id });
    expect((await remove()).status).toBe(200);
    expect((await remove()).status).toBe(409);
    expect((await reads()).status).toBe(403);
    expect(db.tables.audit_logs.filter((a) => String(a.action).startsWith("engagement_tester_access.")).map((a) => a.action)).toEqual(["engagement_tester_access.given", "engagement_tester_access.changed", "engagement_tester_access.ended"]);
    expect(JSON.stringify(db.tables.audit_logs.map((a) => a.metadata))).not.toContain("tess@");
    expect((await assign()).status).toBe(201);
    expect(db.tables.engagement_tester_access).toHaveLength(2);
  });

  it.each<[string, number, object, () => void]>([
    ["the customer", 409, { email: "cara@customer.test" }, () => undefined],
    ["an admin", 409, { email: "ada@example.test" }, () => undefined],
    ["nobody with an account", 404, { email: "new@example.test" }, () => undefined],
    ["someone on the customer's team", 409, {}, () => { db.tables.teams = [{ id: "t1", owner_id: OWNER }]; db.tables.team_members = [{ team_id: "t1", user_id: TESTER }]; }],
    ["someone without two-step sign-in", 409, {}, () => { db.functions.has_two_step = () => false; }],
    ["a date in the past", 400, { endsAt: soon(-1) }, () => undefined],
    ["a date years away", 400, { endsAt: soon(800) }, () => undefined],
    ["without the agreement ticked", 400, { agreed: false }, () => undefined],
    ["an engagement that has ended", 409, {}, () => { db.tables.engagements[0].state = "closed"; }],
    ["when the team can't be read", 500, {}, () => { db.failing.teams = { message: "down" }; }],
    ["when two-step sign-in can't be checked", 500, {}, () => { db.failing.has_two_step = { message: "down" }; }],
    ["before the migration", 503, {}, () => { db.failing.engagement_tester_access = { code: "42P01", message: "missing" }; }],
  ])("refuses %s", async (_who, status, over, arrange) => {
    arrange();
    expect((await assign(over)).status).toBe(status);
    expect(db.tables.engagement_tester_access).toEqual([]);
  });
});
