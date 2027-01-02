// @vitest-environment node
// A rehearsal of whole engagements, through the real routes and a real database:
// asked for, booked, signed, approved by a second person, tested, reported,
// tested again, vouched for in a letter, closed, and its evidence deleted on its
// date. Then a second one that the customer stops while a program is running.
//
// Every other test checks one part. This one checks that each part leaves the
// next what it needs. No test traffic is sent: the "scan" is a stored result, and
// the running program is one of our own that only waits.
//
// The steps run in order, and each relies on the ones before it.
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { NextApiHandler } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createMocks } from "node-mocks-http";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";

const { state } = vi.hoisted(() => {
  process.env.EXPLOIT_REQUESTS_ENABLED = "true";
  process.env.EXPLOIT_LETTERS_ENABLED = "true";
  process.env.EXPLOIT_SECOND_APPROVER = "true";
  process.env.CREDENTIALS_ENC_KEY = "ab".repeat(32);
  return { state: { client: null as unknown, emails: [] as Array<{ to: string; subject: string; html: string }> } };
});
vi.mock("@/lib/supabaseAdmin", () => ({
  getSupabaseAdmin: () => state.client,
  supabaseAdmin: new Proxy({}, { get: (_t, p) => Reflect.get(state.client as object, p) }),
}));
vi.mock("@/lib/email", async (original) => ({
  ...(await original<typeof import("@/lib/email")>()),
  sendEmail: async (mail: { to: string; subject: string; html: string }) => {
    state.emails.push(mail);
    return { ok: true };
  },
}));

import { fakeBucket, jpeg, jpegDataUrl } from "@/__tests__/helpers/screenshots";
import { COVERAGE_AREAS } from "@/lib/engagementCoverage";
import { applyEngagementRetention } from "@/lib/engagementHandling";
import { checkLetter } from "@/lib/engagementLetters";
import { openScreenshot } from "@/lib/engagementScreenshots";
import { execTool } from "@/lib/execTool";
import { auditOffensiveGate, evaluateOffensiveGate } from "@/lib/offensiveGate";
import { runOffensiveScan } from "@/lib/offensiveWatchdog";
import { practiceTest } from "@/lib/practiceTest";
import { STOP_LIMIT_MS } from "@/lib/toolHalt";

// Nothing here may leave the machine.
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = new URL(input instanceof Request ? input.url : input);
  if (url.hostname !== "127.0.0.1") throw new Error("no network in this test");
  return realFetch(input, init);
};

const PORT = 3981; // PostgREST; the /rest/v1 proxy is on PORT + 1
const CUSTOMER = "aaaaaaaa-0000-4000-8000-0000000000e1";
const ANALYST = "bbbbbbbb-0000-4000-8000-0000000000e1";
const APPROVER = "cccccccc-0000-4000-8000-0000000000e1";
const HOST = "shop.rehearsal.test";
const SECOND_HOST = "portal.rehearsal.test";
const PASSWORD = "Rehearsal-only-9174";
const CRITICAL = "Any customer can open another customer's orders";
const EVIDENCE = "Signed in as customer A and opened order 1002, which belongs to customer B.";
const DAY = 86_400_000;
const at = (days: number, from = Date.now()) => new Date(from + days * DAY).toISOString();

const routes = (import.meta as unknown as { glob: (p: string) => Record<string, () => Promise<{ default: NextApiHandler }>> }).glob("../../src/pages/api/**/*.ts");
/** A session token carrying who it is and that they signed in with two steps, which every admin route needs. */
const token = (uid: string) => `h.${Buffer.from(JSON.stringify({ sub: uid, aal: "aal2" })).toString("base64url")}.s`;

type Answer = Record<string, unknown>;
/** Calls a route as someone, and fails with the route's own words when the answer isn't the one expected. */
async function call<T = Answer>(who: string, method: string, route: string, opts: { query?: Record<string, string>; body?: unknown; expect?: number } = {}): Promise<T> {
  const { req, res } = createMocks({ method: method as "GET", query: opts.query ?? {}, body: (opts.body ?? {}) as Record<string, unknown>, headers: { authorization: `Bearer ${token(who)}` } });
  await (await routes[`../../src/pages/api/${route}.ts`]()).default(req as never, res as never);
  const answer = res._getJSONData();
  expect(res._getStatusCode(), `${method} ${route}: ${JSON.stringify(answer)}`).toBe(opts.expect ?? 200);
  return answer as T;
}

describe.skipIf(!DB_TESTS_ENABLED || !POSTGREST_BIN)("a whole engagement (real Postgres)", () => {
  let db: TestDb;
  let api: Postgrest;
  let client: SupabaseClient;
  const files = fakeBucket();

  const row = async <T = Answer>(sql: string, params: unknown[] = []): Promise<T> => (await db.pool.query(sql, params)).rows[0] as T;
  const engagementState = async (id: string) => (await row<{ state: string }>("select state from engagements where id = $1", [id])).state;
  const auditFor = async (resourceId: string) => (await db.pool.query("select action, actor, metadata from audit_logs where resource_id = $1 order by created_at", [resourceId])).rows as Array<{ action: string; actor: string | null; metadata: Answer }>;

  beforeAll(async () => {
    db = await createTestDb();
    api = await startPostgrest(db, PORT);
    client = api.client;
    client.auth.getUser = (async (jwt: string) => {
      const { sub } = JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString()) as { sub: string };
      return { data: { user: { id: sub, email: `${sub}@example.test`, factors: [] } }, error: null };
    }) as never;
    // The file store isn't part of Postgres: an in-memory one stands in for it.
    Object.defineProperty(client, "storage", { value: files.storage });
    state.client = client;
    await vi.waitFor(async () => {
      const { error } = await client.from("engagements").select("id").limit(1);
      if (error) throw new Error(error.message);
    }, { timeout: 60_000, interval: 500 });

    for (const [id, name] of [[CUSTOMER, "customer"], [ANALYST, "analyst"], [APPROVER, "approver"]]) await db.pool.query("insert into auth.users (id, email) values ($1, $2)", [id, `${name}@example.test`]);
    await db.pool.query("update public.users set is_admin = true where id = any($1)", [[ANALYST, APPROVER]]);
    await db.pool.query("insert into subscriptions (owner, plan, status) values ($1, 'tier_a', 'active')", [CUSTOMER]);
    for (const host of [HOST, SECOND_HOST]) {
      await db.pool.query("insert into monitored_targets (owner, target_url) values ($1, $2)", [CUSTOMER, `https://${host}`]);
      await db.pool.query("insert into verifications (owner, domain, token, method, verified_at, last_checked_at, expires_at) values ($1, $2, 'tok', 'dns', $3, $3, $4)", [CUSTOMER, host, at(-1), at(60)]);
    }
  });
  afterAll(async () => {
    api?.stop();
    await db?.drop();
  });

  /** Everything between a booking and an open testing window: signed, authorised by the customer, approved by a second person. */
  async function signAndOpen(id: string, host: string) {
    const query = { id };
    await call(ANALYST, "PATCH", "engagements/[id]/index", {
      query,
      body: {
        windowStart: at(-0.05),
        windowEnd: at(2),
        expiresAt: at(3),
        contract: { signedAt: at(-1), signedByName: "Pat Customer", signedByRole: "Director", documentRef: "Contracts/rehearsal.pdf" },
        roe: { documentRef: "ROE v1", signedAt: at(-1), signedByName: "Pat Customer", signedByRole: "Director" },
      },
    });
    await call(ANALYST, "PUT", "engagements/[id]/contacts", { query, body: { contacts: [{ kind: "emergency", name: "Pat Customer", phone: "01851 000000" }] } });
    await call(ANALYST, "PUT", "engagements/[id]/windows", { query, body: { windows: [{ startsAt: at(-0.04), endsAt: at(1) }] } });
    await call(ANALYST, "PATCH", "engagements/[id]/index", { query, body: { to: "scoped" } });

    type Shown = { detailsVersion: number; scope: Array<{ host: string; consentWording: string; authorization: { coversTerms: boolean } | null }> };
    const shown = async (who: string) => call<Shown>(who, "GET", "engagements/[id]/index", { query });
    const refused = async (who: string, version: number) => (await call<{ blockers?: Array<{ reason: string }>; error: string }>(who, "PATCH", "engagements/[id]/index", { query, body: { to: "authorised", version }, expect: 409 }));
    /** The customer reads the wording on their page and agrees to exactly that. */
    const sign = async (wording?: string, expected = 200) => {
      const scope = wording ?? (await shown(CUSTOMER)).scope.find((s) => s.host === host)!.consentWording;
      return call(CUSTOMER, "POST", "account/offensive-authorization", { body: { targetUrl: `https://${host}`, acknowledge: true, expiresAt: at(20), engagementId: id, scope }, expect: expected });
    };

    // The customer hasn't authorised it yet, so nobody can move it on.
    const { detailsVersion } = await shown(APPROVER);
    expect((await refused(APPROVER, detailsVersion)).blockers?.map((b) => b.reason)).toEqual(["authorization_missing"]);
    // Only our wording for these terms counts, never the caller's own.
    await sign("Test whatever you like", 409);
    await sign();

    // More testing time than they agreed to: signed again, and what was read before no longer approves.
    await call(ANALYST, "PUT", "engagements/[id]/windows", { query, body: { windows: [{ startsAt: at(-0.04), endsAt: at(1.5) }] } });
    expect((await refused(APPROVER, detailsVersion)).error).toMatch(/changed since you opened it/);
    const { detailsVersion: version, scope } = await shown(APPROVER);
    expect(scope.find((s) => s.host === host)?.authorization).toMatchObject({ coversTerms: false });
    expect((await refused(APPROVER, version)).blockers?.map((b) => b.reason)).toEqual(["consent_out_of_date"]);
    await sign();
    expect(await row("select agreed ->> 'windowStart' is not null as kept from offensive_scan_authorizations where engagement_id = $1 and revoked_at is null", [id])).toEqual({ kept: true });

    // Whoever set it up can't also approve it.
    expect((await refused(ANALYST, version)).blockers?.map((b) => b.reason)).toEqual(["second_approver_needed"]);
    expect((await evaluateOffensiveGate(client, CUSTOMER, `https://${host}`)).allowed).toBe(false);
    await call(APPROVER, "PATCH", "engagements/[id]/index", { query, body: { to: "authorised", version } });
    expect(await row("select approved_by, approved_version = details_version as same from engagements where id = $1", [id])).toEqual({ approved_by: APPROVER, same: true });
    await call(ANALYST, "PATCH", "engagements/[id]/index", { query, body: { to: "in_window" } });
  }

  describe("from request to deleted evidence", () => {
    let id = "";
    let secretId = "";
    let criticalId = "";
    let reportId = "";
    let code = "";
    const query = () => ({ id });

    it("the customer asks for a test, and an analyst books it with their system in scope", async () => {
      const { id: requestId } = await call<{ id: string }>(CUSTOMER, "POST", "engagement-requests", { body: { action: "send", organisation: "Rehearsal Ltd", systems: [`https://${HOST}/`], goal: "Check our shop before Christmas" }, expect: 201 });
      const booked = await call<{ engagementId: string; notAdded: string[] }>(ANALYST, "POST", "admin/engagement-requests", { body: { requestId, action: "book", reference: "ENG-REHEARSAL-1", scanProfile: "offensive" }, expect: 201 });
      expect(booked.notAdded).toEqual([]);
      id = booked.engagementId;
    });

    it("the customer hands over a test sign-in, which is stored sealed and which only our side can open", async () => {
      secretId = (await call<{ id: string }>(CUSTOMER, "POST", "engagements/[id]/handling", { query: query(), body: { action: "add", host: HOST, label: "Test shopper", username: "shopper@example.test", secret: PASSWORD }, expect: 201 })).id;
      expect(JSON.stringify(await row("select * from engagement_secrets where id = $1", [secretId]))).not.toContain(PASSWORD);
      await call(CUSTOMER, "POST", "engagements/[id]/handling", { query: query(), body: { action: "open", secretId }, expect: 404 });
      expect(await call(ANALYST, "POST", "admin/engagement-handling", { body: { engagementId: id, action: "open", secretId } })).toEqual({ username: "shopper@example.test", secret: PASSWORD });
    });

    it("it is signed, authorised and approved, and only then does the worker's gate open", async () => {
      await signAndOpen(id, HOST);
      const gate = await evaluateOffensiveGate(client, CUSTOMER, `https://${HOST}`);
      expect(gate).toEqual({ allowed: true, engagementId: id });
      expect((await evaluateOffensiveGate(client, CUSTOMER, `https://${SECOND_HOST}`)).allowed).toBe(false);

      // The record says whether active tools could run, not just that the gate passed.
      const job = { id: "11111111-0000-4000-8000-0000000000e1", owner: CUSTOMER, target_url: `https://${HOST}` };
      await auditOffensiveGate(client, job, gate, "offensive");
      expect(await auditFor(job.id)).toMatchObject([{ action: "offensive_scan.ran", metadata: { engagement_id: id, active_testing: false } }]);
    });

    it("findings are drafted from a scan and by hand, and the customer sees each only once it is confirmed", async () => {
      const scan = await row<{ id: string }>("insert into scans (owner, target_url, status) values ($1, $2, 'completed') returning id", [CUSTOMER, `https://${HOST}`]);
      await db.pool.query("insert into scan_results (scan_id, score, results) values ($1, 71, $2)", [scan.id, JSON.stringify({ findings: [{ checkId: "tls.expired", id: "tls.expired", title: "Expired certificate", severity: "medium", detail: "It ran out last week.", remediation: "Renew it." }] })]);
      const progress = (body: Answer, status = 200) => call(ANALYST, "POST", "admin/engagement-progress", { body: { engagementId: id, ...body }, expect: status });
      expect(await progress({ action: "import_findings" })).toMatchObject({ added: 1 });
      expect(await progress({ action: "import_activity" })).toMatchObject({ added: 1 });
      criticalId = (await progress({ action: "add_finding", finding: { host: HOST, title: CRITICAL, severity: "critical", area: "ATHZ", evidence: EVIDENCE, remediation: "Check who owns an order before showing it." } }, 201)).id as string;

      const item = { host: HOST, checkId: "import:nessus:104743", title: "Old TLS", severity: "low", cvssVector: null, evidence: "Seen at:\n- 443/tcp", remediation: "Turn it off." };
      const bring = () => progress({ action: "import_results", items: [item, { ...item, host: "elsewhere.rehearsal.test" }] });
      expect(await bring()).toEqual({ added: 1, alreadyListed: 0, notInScope: 1, leftOut: 0 });
      expect(await bring()).toMatchObject({ added: 0, alreadyListed: 1 });

      const library = (body: Answer, status: number) => call(ANALYST, "POST", "admin/finding-library", { body, expect: status });
      const entry = { title: "Old TLS", severity: "low", remediation: `Turn it off on ${HOST}.` };
      await library({ action: "save", engagementId: id, entry }, 400);
      const { id: saved } = await library({ action: "save", engagementId: id, entry: { ...entry, remediation: "Turn it off." } }, 201);
      expect((await call<{ entries: Answer[] }>(ANALYST, "GET", "admin/finding-library")).entries).toMatchObject([{ id: saved, title: "Old TLS" }]);
      await call(CUSTOMER, "GET", "admin/finding-library", { expect: 403 });
      await library({ action: "delete", id: saved }, 200);

      // A picture stays ours until its finding is confirmed.
      const { id: shot } = await call<{ id: string }>(ANALYST, "POST", "admin/engagement-screenshots", { body: { engagementId: id, action: "add", findingId: criticalId, caption: "Order 1002, seen by the wrong customer", dataUrl: jpegDataUrl(), covered: true }, expect: 201 });
      await call(CUSTOMER, "GET", "engagements/[id]/screenshots", { query: { ...query(), screenshot: shot }, expect: 404 });

      const seen = () => call<{ findings: Array<{ title: string; screenshots: Array<{ id: string }> }> }>(CUSTOMER, "GET", "engagements/[id]/progress", { query: query() });
      expect((await seen()).findings).toEqual([]);
      const { findings } = await call<{ findings: Array<{ id: string }> }>(ANALYST, "GET", "admin/engagement-progress", { query: { engagementId: id } });
      expect(findings).toHaveLength(3);

      // A scanner's false alarm is ruled out with a reason, can be reopened, and never reaches the customer.
      await progress({ action: "import_results", items: [{ ...item, checkId: "import:nessus:20007", title: "Old server version", severity: "high" }] });
      const alarm = async () => (await call<{ findings: Array<{ id: string; title: string; status: string; updated_at: string; rule_out: Answer | null }> }>(ANALYST, "GET", "admin/engagement-progress", { query: { engagementId: id } })).findings.find((f) => f.title === "Old server version")!;
      const ruleOut = async (expected = 200) => {
        const { id: findingId, updated_at } = await alarm();
        return progress({ action: "rule_out_finding", findingId, reason: "false_alarm", note: "The fix is applied; only the banner is old.", seen: updated_at }, expected);
      };
      // It is high, so a second admin has to agree, and never the one who decided.
      const agree = async (who: string, expected = 200) => {
        const { id: findingId, updated_at } = await alarm();
        return call(who, "POST", "admin/engagement-progress", { body: { engagementId: id, action: "agree_rule_out", findingId, seen: updated_at }, expect: expected });
      };
      expect(await ruleOut()).toMatchObject({ stage: "waiting" });
      await agree(ANALYST, 409);
      expect(await agree(APPROVER)).toMatchObject({ stage: "done" });
      await ruleOut(409);
      await progress({ action: "edit_finding", findingId: (await alarm()).id, status: "confirmed" }, 409);
      await progress({ action: "reopen_finding", findingId: (await alarm()).id });
      expect(await alarm()).toMatchObject({ status: "draft", rule_out: null });
      await ruleOut();
      await agree(APPROVER);
      expect(await alarm()).toMatchObject({ status: "ruled_out", rule_out: { stage: "done", reason: "false_alarm" } });
      expect((await seen()).findings).toEqual([]);

      for (const f of findings) await progress({ action: "edit_finding", findingId: f.id, status: "confirmed", changes: { businessImpact: "Customers could lose trust in the shop." } });
      const { findings: shown } = await seen();
      expect(shown.map((f) => f.title).sort()).toEqual([CRITICAL, "Expired certificate", "Old TLS"]);
      expect(shown.find((f) => f.title === CRITICAL)?.screenshots.map((s) => s.id)).toEqual([shot]);
      const opened = await openScreenshot(client, id, shot, "customer");
      expect(opened.ok && opened.data && Buffer.compare(opened.data, jpeg())).toBe(0);
      const [stored] = files.objects.values();
      expect(stored.includes(jpeg().subarray(0, 20))).toBe(false);
    });

    it("the customer says what their own team noticed", async () => {
      const { id: activityId } = await call<{ id: string }>(ANALYST, "POST", "admin/engagement-progress", { body: { engagementId: id, action: "add_activity", entry: { host: HOST, description: "Opened another customer's order", area: "ATHZ", startedAt: at(0) } }, expect: 201 });
      await call(ANALYST, "POST", "admin/engagement-progress", { body: { engagementId: id, action: "share_activity", activityIds: [activityId] } });
      await call(CUSTOMER, "POST", "engagements/[id]/activity", { query: query(), body: { activityId, response: "not_noticed", note: "Nothing in our logs" } });
      await call(CUSTOMER, "POST", "engagements/[id]/messages", { query: query(), body: { action: "send", body: "Thank you, we are fixing it now." }, expect: 201 });
    });

    it("the report can't be published until every area is accounted for, then the customer reads and acknowledges it", async () => {
      await call(ANALYST, "PATCH", "engagements/[id]/index", { query: query(), body: { to: "reported" } });
      expect((await evaluateOffensiveGate(client, CUSTOMER, `https://${HOST}`)).allowed).toBe(false);
      const drafted = await call<{ report: { id: string }; items: number }>(ANALYST, "POST", "admin/engagement-reports/index", { body: { engagementId: id }, expect: 201 });
      expect(drafted.items).toBe(3);
      reportId = drafted.report.id;
      await call(CUSTOMER, "GET", "engagements/[id]/report", { query: query(), expect: 404 });

      const publish = (expected: number) => call(ANALYST, "PATCH", "admin/engagement-reports/[id]", { query: { id: reportId }, body: { summary: "One critical finding needs fixing now.", status: "published" }, expect: expected });
      expect((await publish(409)).error).toMatch(/^Account for every test area first/);
      const { coverage } = await call<{ coverage: Array<{ area: string }> }>(ANALYST, "GET", "admin/engagement-progress", { query: { engagementId: id } });
      expect(COVERAGE_AREAS.map((a) => a.id as string)).toEqual(expect.arrayContaining(coverage.map((c) => c.area)));
      // Once one test in an area has a result, the area waits for the rest.
      const check = (tests: Answer[], expected = 200) => call(ANALYST, "POST", "admin/engagement-checklist", { body: { engagementId: id, tests }, expect: expected });
      const finish = (expected: number) => call(ANALYST, "POST", "admin/engagement-progress", { body: { engagementId: id, action: "coverage", areas: [{ area: "ERRH", status: "done" }] }, expect: expected });
      await check([{ id: "WSTG-ERRH-01", status: "finding", note: "Our own words" }]);
      expect((await finish(409)).error).toContain("Error handling (1 test)");
      await check([{ id: "WSTG-ERRH-01", status: "passed" }, { id: "WSTG-ERRH-02", status: "not_tested", reason: "The shop was offline" }]);
      await finish(200);
      const shown = await call<{ coverage: Array<{ area: string; tests?: unknown }> }>(CUSTOMER, "GET", "engagements/[id]/progress", { query: query() });
      expect(shown.coverage.find((c) => c.area === "ERRH")?.tests).toEqual({ total: 2, done: 1, notTested: 1, reasons: ["The shop was offline"] });
      expect(JSON.stringify(shown)).not.toContain("Our own words");
      await call(ANALYST, "POST", "admin/engagement-progress", {
        body: { engagementId: id, action: "coverage", areas: coverage.map((c) => (c.area === "APIT" ? { area: c.area, status: "not_applicable", note: "The shop has no API" } : { area: c.area, status: "done" })) },
      });

      // Nor with something a reviewer would send back.
      const saveItem = (business_impact: string) => call(ANALYST, "PATCH", "admin/engagement-reports/[id]", { query: { id: reportId }, body: { items: [{ id: itemId, business_impact }] } });
      const { items: drafts } = await call<{ items: Array<{ id: string; title: string }> }>(ANALYST, "GET", "admin/engagement-reports/[id]", { query: { id: reportId } });
      const itemId = drafts.find((i) => i.title === CRITICAL)!.id;
      await saveItem("");
      expect((await publish(409)).error).toMatch(/why it matters is empty/);
      await saveItem("Every customer's name and address is exposed.");
      expect((await call<{ check: { must_fix: unknown[] } }>(ANALYST, "GET", "admin/engagement-reports/index", { query: { engagementId: id } })).check.must_fix).toEqual([]);
      await publish(200);

      const read = await call<{ report: { updated_at: string; scanner_results: unknown }; items: Array<{ title: string; evidence: string }> }>(CUSTOMER, "GET", "engagements/[id]/report", { query: query() });
      expect(read.items.find((i) => i.title === CRITICAL)?.evidence).toContain("order 1002");
      // Found by hand isn't a scanner result, and how many were ruled out is all they are told.
      expect(read.report.scanner_results).toMatchObject({ total: 3, confirmed: 2, ruled_out: { false_alarm: 1 }, open: 0 });
      expect(JSON.stringify(read)).not.toMatch(/Old server version|only the banner/);
      await call(CUSTOMER, "POST", "engagements/[id]/report", { query: query(), body: { action: "acknowledge", seen_updated_at: read.report.updated_at } });
    });

    it("the customer asks for a retest, and the report then says it is fixed", async () => {
      const offered = await call<{ terms: { left: number }; items: Array<{ id: string; title: string }> }>(CUSTOMER, "GET", "engagements/[id]/retests", { query: query() });
      expect(offered.terms.left).toBe(2);
      const item = offered.items.find((i) => i.title === CRITICAL)!;
      const { id: retestId } = await call<{ id: string }>(CUSTOMER, "POST", "engagements/[id]/retests", { query: query(), body: { action: "request", itemIds: [item.id], name: "Pat Customer", role: "Director", agree: true }, expect: 201 });
      await call(ANALYST, "POST", "admin/engagement-retests", { body: { engagementId: id, action: "record", retestId, testedAt: at(0), results: [{ itemId: item.id, result: "fixed", note: "Order 1002 is refused now." }] } });
      const read = await call<{ items: Array<{ title: string; retest_status: string }> }>(CUSTOMER, "GET", "engagements/[id]/report", { query: query() });
      expect(read.items.find((i) => i.title === CRITICAL)?.retest_status).toBe("fixed");
      // The acknowledged report changed, so a second copy was kept, and a download matches it.
      const file = await call<{ kept_version: Answer }>(CUSTOMER, "GET", "engagements/[id]/report-json", { query: query() });
      expect(file.kept_version).toMatchObject({ version: 2, same_content: true });
      expect((await call<{ terms: { left: number } }>(CUSTOMER, "GET", "engagements/[id]/retests", { query: query() })).terms.left).toBe(1);
    });

    it("a letter can be checked by anyone with its code, until it is withdrawn", async () => {
      const issue = async () => (await call<{ letter: { id: string; code: string } }>(CUSTOMER, "POST", "engagements/[id]/letters", { query: query(), body: { action: "issue", showSystems: true, showFindings: true }, expect: 201 })).letter;
      const first = await issue();
      expect(await checkLetter(client, first.code)).toMatchObject({ ok: true, data: { status: "issued", newerIssuedAt: null } });
      await call(CUSTOMER, "POST", "engagements/[id]/letters", { query: query(), body: { action: "withdraw", letterId: first.id } });
      expect(await checkLetter(client, first.code)).toMatchObject({ ok: true, data: { status: "withdrawn" } });
      code = (await issue()).code;
    });

    it("closing it erases the sign-in at once", async () => {
      await call(ANALYST, "PATCH", "engagements/[id]/index", { query: query(), body: { to: "closed" } });
      expect(await row("select secret_sealed, username_sealed, erased_at is not null as erased from engagement_secrets where id = $1", [secretId])).toEqual({ secret_sealed: null, username_sealed: null, erased: true });
      await call(ANALYST, "POST", "admin/engagement-handling", { body: { engagementId: id, action: "open", secretId }, expect: 409 });
    });

    it("the evidence goes on its date and not before, and what was found, the copy's fingerprint and the letter stay", async () => {
      const evidence = async () => (await row<{ evidence: string }>("select evidence from engagement_findings where id = $1", [criticalId])).evidence;
      const early = await applyEngagementRetention(client, new Date(at(364)));
      expect(early).toEqual({ secretsErased: 0, evidenceDeleted: 0, errors: [] });
      expect(await evidence()).toBe(EVIDENCE);
      expect(files.objects.size).toBe(1);

      const due = await applyEngagementRetention(client, new Date(at(366)));
      expect(due.errors).toEqual([]);
      expect(due.evidenceDeleted).toBeGreaterThan(0);
      expect(await evidence()).toBe("");
      expect(files.objects.size).toBe(0);
      expect(await row("select key_sealed, caption, deleted_at is not null as deleted from engagement_screenshots where engagement_id = $1", [id])).toEqual({ key_sealed: null, caption: "", deleted: true });
      // Nowhere else either: not in the report, its kept copies, the retest or the messages.
      for (const table of ["engagement_findings", "engagement_activity", "engagement_messages", "engagement_screenshots", "engagement_report_items", "engagement_report_versions", "engagement_retests", "engagement_retest_items"]) {
        const { rows } = await db.pool.query(`select to_jsonb(t) as r from public.${table} t`);
        expect(JSON.stringify(rows), table).not.toMatch(/order 1002|Nothing in our logs|we are fixing it now/i);
      }
      const kept = await row<{ sha256: string; content: unknown }>("select sha256, content from engagement_report_versions where engagement_id = $1 order by version limit 1", [id]);
      expect(kept).toEqual({ sha256: expect.stringMatching(/^[0-9a-f]{64}$/), content: null });
      const read = await call<{ items: Array<{ title: string; retest_status: string }> }>(CUSTOMER, "GET", "engagements/[id]/report", { query: query() });
      expect(read.items.find((i) => i.title === CRITICAL)?.retest_status).toBe("fixed");
      expect(await checkLetter(client, code)).toMatchObject({ ok: true, data: { status: "issued" } });
    });

    it("the audit log tells the whole story, and names who did what", async () => {
      const log = await auditFor(id);
      const actions = log.map((l) => l.action);
      const story = ["engagement.created", "engagement_secret.added", "engagement_secret.opened", "engagement_screenshot.added", "engagement.updated", "engagement.state_changed", "engagement_finding.confirmed", "engagement_activity.shared", "engagement_coverage.updated", "engagement_retest.requested", "engagement_retest.recorded", "engagement_letter.issued", "engagement_letter.withdrawn", "engagement_secret.erased_at_end", "engagement_evidence.deleted"];
      expect(actions).toEqual(expect.arrayContaining(story));
      expect(log.filter((l) => l.action === "engagement.state_changed").map((l) => [l.metadata.to, l.actor])).toEqual([
        ["scoped", ANALYST],
        ["authorised", APPROVER],
        ["in_window", ANALYST],
        ["reported", ANALYST],
        ["closed", ANALYST],
      ]);
      expect((await auditFor(reportId)).map((l) => l.action)).toEqual(["engagement_report.created", "engagement_report.published", "engagement_report.acknowledged"]);
      expect(JSON.stringify(log)).not.toMatch(new RegExp(`${PASSWORD}|order 1002`));
    });

    it("the customer was told each time it mattered, and no email named a system, a finding or a password", () => {
      const told = state.emails.filter((m) => m.to === "customer@example.test").map((m) => m.subject);
      for (const what of ["testing has started", "a critical finding needs you now", "your report is ready", "your retest is done"]) expect(told.filter((s) => s.includes(what)), what).toHaveLength(1);
      for (const mail of state.emails) for (const secret of [HOST, CRITICAL, "Expired certificate", PASSWORD]) expect(`${mail.subject} ${mail.html}`).not.toContain(secret);
    });
  });

  describe("stopped by the customer while a program is running", () => {
    let id = "";

    it("the program really ends, nothing more starts, and the record shows why", async () => {
      id = (await call<{ engagement: { id: string } }>(ANALYST, "POST", "engagements/index", { body: { owner: CUSTOMER, reference: "ENG-REHEARSAL-2", scanProfile: "offensive", customerName: "Rehearsal Ltd" }, expect: 201 })).engagement.id;
      await call(ANALYST, "POST", "engagements/[id]/scope", { query: { id }, body: { add: [{ host: SECOND_HOST, included: true }] } });
      await call(CUSTOMER, "POST", "engagements/[id]/handling", { query: { id }, body: { action: "add", host: SECOND_HOST, label: "Test clerk", secret: PASSWORD }, expect: 201 });
      await signAndOpen(id, SECOND_HOST);
      const emailsBefore = state.emails.length;

      // What the worker runs, with a harmless program in place of the scan's own.
      const file = path.join(mkdtempSync(path.join(tmpdir(), "rehearsal-")), "pid");
      const waiting = ["-e", `require("node:fs").writeFileSync(process.argv[1], String(process.pid)); setInterval(() => {}, 1000)`, file];
      const job = { id: "22222222-0000-4000-8000-0000000000e1", owner: CUSTOMER, target_url: `https://${SECOND_HOST}` };
      let afterStop: unknown;
      const run = runOffensiveScan(
        client,
        job,
        "33333333-0000-4000-8000-0000000000e1",
        id,
        async () => {
          await execTool(process.execPath, waiting).catch(() => undefined);
          afterStop = await execTool(process.execPath, ["-e", "0"]).catch((e: Error) => e.message);
        },
        { intervalMs: 250 },
      );
      await vi.waitFor(() => expect(existsSync(file) && readFileSync(file, "utf8")).toMatch(/^\d+$/), { timeout: 15_000 });
      const pid = Number(readFileSync(file, "utf8"));
      expect(() => process.kill(pid, 0)).not.toThrow();

      const asked = Date.now();
      const stopped = await call(CUSTOMER, "POST", "engagements/[id]/abort", { query: { id }, body: { reason: "Our shop is slow" } });
      expect(stopped).toMatchObject({ state: "aborted", authorisationsRevoked: 1 });
      await run;
      expect(() => process.kill(pid, 0)).toThrow();
      expect(Date.now() - asked).toBeLessThan(STOP_LIMIT_MS + 2_000);
      expect(afterStop).toMatch(/^Testing was stopped part-way/);

      expect(await auditFor(job.id)).toMatchObject([{ action: "offensive_scan.halted", metadata: { engagement_id: id, tools_running: 1 } }]);
      expect(await auditFor(id)).toEqual(expect.arrayContaining([expect.objectContaining({ action: "engagement.aborted", actor: CUSTOMER, metadata: expect.objectContaining({ from: "in_window", reason: "Our shop is slow" }) })]));
      const sent = state.emails.slice(emailsBefore);
      expect(sent.map((m) => m.to).sort()).toEqual(expect.arrayContaining(["customer@example.test"]));
      expect(sent.some((m) => m.subject.includes("The customer stopped testing"))).toBe(true);
    });

    it("nothing can start again: the gate refuses, the sign-in is erased and the engagement can't be reopened", async () => {
      expect(await engagementState(id)).toBe("aborted");
      // The stop is the reason, though it also withdrew the authorisation: the worker ends the job for one and not the other.
      expect(await evaluateOffensiveGate(client, CUSTOMER, `https://${SECOND_HOST}`)).toEqual({ allowed: false, reason: "engagement_stopped", engagementId: id });
      expect((await row<{ live: string }>("select count(*) as live from engagement_secrets where engagement_id = $1 and erased_at is null", [id])).live).toBe("0");
      await call(APPROVER, "PATCH", "engagements/[id]/index", { query: { id }, body: { to: "in_window" }, expect: 409 });
      await call(CUSTOMER, "POST", "account/offensive-authorization", { body: { targetUrl: `https://${SECOND_HOST}`, acknowledge: true, expiresAt: at(2), engagementId: id }, expect: 409 });
      // Nor from outside the engagement.
      expect(await call(CUSTOMER, "POST", "account/offensive-authorization", { body: { targetUrl: `https://${SECOND_HOST}`, acknowledge: true, expiresAt: at(2) }, expect: 409 })).toMatchObject({ reason: "engagement_stopped" });
    });
  });

  // Every column the owner's practice-test list reads, against real records (src/lib/practiceTest.ts).
  describe("the practice-test record", () => {
    const states = async () => Object.fromEntries((await practiceTest(client)).map((s) => [s.id, s.status]));

    it("leaves a customer's tests out, and sees every step once the tests are our own", async () => {
      expect(new Set(Object.values(await states()))).toEqual(new Set(["todo", "info"]));

      await db.pool.query("update public.users set is_admin = true where id = $1", [CUSTOMER]);
      const { id } = await row<{ id: string }>("select id from engagements where reference = 'ENG-REHEARSAL-2'");
      // The two steps the rehearsal above doesn't take.
      await db.pool.query("insert into engagement_scope_hosts (engagement_id, owner, host, included, added_by) values ($1, $2, 'left-out.rehearsal.test', false, $3)", [id, CUSTOMER, ANALYST]);
      await db.pool.query("insert into audit_logs (action, resource_id, metadata) values ('engagement.restarted', $1, '{}')", [id]);
      const { tool_stop, ...seen } = await states();
      expect(tool_stop).toBe("info");
      expect(Object.entries(seen).filter(([, status]) => status !== "done")).toEqual([]);
    });
  });
});
