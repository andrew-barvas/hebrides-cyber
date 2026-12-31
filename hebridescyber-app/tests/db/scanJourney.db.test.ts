// @vitest-environment node
// One paying customer's site from first proof to a report they can read, through
// the real routes, the real scheduler, the real scan worker and a real database
// (B-02: paid and proved means scanned). The unit tests cover each of them on
// its own, so they can't show that what one saves is what the next one reads.
//
// Only the outside world is replaced: DNS, email, the checks that contact the
// site (`runAllChecks`, which here answers from `site`), and every other request
// or scan program, which fails as it would with no network. The steps follow on
// from each other, so they run in order.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { NextApiHandler } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createMocks } from "node-mocks-http";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";

const { state, emails, txt, site } = vi.hoisted(() => ({
  state: { client: null as unknown },
  emails: [] as { to: string; subject: string }[],
  /** The TXT records the customer has added, by name. */
  txt: new Map<string, string>(),
  /** The site as the checks find it. */
  site: { missing: [] as string[], certDays: 200 as number | null, down: false, scans: [] as string[] },
}));
vi.mock("@/lib/supabaseAdmin", () => ({
  getSupabaseAdmin: () => state.client,
  supabaseAdmin: new Proxy({}, { get: (_t, p) => Reflect.get(state.client as object, p) }),
}));
vi.mock("@/lib/scriptSupabase", () => ({ createScriptSupabase: () => state.client }));
vi.mock("@/lib/email", async (original) => ({
  ...(await original<typeof import("@/lib/email")>()),
  sendEmail: async ({ to, subject }: { to: string; subject: string }) => {
    emails.push({ to, subject });
    return { ok: true };
  },
}));
vi.mock("@/lib/execTool", () => ({ execTool: async (file: string) => Promise.reject(Object.assign(new Error(`spawn ${file} ENOENT`), { code: "ENOENT" })) }));
vi.mock("playwright", () => ({ chromium: { launch: async () => Promise.reject(new Error("no browser in this test")) } }));
vi.mock("node:dns/promises", async (original) => {
  const real = await original<typeof import("node:dns/promises")>();
  const none = async (name: string) => Promise.reject(Object.assign(new Error(`queryA ENOTFOUND ${name}`), { code: "ENOTFOUND" }));
  const fake = {
    ...real,
    resolve4: async (name: string) => (name.endsWith("shop.example") ? ["93.184.215.14"] : none(name)),
    resolve6: none,
    resolveTxt: async (name: string) => (txt.has(name) ? [[txt.get(name) as string]] : none(name)),
    resolve: none, resolveCname: none, resolveMx: none, resolveNs: none, resolveCaa: none, resolveSoa: none, reverse: none, lookup: none,
  };
  return { ...fake, default: fake };
});
vi.mock("@/lib/scanners", async (original) => {
  const real = await original<typeof import("../../src/lib/scanners")>();
  return {
    ...real,
    runAllChecks: async (url: string) => {
      site.scans.push(url);
      if (site.down) throw new Error("fetch failed");
      return checksOf(url);
    },
  };
});

import runScan from "../../src/pages/api/run-scan";
import verifyOwnership from "../../src/pages/api/verify-ownership";
import { loadScanReport } from "../../src/lib/scanReportLoader";
import { workQueue } from "../../src/scripts/run-queued-scan-jobs";

/** What the site's checks answer. Any check not named here couldn't run. */
function checksOf(url: string) {
  const header = (name: string) => ({ name, present: !site.missing.includes(name), value: null });
  const checked = {
    target_url: url,
    checked_at: new Date().toISOString(),
    tls: site.certDays === null
      ? { status: "error", isHttps: true, note: "timed out" }
      : { status: "checked", isHttps: true, protocol: "TLSv1.3", certificateExpiresAt: "soon", daysUntilExpiry: site.certDays, subject: "shop.example", issuer: "Test CA", subjectAltNames: ["shop.example"], selfSigned: false, weakProtocol: false, weakCipher: false, hsts: { present: true, adequate: true, maxAge: 31_536_000 }, trustProblem: null },
    headers: {
      status: "checked",
      httpStatus: 200,
      owasp: { headers: ["x-content-type-options", "referrer-policy"].map(header), missingCount: site.missing.length, score: 100 },
      csp: { grade: "A", issues: [] },
      cookies: [],
      cors: { wildcardOrigin: false },
      infoDisclosure: { issues: [] },
      smugglingSurface: { issues: [] },
    },
  };
  return new Proxy(checked, { get: (t, k) => Reflect.get(t, k) ?? (typeof k === "string" && k !== "toJSON" && k !== "then" ? { status: "error", note: "not run in this test" } : undefined) });
}

// Nothing here may leave the machine.
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = new URL(input instanceof Request ? input.url : input);
  if (url.hostname !== "127.0.0.1") throw new Error("no network in this test");
  return realFetch(input, init);
};

const PORT = 4035; // PostgREST; the /rest/v1 proxy is on PORT + 1
const ANN = "aaaaaaaa-0000-4000-8000-0000000000e1";
const BOB = "bbbbbbbb-0000-4000-8000-0000000000e1"; // pays, but has proved nothing
const SITE = "https://shop.example";

describe.skipIf(!DB_TESTS_ENABLED || !POSTGREST_BIN)("a customer's scans, start to finish (real Postgres and PostgREST)", () => {
  let db: TestDb;
  let api: Postgrest;
  let client: SupabaseClient;
  let runs = 0;

  async function call(handler: NextApiHandler, user: string, body: Record<string, unknown>) {
    const { req, res } = createMocks({ method: "POST", body, headers: { authorization: `Bearer ${user}` } });
    await handler(req as never, res as never);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return { status: res._getStatusCode(), body: res._getJSONData() as any };
  }

  const rows = async (sql: string, values: unknown[] = []) => (await db.pool.query(sql, values)).rows;
  const jobs = (owner = ANN) => rows("select * from scan_jobs where owner = $1 order by created_at", [owner]);
  const scans = (owner = ANN) => rows("select * from scans where owner = $1 order by created_at", [owner]);
  const open = async () => (await rows("select check_id from finding_lifecycle where owner = $1 and resolved_at is null order by check_id", [ANN])).map((r) => r.check_id);
  const subjects = () => emails.filter((e) => e.to === "ann@example.test").map((e) => e.subject);

  /** Runs the nightly scheduler, as scheduled-scans.yml does. Answers how many scans it queued. */
  async function schedule(): Promise<number> {
    const log = vi.spyOn(console, "log");
    // It runs itself when loaded, so each run is loaded under a new name. It says when it is done.
    await import(/* @vite-ignore */ `../../src/scripts/enqueue-scheduled-scans.ts?run=${++runs}`);
    const said = await vi.waitFor(() => {
      const line = log.mock.calls.map((c) => String(c[0])).find((l) => /^Enqueued \d+ scan job|^No active subscriptions/.test(l));
      if (!line) throw new Error("the scheduler has not finished");
      return line;
    }, { timeout: 30_000, interval: 50 });
    log.mockRestore();
    return Number(/^Enqueued (\d+)/.exec(said)?.[1] ?? 0);
  }

  /** One run of the scan worker. Its clock jumps instead of waiting. */
  async function work() {
    let ahead = 0;
    await workQueue(client, "test-worker", { now: () => Date.now() + ahead, sleep: async (ms) => void (ahead += ms) });
    await api.settled();
  }

  /** Makes everything scanned so far look this many days older. */
  const daysPass = (days: number) => db.pool.query("update scans set created_at = created_at - make_interval(days => $1), completed_at = completed_at - make_interval(days => $1)", [days]);

  /** The newest scan's report, as the customer's own account loads it. */
  async function report() {
    const loaded = await loadScanReport(client, ANN, (await scans()).at(-1).id);
    if (!loaded.ok) throw new Error(loaded.error);
    return loaded.report;
  }
  const found = async () => Object.fromEntries((await report()).findings.map((f) => [f.check_id, f.status]));

  beforeAll(async () => {
    vi.stubEnv("GITHUB_OUTPUT", "");
    vi.stubEnv("GITHUB_PAT", "");
    // The worker refuses private addresses, except the database it is told is ours.
    vi.stubEnv("SUPABASE_URL", `http://127.0.0.1:${PORT + 1}`);
    db = await createTestDb();
    api = await startPostgrest(db, PORT);
    client = api.client;
    client.auth.getUser = (async (token: string) => ({ data: { user: { id: token, email: "ann@example.test", factors: [] } }, error: null })) as never;
    state.client = client;
    await vi.waitFor(async () => {
      const { error } = await client.from("scans").select("id").limit(1);
      if (error) throw new Error(error.message);
    }, { timeout: 60_000, interval: 500 });
    await db.pool.query("insert into auth.users (id, email) values ($1, 'ann@example.test'), ($2, 'bob@example.test')", [ANN, BOB]);
    for (const owner of [ANN, BOB]) await db.pool.query("insert into subscriptions (owner, plan, status) values ($1, 'basic', 'active') on conflict (owner) do update set plan = 'basic', status = 'active'", [owner]);
    // Bob has only asked for Ann's site to be scanned: he never proved it.
    await db.pool.query("insert into monitored_targets (owner, target_url) values ($1, $2)", [BOB, SITE]);
  });

  afterAll(async () => {
    vi.unstubAllEnvs();
    globalThis.fetch = realFetch;
    api?.stop();
    await db?.drop();
  });

  it("won't scan a site before it is proved", async () => {
    const asked = await call(runScan, ANN, { targetUrl: SITE });
    expect(asked).toMatchObject({ status: 200, body: { status: "awaiting_verification" } });
    expect(await call(runScan, ANN, { scanId: asked.body.scanId })).toMatchObject({ status: 401, body: { code: "domain_not_verified" } });
    expect(await schedule()).toBe(0);
    expect(await jobs()).toEqual([]);
    await db.pool.query("delete from scans where owner = $1", [ANN]);
  });

  it("says what is missing while the record isn't there", async () => {
    const start = await call(verifyOwnership, ANN, { action: "start", targetUrl: SITE });
    expect(start).toMatchObject({ status: 200, body: { verified: false } });
    const check = await call(verifyOwnership, ANN, { action: "check", targetUrl: SITE });
    expect(check).toMatchObject({ status: 200, body: { verified: false } });
    expect(check.body.hints.length).toBeGreaterThan(0);
    txt.set(start.body.dnsRecord.name, start.body.dnsRecord.value);
  });

  it("starts scanning a proved site with nothing more to click", async () => {
    expect(await call(verifyOwnership, ANN, { action: "check", targetUrl: SITE })).toMatchObject({ status: 200, body: { verified: true, method: "dns", monitoring: { status: "monitored" } } });
    expect(await schedule()).toBe(1);
    expect(await jobs()).toMatchObject([{ target_url: SITE, status: "pending", scan_id: null }]);
  });

  it("queues it once, however often the scheduler runs", async () => {
    expect(await schedule()).toBe(0);
    expect(await jobs()).toHaveLength(1);
  });

  it("runs the scan, keeps the result and tells the customer", async () => {
    site.missing = ["x-content-type-options"];
    site.certDays = 10;
    await work();
    expect(site.scans).toEqual([SITE]);
    expect(await jobs()).toMatchObject([{ status: "completed", retry_count: 0 }]);
    const [scan] = await scans();
    expect(scan).toMatchObject({ status: "completed", owner_verified: true, target_url: SITE });
    expect((await jobs())[0].scan_id).toBe(scan.id);
    expect(await rows("select 1 from scan_results where scan_id = $1", [scan.id])).toHaveLength(1);
    expect(subjects()).toContainEqual(expect.stringMatching(/^Scan complete: shop\.example — \d+\/100$/));
  });

  it("gives them a report that matches the site, and nobody else", async () => {
    const { score, findings } = await report();
    expect(score).toBeGreaterThan(0);
    expect(score).toBeLessThan(100);
    expect(findings.map((f) => f.check_id).sort()).toEqual(["headers.missing-critical", "tls.cert-expiring"]);
    expect(findings.every((f) => f.remediation)).toBe(true);
    expect(await open()).toEqual(["headers.missing-critical", "tls.cert-expiring"]);
    expect(await loadScanReport(client, BOB, (await scans())[0].id)).toMatchObject({ ok: false, status: 403 });
  });

  it("scans again when the plan says so, not before", async () => {
    await daysPass(5);
    expect(await schedule()).toBe(0);
    await daysPass(2);
    expect(await schedule()).toBe(1);
  });

  it("tells a fix from a new problem, and from a check that couldn't run", async () => {
    site.missing = ["referrer-policy"]; // one fixed, one new
    site.certDays = null; // the certificate couldn't be read
    await work();
    expect(await found()).toEqual({ "headers.missing-recommended": "new" });
    // Not seeing the certificate isn't proof that it was renewed.
    expect(await open()).toEqual(["headers.missing-recommended", "tls.cert-expiring"]);
  });

  it("closes the certificate problem once it has been seen to be fixed", async () => {
    site.certDays = 200;
    await daysPass(7);
    expect(await schedule()).toBe(1);
    await work();
    expect(await found()).toEqual({ "headers.missing-recommended": "unchanged" });
    expect(await open()).toEqual(["headers.missing-recommended"]);
  });

  it("tries again after a scan breaks down, and finishes it as the same scan", async () => {
    await daysPass(7);
    expect(await schedule()).toBe(1);
    const before = (await scans()).length;
    site.down = true;
    await work();
    expect((await jobs()).at(-1)).toMatchObject({ status: "pending", retry_count: 1 });
    expect((await scans()).at(-1)).toMatchObject({ status: "queued" });
    expect(await schedule()).toBe(0);

    site.down = false;
    await db.pool.query("update scan_jobs set run_after = now() where status = 'pending'");
    await work();
    expect((await jobs()).at(-1)).toMatchObject({ status: "completed" });
    expect(await scans()).toHaveLength(before + 1);
    expect((await scans()).at(-1)).toMatchObject({ status: "completed" });
  });

  it("gives up after two more tries, says so once, and scans again another night", async () => {
    await daysPass(7);
    expect(await schedule()).toBe(1);
    emails.length = 0;
    site.down = true;
    for (let i = 0; i < 3; i++) {
      await db.pool.query("update scan_jobs set run_after = now() where status = 'pending'");
      await work();
    }
    expect((await jobs()).at(-1)).toMatchObject({ status: "failed", retry_count: 2 });
    expect((await scans()).at(-1)).toMatchObject({ status: "failed" });
    expect(subjects()).toHaveLength(1);
    expect(await open()).toEqual(["headers.missing-recommended"]);
    site.down = false;
    expect(await schedule()).toBe(1);
    await work();
    expect((await scans()).at(-1)).toMatchObject({ status: "completed" });
  });

  it("runs a scan when they ask for one, and shows it on the screen they are waiting at", async () => {
    const asked = await call(runScan, ANN, { targetUrl: SITE });
    const { scanId } = asked.body;
    expect(await call(runScan, ANN, { scanId })).toMatchObject({ status: 202, body: { status: "queued" } });
    expect(await call(runScan, ANN, { scanId })).toMatchObject({ status: 202, body: { status: "queued" } }); // the page asking again
    expect((await jobs()).filter((j) => j.scan_id === scanId)).toMatchObject([{ scan_profile: "safe" }]);
    await work();
    const done = await call(runScan, ANN, { scanId });
    expect(done).toMatchObject({ status: 200, body: { status: "completed", score: (await report()).score } });
    expect(await call(runScan, BOB, { scanId })).toMatchObject({ status: 403 });
  });

  it("stops when the proof runs out, even for a scan already waiting", async () => {
    await daysPass(7);
    expect(await schedule()).toBe(1);
    const looked = site.scans.length;
    await db.pool.query("update verifications set expires_at = now() - interval '1 day' where owner = $1", [ANN]);
    await work();
    expect(site.scans).toHaveLength(looked);
    expect((await jobs()).at(-1)).toMatchObject({ status: "failed", failure_code: "ownership" });
    expect(await schedule()).toBe(0);
  });

  it("starts again when it is proved again, and stops when the plan ends", async () => {
    expect(await call(verifyOwnership, ANN, { action: "check", targetUrl: SITE })).toMatchObject({ body: { verified: true } });
    expect(await schedule()).toBe(1);
    await work();
    await daysPass(30);
    await db.pool.query("update subscriptions set status = 'cancelled' where owner = $1", [ANN]);
    expect(await schedule()).toBe(0);
  });

  it("never scanned for the customer who hadn't proved the site", async () => {
    expect(await jobs(BOB)).toEqual([]);
    expect(await scans(BOB)).toEqual([]);
  });
});
