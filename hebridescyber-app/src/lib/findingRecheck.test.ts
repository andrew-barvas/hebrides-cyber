import { beforeEach, describe, expect, it, vi } from "vitest";

// These cover what runs with active testing on; activeTesting.test.ts covers it off.
const activeTesting = vi.hoisted(() => ({ on: true }));
vi.mock("@/lib/activeTesting", async (original) => ({ ...(await original<typeof import("@/lib/activeTesting")>()), activeTestingEnabled: () => activeTesting.on }));

const m = vi.hoisted(() => ({ run: vi.fn(), fingerprint: vi.fn() }));
vi.mock("./scanExecution", () => ({ runExtendedTools: m.run }));
vi.mock("./scanners/fingerprint", () => ({ checkFingerprint: m.fingerprint }));

import { ACTIVE_TESTING_OFF_SINCE } from "./activeTesting";
import { executeFindingRecheck } from "./findingRecheck";
import { recheckTools, toolsForRecheck } from "./findingRetest";
import { leavingOut } from "./leftOut";
import { memoryDb } from "./threatWatch/testDb";
import { HaltController, runWithHalt } from "./toolHalt";

const ID = "nuclei.finding:old-login";
const URL_ = "https://shop.test/";
const row = (check_id: string, over = {}) => ({ id: check_id, owner: "o1", target_host: "shop.test", check_id, resolved_at: null, last_seen_at: "2026-12-01T00:00:00Z", last_scan_id: "s0", ...over });
const seed = (over = {}) =>
  memoryDb({
    scans: [{ id: "s1", status: "running" }],
    scan_jobs: [{ id: "j1", status: "running" }],
    finding_lifecycle: [row(ID), row("nuclei.finding:other"), row(ID, { id: "theirs", owner: "o2" })],
    repo_connections: [],
    tool_kill_switches: [],
    ...over,
  });
const job = { id: "j1", owner: "o1", target_url: URL_ };
const plan = { checkIds: [ID], tools: ["nuclei" as const], profile: "full" as const };
const outcomeOf = (db: ReturnType<typeof seed>) => db.rows("scan_jobs")[0].retest_outcome;
const lifecycle = (db: ReturnType<typeof seed>, id = ID) => db.rows("finding_lifecycle").find((r) => r.id === id)!;
const ran = (status: string, findings: unknown[] = []) => m.run.mockResolvedValue({ extended: { nuclei: { status } }, findings, supersedesReconSubdomains: false });

beforeEach(() => {
  m.fingerprint.mockReset().mockResolvedValue({ status: "checked", technologies: [{ name: "WordPress" }] });
  m.run.mockReset();
  ran("completed");
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("executeFindingRecheck", () => {
  it("runs only the tool that found it, as the site's own profile runs it", async () => {
    const db = seed();
    expect(await executeFindingRecheck(db.client, job, "s1", plan)).toEqual({ ok: true, outcome: "fixed" });
    const args = m.run.mock.calls[0];
    expect(Object.entries(args[4]).filter(([, on]) => on)).toEqual([["nuclei", true]]);
    expect(args[3]).toEqual(["WordPress"]);
    expect(args[8]).toBe(false);
    await executeFindingRecheck(seed().client, job, "s1", { ...plan, profile: "exposure" });
    expect(m.run.mock.calls[1][8]).toBe(true);
  });

  it("closes that finding and nothing else when it's gone", async () => {
    const db = seed();
    await executeFindingRecheck(db.client, job, "s1", plan);
    expect(lifecycle(db).resolved_at).toBeTruthy();
    expect(lifecycle(db).last_scan_id).toBe("s0");
    expect(lifecycle(db, "nuclei.finding:other").resolved_at).toBeNull();
    expect(lifecycle(db, "theirs").resolved_at).toBeNull();
    expect(db.rows("scans")[0].status).toBe("rechecked");
    expect(db.rows("scan_results")).toEqual([]);
    expect(outcomeOf(db)).toBe("fixed");
  });

  it("records that it is still there, so a claimed fix is shown to have failed", async () => {
    ran("completed", [{ checkId: ID, severity: "high", title: "t", detail: "d" }]);
    const db = seed();
    expect(await executeFindingRecheck(db.client, job, "s1", plan)).toEqual({ ok: true, outcome: "still_present" });
    expect(lifecycle(db).resolved_at).toBeNull();
    expect(Date.parse(lifecycle(db).last_seen_at as string)).toBeGreaterThan(Date.parse("2026-12-01T00:00:00Z"));
  });

  it("records nothing when the recheck is stopped while its tools run", async () => {
    const db = seed();
    const controller = new HaltController();
    m.run.mockImplementation(async () => {
      controller.halt("the engagement for this target was stopped");
      return { extended: { nuclei: { status: "completed" } }, findings: [], supersedesReconSubdomains: false };
    });
    const result = await runWithHalt(controller, () => executeFindingRecheck(db.client, job, "s1", plan));
    expect(result).toEqual({ ok: false, error: "Testing was stopped part-way: the engagement for this target was stopped" });
    expect(lifecycle(db).resolved_at).toBeNull();
    expect(db.rows("scans")[0].status).toBe("running");
    expect(outcomeOf(db)).toBeUndefined();
  });

  describe("on a site with a list of pages never to visit", () => {
    const held = <T>(fn: () => Promise<T>) => leavingOut({ host: "shop.test", paths: ["/admin"], since: "2026-12-15T00:00:00Z" }, fn);
    const ZAP = "zap.alert:Old script";
    const zap = { checkIds: [ZAP], tools: ["zap" as const], profile: "full" as const };
    const zapSaw = () => m.run.mockResolvedValue({ extended: { zap: { status: "completed" } }, findings: [], supersedesReconSubdomains: false });

    it("doesn't start a tool that can't keep to it, or look for a worker that could", async () => {
      const db = seed();
      expect(await held(() => executeFindingRecheck(db.client, job, "s1", plan))).toEqual({ ok: true, outcome: "not_checked" });
      expect(m.run).not.toHaveBeenCalled();
      expect(lifecycle(db).resolved_at).toBeNull();
    });
    it("doesn't call it fixed when it may have been on one of those pages", async () => {
      zapSaw();
      const db = seed({ finding_lifecycle: [row(ZAP)] });
      expect(await held(() => executeFindingRecheck(db.client, job, "s1", zap))).toEqual({ ok: true, outcome: "not_checked" });
      expect(lifecycle(db, ZAP).resolved_at).toBeNull();
    });
    it("does when it was seen since the list began, and now isn't", async () => {
      zapSaw();
      const db = seed({ finding_lifecycle: [row(ZAP, { last_seen_at: "2026-12-20T00:00:00Z" })] });
      expect(await held(() => executeFindingRecheck(db.client, job, "s1", zap))).toEqual({ ok: true, outcome: "fixed" });
    });
  });

  it("never calls a tool that failed a fix", async () => {
    ran("error");
    const db = seed();
    expect(await executeFindingRecheck(db.client, job, "s1", plan)).toEqual({ ok: true, outcome: "not_checked" });
    expect(lifecycle(db)).toMatchObject({ resolved_at: null, last_seen_at: "2026-12-01T00:00:00Z" });
  });

  it.each([
    ["can't be read", { status: "error", note: "timeout" }],
    ["answers with an error page", { status: "checked", technologies: [], httpStatus: 503 }],
  ])("doesn't run at all when the site %s: a tool that saw nothing would look like a fix", async (_why, page) => {
    m.fingerprint.mockResolvedValue(page);
    const db = seed();
    expect(await executeFindingRecheck(db.client, job, "s1", plan)).toEqual({ ok: true, outcome: "not_checked" });
    expect(m.run).not.toHaveBeenCalled();
    expect(lifecycle(db).resolved_at).toBeNull();
  });

  it("asks for another worker when this one doesn't have the tool, then gives up honestly", async () => {
    ran("not_configured");
    const db = seed();
    expect(await executeFindingRecheck(db.client, job, "s1", plan)).toMatchObject({ ok: false, temporary: true });
    expect(outcomeOf(db)).toBeUndefined();
    expect(await executeFindingRecheck(db.client, { ...job, retry_count: 2 }, "s1", plan)).toEqual({ ok: true, outcome: "not_checked" });
  });

  it("respects a tool an admin has switched off, and stops when it can't tell", async () => {
    const off = seed({ tool_kill_switches: [{ tool_name: "nuclei", disabled: true }] });
    expect(await executeFindingRecheck(off.client, job, "s1", plan)).toEqual({ ok: true, outcome: "not_checked" });
    const unknown = seed();
    unknown.fail({ table: "tool_kill_switches", op: "select", message: "down" });
    expect(await executeFindingRecheck(unknown.client, job, "s1", plan)).toMatchObject({ ok: false });
    expect(m.run).not.toHaveBeenCalled();
  });

  it("checks code findings against the site's own repository, and says so when none is linked", async () => {
    const code = { checkIds: ["sast.rule"], tools: ["sast" as const], profile: "full" as const };
    expect(await executeFindingRecheck(seed().client, job, "s1", code)).toEqual({ ok: true, outcome: "not_checked" });
    expect(m.run).not.toHaveBeenCalled();
    m.run.mockResolvedValue({ extended: { sast: { status: "completed" } }, findings: [] });
    const db = seed({ repo_connections: [{ id: "r", owner: "o1", github_repo: "a/b", target_host: "shop.test", connected_at: "2026-01-01T00:00:00Z" }] });
    expect(await executeFindingRecheck(db.client, job, "s1", code)).toEqual({ ok: true, outcome: "fixed" });
    expect(m.run.mock.calls[0][1]).toBe("a/b");
  });

  it("fails, and can be tried again, when the result can't be saved", async () => {
    const db = seed();
    db.fail({ table: "finding_lifecycle", op: "update", message: "down" });
    expect(await executeFindingRecheck(db.client, job, "s1", plan)).toMatchObject({ ok: false });
    expect(db.rows("scans")[0].status).toBe("running");
    expect(outcomeOf(db)).toBeUndefined();
  });
});

describe("a customer's own check (custom-nuclei:<template>)", () => {
  const OWN = "custom-nuclei:internal-admin";
  const recheck = async (customNuclei: unknown, findings: unknown[] = []) => {
    m.run.mockResolvedValue({ extended: { nuclei: { status: "completed" }, customNuclei }, findings, supersedesReconSubdomains: false });
    const db = seed({ finding_lifecycle: [row(OWN)] });
    const result = await executeFindingRecheck(db.client, job, "s1", { ...plan, checkIds: [OWN], tools: toolsForRecheck([OWN], "full") });
    return { result, resolved: Boolean(lifecycle(db, OWN).resolved_at) };
  };

  it("is rechecked by nuclei alone", () => {
    expect(recheckTools([OWN])).toEqual(["nuclei"]);
  });

  it.each([
    ["its template ran and matched nothing", { status: "completed", templatesRun: ["internal-admin"] }, [], "fixed"],
    ["its template still matches", { status: "completed", templatesRun: ["internal-admin"] }, [{ checkId: OWN }], "still_present"],
    ["the custom checks failed", { status: "error", note: "x" }, [], "not_checked"],
    ["its template wasn't among those run", { status: "completed", templatesRun: ["another"] }, [], "not_checked"],
    ["the scan kept no record of them", undefined, [], "not_checked"],
  ])("when %s", async (_when, record, findings, outcome) => {
    expect(await recheck(record, findings)).toEqual({ result: { ok: true, outcome }, resolved: outcome === "fixed" });
  });
});

describe("executeFindingRecheck: active testing switched off", () => {
  const recheck = async (last_seen_at: string) => {
    activeTesting.on = false;
    try {
      m.run.mockResolvedValue({ extended: { nuclei: { status: "completed", activeTestingOff: true } }, findings: [], supersedesReconSubdomains: false });
      const db = seed({ finding_lifecycle: [row(ID, { last_seen_at })] });
      return { result: await executeFindingRecheck(db.client, job, "s1", plan), resolved: lifecycle(db).resolved_at };
    } finally {
      activeTesting.on = true;
    }
  };

  it("doesn't call a finding fixed when only an active run may have seen it", async () => {
    expect(await recheck("2026-12-01T00:00:00Z")).toEqual({ result: { ok: true, outcome: "not_checked" }, resolved: null });
  });

  it("does when a passive run saw it before and no longer does", async () => {
    vi.useFakeTimers({ now: Date.parse(ACTIVE_TESTING_OFF_SINCE) + 86_400_000, toFake: ["Date"] });
    const { result, resolved } = await recheck(new Date(Date.parse(ACTIVE_TESTING_OFF_SINCE) + 1000).toISOString());
    expect(result).toEqual({ ok: true, outcome: "fixed" });
    vi.useRealTimers();
    expect(resolved).toBeTruthy();
  });
});
