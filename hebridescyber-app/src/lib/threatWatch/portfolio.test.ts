import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadPortfolio, loadPortfolioMetrics } from "./portfolio";
import { cellAnswer, countText, overdueText, portfolioCsv, tallyText, tallyThreat, type Portfolio } from "./portfolioView";
import { portfolioSectionHtml } from "./portfolioSection";
import { loadPortfolioSection, sectionStandsAlone } from "./portfolioSectionLoad";
import { memoryDb, type MemoryDb } from "./testDb";

const NOW = new Date("2026-12-16T12:00:00Z");
const day = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const snapshot = (slug: string, name: string, severity: string, rules: unknown[] = [{ id: "r", source: "web_tech" }]) => ({
  schema: 1, version: 1, publishedAt: day(20), changeNote: null, slug, name, severity, summary: "", affectedText: "", fixText: "", mitigationText: null, blogSlug: null,
  disclosedAt: null, cves: ["CVE-2026-1111"], rules, safeChecks: [], guidance: { fix: [], afterPatch: [] }, sources: [],
});
const summary = (owner: string, threat_id: string, n: Partial<Record<"exposed" | "possibly" | "not_seen" | "error" | "fixed" | "check_failed", number>>) => ({
  owner, threat_id, exposed: 0, possibly: 0, not_seen: 0, error: 0, fixed: 0, check_failed: 0, updated_at: day(1), ...n,
});
const exposure = (id: string, owner: string, threat_id: string, more: Record<string, unknown> = {}) => ({
  id, owner, threat_id, asset_id: `asset-${owner}`, verdict: "exposed", status: "open", assignee: null, first_seen_at: day(18), first_alerted_at: day(18), patched_at: null, verified_at: null,
  due_at: day(4), accepted_until: null, last_changed_at: day(18), last_checked_at: day(1), check_error: null, ...more,
});

let db: MemoryDb;
beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.spyOn(console, "error").mockImplementation(() => {});
  db = memoryDb({
    users: ["msp", "pro", "basic", "lapsed", "stranger"].map((id) => ({ id, email: `${id}@example.test`, is_admin: false })),
    subscriptions: [
      { owner: "msp", plan: "agency", status: "active" },
      { owner: "pro", plan: "pro", status: "active" },
      { owner: "basic", plan: "basic", status: "active" },
      { owner: "lapsed", plan: "pro", status: "cancelled" },
      { owner: "stranger", plan: "pro", status: "active" },
    ],
    teams: ["pro", "basic", "lapsed", "stranger"].map((o) => ({ id: `team-${o}`, owner_id: o })),
    team_members: [
      { team_id: "team-pro", user_id: "msp", role: "auditor" },
      { team_id: "team-basic", user_id: "msp", role: "admin" },
      { team_id: "team-lapsed", user_id: "msp", role: "member" },
      { team_id: "team-stranger", user_id: "someone-else", role: "member" },
    ],
    threats: [
      { id: "t1", slug: "big-one", status: "published", current_version: 1, published_at: day(20) },
      { id: "t2", slug: "other", status: "published", current_version: 1, published_at: day(20) },
      { id: "t3", slug: "manual", status: "published", current_version: 1, published_at: day(20) },
      { id: "t4", slug: "gone", status: "retired", current_version: 1, published_at: day(20) },
    ],
    threat_versions: [
      { threat_id: "t1", version: 1, snapshot: snapshot("big-one", "Big one", "high") },
      { threat_id: "t2", version: 1, snapshot: snapshot("other", "Other", "critical") },
      { threat_id: "t3", version: 1, snapshot: snapshot("manual", "Manual", "medium", []) },
      { threat_id: "t4", version: 1, snapshot: snapshot("gone", "Gone", "high") },
    ],
    threat_cves: [{ threat_id: "t1", kev_date_added: day(19) }],
    threat_owner_summaries: [
      summary("pro", "t1", { exposed: 2, error: 1 }),
      summary("pro", "t2", { not_seen: 3 }),
      summary("pro", "t4", { exposed: 9 }),
      summary("basic", "t1", { possibly: 1, check_failed: 1 }),
      summary("lapsed", "t1", { exposed: 5 }),
      summary("stranger", "t1", { exposed: 7 }),
    ],
    threat_assets: ["pro", "basic", "stranger"].map((o) => ({ id: `asset-${o}`, owner: o, kind: "web_host", label: `${o}.test` })),
    threat_exposures: [
      exposure("e1", "pro", "t1"),
      exposure("e2", "pro", "t1", { status: "risk_accepted" }),
      exposure("e3", "pro", "t1", { due_at: new Date(NOW.getTime() + 86_400_000).toISOString() }),
      exposure("e4", "pro", "t2", { status: "verified_fixed", verdict: "not_seen", patched_at: day(10), verified_at: day(8) }),
      exposure("e5", "basic", "t1"),
      exposure("e6", "stranger", "t1"),
    ],
    threat_exposure_events: [
      { id: 1, exposure_id: "e4", at: day(18), kind: "opened", from_value: null, to_value: "open" },
      { id: 2, exposure_id: "e4", at: day(8), kind: "verified", from_value: "patched_unverified", to_value: "verified_fixed" },
    ],
  });
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const load = (opts = {}) => loadPortfolio(db.client, "msp", { now: NOW, ...opts });
const client = (p: Portfolio, ownerId: string) => p.clients.find((c) => c.ownerId === ownerId)!;
const threat = (p: Portfolio, slug: string) => p.threats.find((t) => t.slug === slug)!;

describe("loadPortfolio", () => {
  it("has the caller's own account and every team they're on, and nobody else", async () => {
    const p = await load();
    expect(p.clients.map((c) => c.ownerId).sort()).toEqual(["basic", "lapsed", "msp", "pro"]);
    expect(JSON.stringify(p)).not.toContain("stranger");
    expect(client(p, "pro")).toMatchObject({ label: "pro@example.test", role: "auditor", canAct: false, own: false });
    expect(client(p, "basic")).toMatchObject({ canAct: true });
    expect(client(p, "msp")).toMatchObject({ own: true, label: "Your account" });
  });

  it("counts published threats only, with overdue from deadlines still running, worst client first", async () => {
    const p = await load();
    expect(p.clients[0].ownerId).toBe("pro");
    expect(p.threats.map((t) => t.slug)).toEqual(["big-one", "other", "manual"]);
    const pro = client(p, "pro");
    expect(pro.cells["big-one"]).toMatchObject({ exposed: 2, couldntCheck: 1, overdue: 1 });
    expect(pro.cells.gone).toBeUndefined();
    expect(pro.totals).toEqual({ exposed: 2, possibly: 0, couldntCheck: 1, checkFailed: 0, overdue: 1, threatsExposed: 1, unchecked: 0, checked: 2 });
  });

  it("shows each client what its own plan includes", async () => {
    const p = await load();
    const basic = client(p, "basic");
    expect(basic).toMatchObject({ access: "counts", overdue: "plan" });
    expect([countText(basic, (t) => t.possibly), overdueText(basic), overdueText(basic, threat(p, "big-one"))]).toEqual(["1", "On Pro and above", "On Pro and above"]);
    const lapsed = client(p, "lapsed");
    expect(lapsed).toMatchObject({ access: "none", cells: {}, totals: null });
    expect([countText(lapsed, (t) => t.exposed), overdueText(lapsed), cellAnswer(lapsed, threat(p, "big-one")).text]).toEqual(Array(3).fill("Not on a paid plan"));
  });

  it("a threat or client nobody has checked yet says so, never 0", async () => {
    const p = await load();
    const own = client(p, "msp");
    expect([countText(own, (t) => t.exposed), overdueText(own), overdueText(own, threat(p, "other"))]).toEqual(Array(3).fill("Not checked yet"));
    expect(cellAnswer(own, threat(p, "manual")).text).toBe("No automatic check yet");
    expect(client(p, "basic").totals).toMatchObject({ checked: 1, unchecked: 1 });
  });

  it.each([
    ["threat_owner_summaries", (p: Portfolio) => [countText(client(p, "pro"), (t) => t.exposed), overdueText(client(p, "pro")), cellAnswer(client(p, "pro"), threat(p, "big-one")).text]],
    ["subscriptions", (p: Portfolio) => [countText(client(p, "pro"), (t) => t.exposed), overdueText(client(p, "pro")), cellAnswer(client(p, "pro"), threat(p, "big-one")).text]],
    ["threat_exposures", (p: Portfolio) => [overdueText(client(p, "pro")), overdueText(client(p, "pro"), threat(p, "big-one"))]],
  ])("says Couldn't check, never 0, when %s can't be read", async (table, texts) => {
    db.fail({ table, op: "select", message: "boom" });
    const p = await load();
    for (const text of texts(p)) expect(text).toBe("Couldn't check");
    expect(portfolioCsv(p)).toContain("Couldn't check");
  });

  it.each(["team_members", "teams"])("says the clients are missing when %s can't be read", async (table) => {
    db.fail({ table, op: "select", message: "boom" });
    const p = await load();
    expect(p.clientsRead).toBe(false);
    expect(p.clients.map((c) => c.ownerId)).toEqual(["msp"]);
  });

  it("fails as a whole only when the threats can't be read", async () => {
    db.fail({ table: "threats", op: "select", message: "boom" });
    await expect(load()).rejects.toThrow("boom");
  });

  it("one client's failed batch doesn't take the others down", async () => {
    for (let i = 0; i < 60; i++) {
      db.rows("teams").push({ id: `tm${i}`, owner_id: `c${i}` });
      db.rows("team_members").push({ team_id: `tm${i}`, user_id: "msp", role: "member" });
      db.rows("subscriptions").push({ owner: `c${i}`, plan: "pro", status: "active" });
    }
    db.fail({ table: "threat_owner_summaries", op: "select", message: "boom", once: true });
    const p = await load();
    expect(p.clients).toHaveLength(64);
    const unread = p.clients.filter((c) => c.access !== "none" && !c.countsRead).length;
    expect(unread).toBeGreaterThan(0);
    expect(unread).toBeLessThan(63);
    expect(client(p, "c1").label).toBe("Account c1");
  });

  it("on two of one owner's teams, shows them once, with the role that can act", async () => {
    db.rows("teams").push({ id: "team-pro-2", owner_id: "pro" });
    db.rows("team_members").push({ team_id: "team-pro-2", user_id: "msp", role: "developer" });
    const p = await load();
    expect(p.clients.filter((c) => c.ownerId === "pro")).toMatchObject([{ canAct: true }]);
  });
});

describe("the words for one threat", () => {
  it("tallies clients, and never calls silence safe", async () => {
    const p = await load();
    const big = threat(p, "big-one");
    expect(tallyThreat(big, p.clients)).toEqual({ exposed: 1, possibly: 1, couldntCheck: 0, overdue: 1, unchecked: 1, notSeen: 0, noPlan: 1 });
    expect(tallyText(big, tallyThreat(big, p.clients))).toBe("1 account exposed, 1 account possibly exposed, 1 account past the deadline, 1 account not checked yet, 1 account without a paid plan.");
    expect(tallyText(threat(p, "other"), tallyThreat(threat(p, "other"), [client(p, "pro")]))).toMatch(/isn't proof/);
    expect(tallyText(threat(p, "manual"), tallyThreat(threat(p, "manual"), [client(p, "pro")]))).toBe("We can't check for this threat automatically yet.");
    expect(tallyText(big, tallyThreat(big, []))).toBe("Nothing to check on any account yet.");
  });

  it("reads each answer off the counts, worst first", async () => {
    const p = await load();
    const pro = client(p, "pro");
    const big = threat(p, "big-one");
    const zero = { exposed: 0, possibly: 0, notSeen: 0, couldntCheck: 0, checkFailed: 0, fixed: 0, overdue: 0, updatedAt: day(1) };
    const answer = (n: Partial<typeof zero>) => cellAnswer({ ...pro, cells: { "big-one": { ...zero, ...n } } }, big).answer;
    expect([answer({ exposed: 1, possibly: 1 }), answer({ possibly: 1, couldntCheck: 1 }), answer({ couldntCheck: 1, notSeen: 4 }), answer({ notSeen: 1 }), answer({})]).toEqual(["exposed", "possibly_exposed", "error", "not_seen", "none"]);
  });
});

describe("portfolioCsv", () => {
  it("has a row per client and threat, and can't run as a formula", async () => {
    db.rows("users").find((u) => u.id === "pro")!.email = "=cmd|'/c calc'!A1";
    (db.rows("threat_versions")[0].snapshot as { name: string }).name = "+Big, one";
    const p = await load();
    const lines = portfolioCsv(p).trimEnd().split("\r\n");
    expect(lines).toHaveLength(1 + 4 * 3);
    expect(lines[1].startsWith(`'=cmd|'/c calc'!A1,Read only,"'+Big, one",high,CVE-2026-1111,Exposed,2,0,0,1,0,0,1,`)).toBe(true);
    expect(lines.slice(1).every((l) => !/^[=+\-@]/.test(l))).toBe(true);
    expect(lines.find((l) => l.startsWith("lapsed@"))).toContain("Not on a paid plan");
  });
});

describe("loadPortfolioMetrics", () => {
  const metrics = (opts = {}) => loadPortfolioMetrics(db.client, "msp", { now: NOW, ...opts });

  it("pools each client's fixes from the event log, and leaves out what a plan doesn't include", async () => {
    const m = await metrics();
    const of = (id: string) => m.clients.find((c) => c.ownerId === id);
    expect(of("pro")).toMatchObject({ state: "ok", metrics: { threats: 2, total: 4, fixed: 1, accepted: 1, open: 2, within14: 1, late: 3, medianTimeToFixMs: 10 * 86_400_000 } });
    expect(of("basic")).toMatchObject({ state: "plan", metrics: null });
    expect(of("lapsed")).toBeUndefined();
    expect(of("stranger")).toBeUndefined();
    expect(of("msp")).toMatchObject({ state: "ok", metrics: { total: 0, medianTimeToAlertMs: null } });
    expect(m.overall).toMatchObject({ total: 4, fixed: 1 });
  });

  it("a client whose record can't be read is unread, not fixed in no time", async () => {
    db.fail({ table: "threat_exposure_events", op: "select", message: "boom" });
    const m = await metrics();
    expect(m.clients.find((c) => c.ownerId === "pro")).toMatchObject({ state: "unread", metrics: null });
    expect(m.overall).toBeNull();
  });

  it("won't average an incomplete read", async () => {
    for (let i = 0; i < 5000; i++) db.rows("threat_exposures").push(exposure(`x${i}`, "pro", "t1"));
    const m = await metrics();
    expect(m.clients.find((c) => c.ownerId === "pro")?.state).toBe("unread");
    // The large client's batch-mates keep theirs.
    expect(m.clients.find((c) => c.ownerId === "msp")?.state).toBe("ok");
  });
});

describe("the portfolio report's section", () => {
  const section = (scope: "all" | "own" = "all") => loadPortfolioSection(db.client, "msp", scope, NOW);

  it("names the exposed accounts, escapes them, and none of our products", async () => {
    db.rows("users").find((u) => u.id === "pro")!.email = "<b>pro</b>@example.test";
    const html = portfolioSectionHtml(await section());
    expect(html).toContain("Major threats across your accounts");
    expect(html).toContain("Exposed: &lt;b&gt;pro&lt;/b&gt;@example.test");
    expect(html).toContain("1 of 4 affected assets confirmed fixed, 1 within 14 days of being found, typically 10 days after the first alert.");
    expect(html).not.toMatch(/Threat Watch|Hebrides|\bsafe\b/i);
    expect(html).not.toContain("stranger");
  });

  it("with an API key covers the caller's own account only, and says so", async () => {
    const s = await section("own");
    expect(s).toMatchObject({ ok: true, portfolio: { clients: [{ ownerId: "msp" }] } });
    const html = portfolioSectionHtml(s);
    expect(html).toContain("requested with an API key");
    expect(html).not.toContain("pro@example.test");
    expect(sectionStandsAlone(s)).toBe(false);
    expect(sectionStandsAlone(await section())).toBe(true);
  });

  it("says what it couldn't read, and is left out only when the feature is off", async () => {
    db.fail({ table: "threat_exposure_events", op: "select", message: "boom", once: true });
    expect(portfolioSectionHtml(await section())).toMatch(/<td>Couldn't check<\/td>/);
    db.fail({ table: "threat_exposure_events", op: "select", message: "boom", once: true });
    expect(portfolioSectionHtml(await section())).toContain("We couldn't read the fix times of 2 accounts, so they aren't in the yearly totals.");
    db.fail({ table: "team_members", op: "select", message: "boom" });
    const missing = await section();
    expect(portfolioSectionHtml(missing)).toContain("so only your own is shown");
    expect(sectionStandsAlone(missing)).toBe(true);
    db.fail({ table: "threats", op: "select", message: "boom" });
    const unread = await section();
    expect(unread).toEqual({ ok: false });
    expect(portfolioSectionHtml(unread)).toContain("That doesn't mean nothing was found");
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect(await section()).toBeNull();
    expect(portfolioSectionHtml(null)).toBe("");
    expect(sectionStandsAlone(null)).toBe(false);
  });

  it("with nothing on the board says so", async () => {
    db.tables.threats = [];
    expect(portfolioSectionHtml(await section())).toContain("No major threats are listed right now.");
  });
});
