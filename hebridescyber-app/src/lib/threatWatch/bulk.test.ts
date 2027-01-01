// Bulk actions, tags, asset details and mitigations over the in-memory
// database, with the real single-row functions behind them.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createTag, deleteTag, findTag, listTags } from "../assetRegister/tags";
import { editContext } from "./assetContext";
import { registerAssets } from "./registerAssets";
import { BULK_MAX, BULK_TICKET_MAX, bulkSchema, runBulk, type BulkAction } from "./bulk";
import { addMitigation, MAX_ACTIVE_MITIGATIONS, removeMitigation } from "./mitigations";
import { memoryDb, type MemoryDb } from "./testDb";

// The tracker and its API are faked only where a test asks; otherwise the real ones run.
const fake = vi.hoisted(() => ({ tracker: null as null | ((...a: unknown[]) => unknown), create: null as null | ((...a: unknown[]) => unknown) }));
vi.mock("../email", async (orig) => ({ ...(await orig<typeof import("../email")>()), sendEmail: vi.fn(async () => ({ ok: true })) }));
vi.mock("./threatTickets", async (orig) => {
  const real = await orig<typeof import("./threatTickets")>();
  return {
    ...real,
    threatTracker: (...a: Parameters<typeof real.threatTracker>) => (fake.tracker ? fake.tracker(...a) : real.threatTracker(...a)),
    createThreatTicket: (...a: Parameters<typeof real.createThreatTicket>) => (fake.create ? fake.create(...a) : real.createThreatTicket(...a)),
  };
});

const id = (n: number) => `${String(n).padStart(8, "0")}-0000-4000-8000-000000000000`;
const OWNER = id(9001), DEV = id(9002), OUTSIDER = id(9003), TAG = id(8001);
const NOW = new Date("2026-12-16T12:00:00Z");
const UNTIL = "2027-01-10T12:00:00.000Z";
let db: MemoryDb;

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.spyOn(console, "error").mockImplementation(() => {});
  db = memoryDb({
    users: [OWNER, DEV, OUTSIDER].map((u) => ({ id: u, email: `${u}@example.test` })),
    teams: [{ id: "team", owner_id: OWNER }],
    team_members: [{ team_id: "team", user_id: DEV, role: "developer" }],
    threat_assets: Array.from({ length: 100 }, (_, i) => ({ id: `a${i}`, owner: OWNER, kind: "web_host", asset_key: `s${i}.example`, label: `s${i}.example` })),
    threat_exposures: Array.from({ length: 100 }, (_, i) => ({
      id: id(i), owner: OWNER, threat_id: "t1", asset_id: `a${i}`, verdict: "exposed", confidence: "high", status: "open", assignee: null, patched_at: null, last_changed_at: "then",
    })),
    threats: [],
    account_tags: [{ id: TAG, owner: OWNER, name: "Finance" }],
    threat_risk_acceptances: [],
  });
});
afterEach(() => {
  fake.tracker = null;
  fake.create = null;
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const all = Array.from({ length: 100 }, (_, i) => id(i));
const run = (action: unknown, over: Partial<Parameters<typeof runBulk>[1]> = {}) =>
  runBulk(db.client, { ownerId: OWNER, actorId: DEV, role: "developer", action: bulkSchema.parse(action) as BulkAction, now: NOW, ...over });
const audits = (action: string) => db.rows("audit_logs").filter((a) => a.action === action);

describe("100 rows", () => {
  it("assign writes 100 audit rows and 100 history events, and one that ties them together", async () => {
    expect(await run({ action: "assign", ids: all, assignee: DEV })).toMatchObject({ ok: true, changed: 100, failed: 0 });
    expect(db.rows("threat_exposures").every((e) => e.assignee === DEV)).toBe(true);
    const rows = audits("threat_exposure.assigned");
    expect(rows).toHaveLength(100);
    expect(new Set(rows.map((a) => a.resource_id)).size).toBe(100);
    expect(rows.every((a) => a.owner === OWNER && a.actor === DEV)).toBe(true);
    expect(db.rows("threat_exposure_events")).toHaveLength(100);
    expect(audits("threat_exposure.bulk_action")).toHaveLength(1);
    // Again: nothing to change, so nothing more is recorded per row.
    expect(await run({ action: "assign", ids: all, assignee: DEV })).toMatchObject({ changed: 0, failed: 0 });
    expect(audits("threat_exposure.assigned")).toHaveLength(100);
  });

  it("a risk request asks 100 times and approves none", async () => {
    expect(await run({ action: "request_risk", ids: all, reason: "Waiting on the vendor's fix.", until: UNTIL })).toMatchObject({ changed: 100, failed: 0 });
    expect(audits("threat_risk.requested")).toHaveLength(100);
    expect(db.rows("threat_exposures").every((e) => e.status === "risk_requested")).toBe(true);
    expect(db.rows("threat_risk_acceptances").every((r) => r.decision === null)).toBe(true);
  });

  it("a \"not affected\" request is the owner's or an admin's, asks 100 times and approves none", async () => {
    const statement = { action: "request_not_affected", ids: all, justification: "component_not_present", detail: "None of these run the affected product." };
    expect(await run(statement)).toMatchObject({ changed: 0, failed: 100 });
    expect(db.rows("threat_exposures").every((e) => e.status === "open")).toBe(true);
    expect(await run(statement, { actorId: OWNER, role: "owner" })).toMatchObject({ changed: 100, failed: 0 });
    expect(audits("threat_risk.not_affected_requested")).toHaveLength(100);
    expect(db.rows("threat_exposures").every((e) => e.status === "risk_requested")).toBe(true);
    expect(db.rows("threat_risk_acceptances").every((r) => r.kind === "not_affected" && r.decision === null)).toBe(true);
  });

  it("tickets need a tracker connected first", async () => {
    expect(await run({ action: "create_ticket", ids: all.slice(0, 3) })).toMatchObject({ ok: false, status: 409, code: "no_integration" });
    expect(db.rows("ticket_links")).toHaveLength(0);
  });

  it("with a tracker connected, makes each ticket once and says which couldn't be made", async () => {
    const ready = { integration: { provider: "jira" } };
    fake.tracker = async () => ready;
    fake.create = async (_s: unknown, a: unknown) => {
      const { exposureId, tracker } = a as { exposureId: string; tracker: unknown };
      expect(tracker).toBe(ready);
      if (exposureId === id(1)) return { ok: true, created: false, issueKey: "SEC-1", issueUrl: "u" };
      if (exposureId === id(2)) return { ok: false, status: 502, error: "Jira refused the ticket.", code: "tracker_refused" };
      if (exposureId === id(3)) return { ok: false, status: 500, error: "relation ticket_links leaked" };
      return { ok: true, created: true, issueKey: "SEC-9", issueUrl: "u" };
    };
    const r = await run({ action: "create_ticket", ids: [id(0), id(1), id(2), id(3), id(9999)] });
    expect(r).toMatchObject({ ok: true, changed: 1, failed: 3 });
    const rows = (r as { results: Array<{ id: string; ok: boolean; changed?: boolean; error?: string }> }).results;
    expect(rows.find((x) => x.id === id(1))).toMatchObject({ ok: true, changed: false });
    expect(rows.find((x) => x.id === id(2))).toMatchObject({ ok: false, error: "Jira refused the ticket." });
    expect(rows.find((x) => x.id === id(3))!.error).not.toContain("leaked");
    expect(rows.find((x) => x.id === id(9999))).toMatchObject({ ok: false, error: "Exposure not found" });
    fake.tracker = async () => ({ ok: false, status: 500, error: "boom" });
    expect(await run({ action: "create_ticket", ids: [id(0)] })).toMatchObject({ ok: false, status: 500 });
  });

  it("a tag goes on 100 assets, each on its own record", async () => {
    expect(await run({ action: "tag_add", ids: all, tag: TAG })).toMatchObject({ changed: 100, failed: 0 });
    expect(audits("asset.tagged")).toHaveLength(100);
    expect(db.rows("asset_tags")).toHaveLength(100);
    expect(await run({ action: "tag_remove", ids: all, tag: TAG })).toMatchObject({ changed: 100 });
    expect(audits("asset.untagged")).toHaveLength(100);
    expect(db.rows("asset_tags")).toHaveLength(0);
  });
});

describe("telling the person it's assigned to", () => {
  it("is one message for all of them, and none for what they already had or gave themselves", async () => {
    const { sendEmail } = await import("../email");
    const mail = vi.mocked(sendEmail);
    mail.mockClear();
    await run({ action: "assign", ids: [id(0), id(1), id(2)], assignee: DEV }, { actorId: OWNER, role: "owner" });
    expect(mail).toHaveBeenCalledTimes(1);
    expect(mail.mock.calls[0][0]).toMatchObject({ to: `${DEV}@example.test`, subject: "3 threat exposures assigned to you" });
    expect(mail.mock.calls[0][0].html).toContain(`/dashboard/threats/exposures?account=${OWNER}&amp;assignee=${DEV}`);
    expect(db.rows("notices")).toMatchObject([{ person: DEV, owner: OWNER, kind: "assigned", title: "3 threat exposures assigned to you" }]);
    await run({ action: "assign", ids: [id(0), id(1)], assignee: DEV }, { actorId: OWNER, role: "owner" });
    await run({ action: "assign", ids: [id(5)], assignee: DEV });
    await run({ action: "assign", ids: [id(0)], assignee: null });
    expect(mail).toHaveBeenCalledTimes(1);
    expect(db.rows("notices")).toHaveLength(1);
  });
});

describe("limits", () => {
  it("takes at most 100, and at most 25 for a check", () => {
    const ok = (action: unknown) => bulkSchema.safeParse(action).success;
    expect(BULK_MAX).toBe(100);
    expect(ok({ action: "assign", ids: [...all, id(500)], assignee: null })).toBe(false);
    expect(ok({ action: "recheck", ids: all.slice(0, 25) })).toBe(true);
    expect(ok({ action: "recheck", ids: all.slice(0, 26) })).toBe(false);
    expect(ok({ action: "assign", ids: [], assignee: null })).toBe(false);
    expect(ok({ action: "create_ticket", ids: all.slice(0, BULK_TICKET_MAX) })).toBe(true);
    expect(ok({ action: "create_ticket", ids: all.slice(0, BULK_TICKET_MAX + 1) })).toBe(false);
    // Approving a risk, or calling something fixed, isn't a bulk action.
    expect(ok({ action: "approve_risk", ids: all })).toBe(false);
    expect(ok({ action: "assign", ids: [id(1)], assignee: null, status: "verified_fixed" })).toBe(false);
  });
});

describe("one row's failure", () => {
  it("is that row's alone, in words, with the database's own text left out", async () => {
    db.rows("threat_exposures")[1].status = "verified_fixed";
    const r = await run({ action: "request_risk", ids: [id(0), id(1), id(777)], reason: "Waiting on the vendor's fix.", until: UNTIL });
    if (!r.ok) throw new Error(r.error);
    expect(r.results.map((x) => [x.id, x.ok])).toEqual([[id(0), true], [id(1), false], [id(777), false]]);
    expect(r.results.filter((x) => !x.ok).every((x) => !x.ok && x.error.length > 5)).toBe(true);
    expect(db.rows("threat_exposures")[1].status).toBe("verified_fixed");
    db.fail({ table: "threat_exposures", op: "update", message: "relation secret broke", once: true });
    const s = await run({ action: "assign", ids: [id(2), id(3)], assignee: DEV });
    expect(s).toMatchObject({ changed: 1, failed: 1 });
    expect(JSON.stringify(s)).not.toContain("secret");
  });

  it("another account's rows are not found, and an outsider can't be assigned", async () => {
    db.rows("threat_exposures")[0].owner = OUTSIDER;
    expect(await run({ action: "assign", ids: [id(0)], assignee: DEV })).toMatchObject({ failed: 1 });
    expect(db.rows("threat_exposures")[0].assignee).toBeNull();
    expect(await run({ action: "assign", ids: [id(1)], assignee: OUTSIDER })).toMatchObject({ failed: 1 });
    expect(db.rows("threat_exposures")[1].assignee).toBeNull();
  });

  it("the whole action is refused only when nothing can be done", async () => {
    db.fail({ table: "threat_exposures", op: "select", message: "boom", once: true });
    expect(await run({ action: "assign", ids: [id(0)], assignee: null })).toMatchObject({ ok: false, status: 500 });
    expect(await run({ action: "tag_add", ids: [id(0)], tag: id(8009) })).toMatchObject({ ok: false, status: 404 });
    expect(await run({ action: "tag_add", ids: [id(0)], tag: TAG }, { role: "member" as never })).toMatchObject({ ok: false, status: 403 });
    db.fail({ table: "threat_assets", op: "select", message: "boom", once: true });
    expect(await run({ action: "tag_add", ids: [id(0)], tag: TAG })).toMatchObject({ ok: false, status: 500 });
  });
});

describe("check it's fixed", () => {
  it("queues each row, reports the ones the limits refuse, and starts one run for all of them", async () => {
    let allowed = 2;
    const dispatchWeb = vi.fn(async () => true);
    const dispatchPortTools = vi.fn(async () => true);
    db.rows("threat_assets")[1].kind = "device";
    const recheckDeps = {
      isDomainVerified: async () => true,
      validateNoSsrf: async () => undefined as never,
      checkRateLimit: (async (_o: string, key: string) => ({ allowed: key !== "threat-recheck" || allowed-- > 0, retryAfterSeconds: 60 })) as never,
      dispatchWeb,
      dispatchPortTools,
    };
    const r = await run({ action: "recheck", ids: all.slice(0, 5) }, { recheckDeps });
    expect(r).toMatchObject({ ok: true, changed: 2, failed: 3 });
    expect(db.rows("scan_jobs")).toHaveLength(2);
    expect(dispatchWeb.mock.calls.length + dispatchPortTools.mock.calls.length).toBe(1);
  });
});

describe("tags", () => {
  it("two exposures on one website are one asset, tagged once", async () => {
    Object.assign(db.rows("threat_assets")[1], { kind: "service", asset_key: "s0.example:443/tcp" });
    expect(await run({ action: "tag_add", ids: [id(0), id(1)], tag: TAG })).toMatchObject({ changed: 1, failed: 0 });
    expect(db.rows("asset_tags")).toHaveLength(1);
    expect(db.rows("assets")).toHaveLength(1);
  });

  it("a device's are the account owner's to change", async () => {
    Object.assign(db.rows("threat_assets")[0], { kind: "device", asset_key: "device:1" });
    expect(await run({ action: "tag_add", ids: [id(0), id(1)], tag: TAG })).toMatchObject({ changed: 1, failed: 1 });
    expect(await run({ action: "tag_add", ids: [id(0)], tag: TAG }, { role: "owner", actorId: OWNER })).toMatchObject({ changed: 1, failed: 0 });
  });

  it("says when an asset is full, or the tag has gone", async () => {
    db.fail({ table: "asset_tags", op: "upsert", message: "asset_tags_limit", code: "23514", once: true });
    db.fail({ table: "asset_tags", op: "upsert", message: "asset_tags_owner", code: "23503", once: true });
    const r = await run({ action: "tag_add", ids: [id(0), id(1)], tag: TAG });
    expect(r).toMatchObject({ ok: true, changed: 0, failed: 2 });
    expect(JSON.stringify(r)).not.toContain("asset_tags");
  });

  it("are made and deleted by the owner and team admins, one name once", async () => {
    const common = { ownerId: OWNER, actorId: DEV };
    expect(await createTag(db.client, { ...common, role: "developer", name: "Sales" })).toMatchObject({ ok: false, status: 403 });
    expect(await deleteTag(db.client, { ...common, role: "developer", tagId: TAG })).toMatchObject({ ok: false, status: 403 });
    const made = await createTag(db.client, { ...common, role: "admin", name: "Sales" });
    if (!made.ok) throw new Error(made.error);
    expect(await createTag(db.client, { ...common, role: "admin", name: "Sales" })).toMatchObject({ ok: false, status: 409 });
    db.fail({ table: "account_tags", op: "insert", message: "account_tags_limit", code: "23514", once: true });
    expect(await createTag(db.client, { ...common, role: "admin", name: "201st" })).toMatchObject({ ok: false, status: 409 });
    expect(await listTags(db.client, OWNER)).toMatchObject({ ok: true, tags: [{ name: "Finance" }, { name: "Sales" }] });
    expect(await deleteTag(db.client, { ...common, role: "owner", tagId: made.tag.id })).toMatchObject({ ok: true });
    expect(await deleteTag(db.client, { ...common, role: "owner", tagId: made.tag.id })).toMatchObject({ ok: false, status: 404 });
    expect([audits("asset_tag.created").length, audits("asset_tag.deleted").length]).toEqual([1, 1]);
  });

  it("503 before the migration", async () => {
    const common = { ownerId: OWNER, actorId: OWNER, role: "owner" as const };
    const calls = [
      [() => listTags(db.client, OWNER), "select"],
      [() => findTag(db.client, OWNER, TAG), "select"],
      [() => createTag(db.client, { ...common, name: "Z" }), "insert"],
      [() => deleteTag(db.client, { ...common, tagId: TAG }), "delete"],
    ] as const;
    for (const [fn, op] of calls) {
      db.fail({ table: "account_tags", op, message: "gone", code: "42P01", once: true });
      expect([op, await fn()]).toMatchObject([op, { ok: false, status: 503 }]);
    }
  });
});

describe("asset details", () => {
  const edit = (role: "owner" | "admin" | "developer", assetId: string, e: Record<string, unknown>) =>
    editContext(db.client, { ownerId: OWNER, actorId: DEV, role, assetId, edit: e as never, now: NOW });

  it("are saved on the asset register, made there if it isn't yet, and audited", async () => {
    expect(await edit("admin", "a0", { criticality: "high", environment: "production" })).toMatchObject({ ok: true, changed: true });
    expect(db.rows("assets")).toMatchObject([{ kind: "web_host", asset_key: "s0.example", criticality: "high", environment: "production" }]);
    expect(audits("asset.context_changed").length).toBeGreaterThan(0);
    // Saving the same again re-confirms it (ASSET-REGISTER §4.2), with one entry still.
    expect((await edit("admin", "a0", { criticality: "high" })).ok).toBe(true);
    expect(db.rows("assets")).toHaveLength(1);
  });

  it("are the owner's and admins' to change, a device's the owner's alone", async () => {
    Object.assign(db.rows("threat_assets")[0], { kind: "device", asset_key: "device:1" });
    expect(await edit("developer", "a1", { criticality: "high" })).toMatchObject({ ok: false, status: 403 });
    expect(await edit("admin", "a0", { criticality: "high" })).toMatchObject({ ok: false, status: 403 });
    expect(await edit("owner", "a0", { criticality: "high" })).toMatchObject({ ok: true });
    expect(await edit("owner", "nope", { criticality: "high" })).toMatchObject({ ok: false, status: 404 });
    expect(db.rows("assets")).toHaveLength(1);
  });

  it("report what went wrong", async () => {
    db.fail({ table: "threat_assets", op: "select", message: "boom", once: true });
    expect(await edit("owner", "a0", { criticality: "high" })).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "assets", op: "update", message: "boom", once: true });
    expect(await edit("owner", "a0", { criticality: "high" })).toMatchObject({ ok: false, status: 500 });
    expect((await registerAssets(db.client, OWNER, [])).ok).toBe(true);
  });
});

describe("mitigations", () => {
  const args = { ownerId: OWNER, actorId: DEV, exposureId: id(0), threatId: "t1", now: NOW };

  it("are recorded with who and when, and leave the status and deadline alone", async () => {
    const before = structuredClone(db.rows("threat_exposures")[0]);
    const r = await addMitigation(db.client, { ...args, description: "Blocked at the firewall" });
    if (!r.ok) throw new Error(r.error);
    expect(db.rows("threat_exposure_mitigations")).toMatchObject([{ recorded_by: DEV, recorded_at: NOW.toISOString(), description: "Blocked at the firewall", removed_at: null }]);
    expect(db.rows("threat_exposures")[0]).toMatchObject({ status: before.status, verdict: before.verdict, assignee: null, last_changed_at: "then" });
    expect(await removeMitigation(db.client, { ...args, mitigationId: r.id })).toMatchObject({ ok: true });
    expect(await removeMitigation(db.client, { ...args, mitigationId: r.id })).toMatchObject({ ok: false, status: 404 });
    // Still on the record.
    expect(db.rows("threat_exposure_mitigations")).toMatchObject([{ removed_by: DEV }]);
    expect(db.rows("threat_exposure_events").map((e) => e.kind)).toEqual(["mitigation_recorded", "mitigation_removed"]);
    expect([audits("threat_exposure.mitigation_recorded").length, audits("threat_exposure.mitigation_removed").length]).toEqual([1, 1]);
  });

  it("need something open, and stop at ten", async () => {
    const add = (over = {}) => addMitigation(db.client, { ...args, description: "Service off", ...over });
    db.rows("threat_exposures")[1].status = "verified_fixed";
    expect(await add({ exposureId: id(1) })).toMatchObject({ ok: false, status: 409 });
    expect(await add({ exposureId: id(700) })).toMatchObject({ ok: false, status: 404 });
    for (let i = 0; i < MAX_ACTIVE_MITIGATIONS; i++) expect((await add()).ok).toBe(true);
    expect(await add()).toMatchObject({ ok: false, status: 409 });
    db.fail({ table: "threat_exposure_mitigations", op: "select", message: "gone", code: "42P01", once: true });
    expect(await add()).toMatchObject({ ok: false, status: 503 });
    db.fail({ table: "threat_exposure_mitigations", op: "update", message: "boom", once: true });
    expect(await removeMitigation(db.client, { ...args, mitigationId: "x" })).toMatchObject({ ok: false, status: 500 });
  });
});
