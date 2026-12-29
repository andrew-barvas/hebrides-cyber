// @vitest-environment node
// Testing the same systems again a year on: booking the repeat, and what has
// changed between the two reports.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { addEngagementFunctions } from "@/__tests__/helpers/engagementFunctions";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ auth: vi.fn(), requireAdmin: vi.fn(), proved: vi.fn(), db: { current: null as unknown } }));
const client = vi.hoisted(() => new Proxy({}, { get: (_t, k) => (h.db.current as Record<PropertyKey, unknown>)[k] }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: client }));
vi.mock("@/lib/ownership", async (original) => ({ ...(await original<object>()), isDomainVerifiedByOwner: h.proved }));

import comparison from "@/pages/api/engagements/[id]/comparison";
import engagements from "@/pages/api/engagements/index";

const OLD = "e1000000-0000-4000-8000-000000000001";
const NOW = "e1000000-0000-4000-8000-000000000002";
const OWNER = "0a000000-0000-4000-8000-000000000001";
const ADMIN = "a1000000-0000-4000-8000-000000000001";
const STRANGER = "0b000000-0000-4000-8000-000000000001";

const scope = (engagement_id: string, host: string, over: object = {}) => ({ id: `${engagement_id}-${host}`, engagement_id, owner: OWNER, host, included: true, trust_group: null, removed_at: null, ...over });
const item = (report_id: string, check_id: string, over: object = {}) => ({ id: `${report_id}-${check_id}`, report_id, host: "a.example", check_id, title: `Finding ${check_id}`, severity: "high", included: true, outcome: "confirmed", retest_status: "not_retested", analyst_note: "private note", evidence: "private evidence", ...over });

let db: MemoryDb;
beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.proved.mockReset().mockResolvedValue(true);
  db = memoryDb({
    users: [{ id: OWNER, email: "owner@example.test" }],
    engagements: [
      { id: OLD, owner: OWNER, reference: "ENG-1", state: "closed", customer_name: "Ann Ltd", contract_signed_at: "2025-01-01T00:00:00Z", roe_signed_at: "2025-01-01T00:00:00Z", window_start: "2025-01-02T00:00:00Z", closed_at: "2025-02-01T00:00:00Z", previous_engagement_id: null },
      { id: NOW, owner: OWNER, reference: "ENG-2", state: "reported", previous_engagement_id: OLD },
    ],
    engagement_scope_hosts: [scope(OLD, "a.example"), scope(OLD, "gone.example"), scope(OLD, "never.example", { included: false }), scope(OLD, "dropped.example", { removed_at: "2025-01-01T00:00:00Z" }), scope(NOW, "a.example"), scope(NOW, "extra.example")],
    engagement_contacts: [{ id: "c1", engagement_id: OLD, owner: OWNER, kind: "emergency", name: "Ann", role: null, email: "ann@example.test", phone: null, removed_at: null, added_at: "2025-01-01T00:00:00Z" }],
    engagement_testing_windows: [{ id: "w1", engagement_id: OLD, removed_at: null }],
    offensive_scan_authorizations: [{ id: "z1", owner: OWNER, engagement_id: OLD, target_host: "a.example" }],
    engagement_reports: [{ id: "r1", engagement_id: OLD, status: "acknowledged" }, { id: "r2", engagement_id: NOW, status: "published" }],
    engagement_report_items: [
      item("r1", "still"), item("r2", "still"),
      item("r1", "back", { retest_status: "fixed" }), item("r2", "back"),
      item("r1", "fixed", { retest_status: "fixed" }),
      item("r1", "quiet"),
      item("r1", "skipped"), item("r2", "skipped", { outcome: "not_tested" }),
      item("r1", "elsewhere", { host: "gone.example" }),
      item("r2", "fresh"), item("r2", "wider", { host: "extra.example" }),
      item("r1", "wrong", { outcome: "false_positive" }), item("r2", "hidden", { included: false }),
    ],
    assets: [], audit_logs: [],
  });
  addEngagementFunctions(db.functions, (t) => db.rows(t) as never);
  h.db.current = db.client;
});

async function run(handler: typeof comparison, who: string, method: "GET" | "POST", input: { query?: Record<string, string>; body?: object } = {}, via = "session") {
  h.auth.mockResolvedValue(who ? { ownerId: who, via } : null);
  h.requireAdmin.mockResolvedValue(who === ADMIN ? ADMIN : null);
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: input.query ?? {}, body: input.body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}"), raw: String(res._getData()) };
}
const compare = (who = OWNER, id = NOW, via?: string) => run(comparison, who, "GET", { query: { id } }, via);

describe("what changed since the last test", () => {
  it("sorts every confirmed finding, and never calls one fixed that nobody checked", async () => {
    const r = await compare();
    expect(r.status).toBe(200);
    const of = (group: string) => r.json.comparison[group].map((f: { title: string; note: string }) => [f.title.replace("Finding ", ""), f.note]);
    expect(r.json.comparison.previous).toEqual({ id: OLD, reference: "ENG-1" });
    expect(of("still")).toEqual([["back", "came_back"], ["still", "none"]]);
    expect(of("new")).toEqual([["fresh", "none"], ["wider", "new_system"]]);
    expect(of("gone")).toEqual([["elsewhere", "not_in_scope"], ["fixed", "fixed"], ["quiet", "not_reported"], ["skipped", "not_tested"]]);
    expect(r.raw).not.toMatch(/private/);
  });

  const add = (...items: object[]) => db.rows("engagement_report_items").push(...(items as never[]));
  const noteOf = async (title: string) => {
    const c = (await compare()).json.comparison as Record<string, Array<{ title: string; note: string }>>;
    return ["still", "new", "gone"].flatMap((g) => c[g].filter((f) => f.title === title).map((f) => [g, f.note]));
  };

  it("matches findings our testers wrote by title, as each test gives them a new id", async () => {
    add(item("r1", "manual:aaaa1111", { title: "Shared  login" }), item("r2", "manual:bbbb2222", { title: "shared login" }));
    add(item("r1", "manual:aaaa3333", { title: "Only then" }), item("r2", "manual:bbbb4444", { title: "Only now" }));
    expect(await noteOf("shared login")).toEqual([["still", "none"]]);
    expect(await noteOf("Shared  login")).toEqual([]);
    expect(await noteOf("Only then")).toEqual([["gone", "by_hand"]]);
    expect(await noteOf("Only now")).toEqual([["new", "by_hand"]]);
  });

  it("counts one this test's own retest showed to be fixed as fixed", async () => {
    add(item("r1", "mended"), item("r2", "mended", { retest_status: "fixed" }), item("r2", "quick", { retest_status: "fixed" }));
    expect(await noteOf("Finding mended")).toEqual([["gone", "fixed"]]);
    expect(await noteOf("Finding quick")).toEqual([["gone", "found_and_fixed"]]);
  });

  it("doesn't call one new that the last report listed without confirming", async () => {
    add(item("r1", "maybe", { outcome: "not_tested" }), item("r2", "maybe"));
    expect(await noteOf("Finding maybe")).toEqual([["new", "listed_before"]]);
  });

  it("says when it was seen again but not confirmed, or judged a false alarm", async () => {
    add(item("r1", "faint"), item("r2", "faint", { outcome: "not_confirmed" }), item("r1", "alarm"), item("r2", "alarm", { outcome: "false_positive" }));
    expect(await noteOf("Finding faint")).toEqual([["gone", "not_confirmed"]]);
    expect(await noteOf("Finding alarm")).toEqual([["gone", "false_positive"]]);
  });

  it("says nothing until both reports are published, or when there was no test before", async () => {
    db.rows("engagement_reports")[1].status = "draft";
    expect((await compare()).json).toEqual({ comparison: null });
    expect((await compare(OWNER, OLD)).json).toEqual({ comparison: null });
  });

  it("works before the link exists, and a failed read is an error", async () => {
    db.fail({ table: "engagement_report_items", op: "select", message: "down", once: true });
    expect((await compare()).status).toBe(500);
    db.rows("engagements")[1].previous_engagement_id = STRANGER;
    expect((await compare()).json).toEqual({ comparison: null });
  });

  it("never reads another account's report through the link", async () => {
    db.rows("engagements")[0].owner = STRANGER;
    expect((await compare()).json).toEqual({ comparison: null });
    expect((await compare(STRANGER)).status).toBe(404);
    expect((await compare(OWNER, NOW, "api_key")).status).toBe(403);
    expect((await compare("")).status).toBe(401);
  });
});

describe("booking a repeat", () => {
  const book = (over: object = {}, who = ADMIN) => run(engagements, who, "POST", { body: { owner: OWNER, reference: "ENG-3", scanProfile: "exposure", previousEngagementId: OLD, ...over } });
  const made = () => db.rows("engagements").find((e) => e.reference === "ENG-3")!;

  it("copies the systems and contacts, and nothing anyone signed", async () => {
    const r = await book();
    expect(r).toMatchObject({ status: 201, json: { notAdded: [], contactsCopied: true } });
    const e = made();
    expect(e).toMatchObject({ previous_engagement_id: OLD, customer_name: "Ann Ltd" });
    for (const k of ["contract_signed_at", "roe_signed_at", "window_start", "window_end", "expires_at"]) expect(e[k] ?? null, k).toBeNull();
    expect(db.rows("engagement_scope_hosts").filter((s) => s.engagement_id === e.id).map((s) => [s.host, s.included]).sort()).toEqual([["a.example", true], ["gone.example", true], ["never.example", false]]);
    expect(db.rows("engagement_contacts").filter((c) => c.engagement_id === e.id)).toMatchObject([{ name: "Ann", kind: "emergency" }]);
    for (const t of ["offensive_scan_authorizations", "engagement_testing_windows"]) expect(db.rows(t).filter((x) => x.engagement_id === e.id), t).toEqual([]);
  });

  it("leaves off a system they no longer prove is theirs, and says which", async () => {
    h.proved.mockImplementation(async (_db: unknown, _o: string, url: string) => !url.includes("gone"));
    expect((await book()).json.notAdded).toEqual(["gone.example"]);
  });

  it("refuses another account's test, one that isn't finished, and anyone but staff", async () => {
    db.rows("engagements")[0].state = "in_window";
    expect((await book()).status).toBe(409);
    Object.assign(db.rows("engagements")[0], { state: "closed", owner: STRANGER });
    expect((await book()).status).toBe(404);
    expect((await book({}, OWNER)).status).toBe(403);
    expect(made()).toBeUndefined();
  });
});
