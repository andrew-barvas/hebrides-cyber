import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { TicketIntegrationRow, TicketProviderClient } from "../ticketLinks";
import { memoryDb, type MemoryDb } from "./testDb";

const tracker = vi.hoisted(() => ({
  integration: null as Partial<TicketIntegrationRow> | null,
  client: null as TicketProviderClient | null,
}));
vi.mock("../ticketLinks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../ticketLinks")>()),
  findTicketIntegration: vi.fn(async () => tracker.integration),
  buildProviderClient: vi.fn(() => tracker.client),
}));
const recheck = vi.hoisted(() => ({ requestRecheck: vi.fn() }));
vi.mock("./recheck", () => recheck);

import { closeVerifiedThreatTickets, createThreatTicket, pollResolvedThreatTickets, resolvedTicketAction, threatTicketText } from "./threatTickets";

const NOW = new Date("2026-12-17T09:00:00.000Z");
let db: MemoryDb;
let issues: Map<string, "open" | "done" | "missing">;
let calls: string[];

function fakeClient(): TicketProviderClient {
  let n = 0;
  return {
    provider: "jira",
    createIssue: vi.fn(async (t) => {
      calls.push(`create:${t.title}`);
      const key = `SEC-${++n}`;
      issues.set(key, "open");
      return { ok: true as const, url: `https://jira.example.test/browse/${key}`, issueKey: key };
    }),
    getIssue: vi.fn(async (key: string) => ({ status: issues.get(key) ?? "missing" }) as { status: "open" | "done" | "missing" }),
    addComment: vi.fn(async (key: string) => (calls.push(`comment:${key}`), { ok: true as const })),
    closeIssue: vi.fn(async (key: string) => (calls.push(`close:${key}`), issues.set(key, "done"), { ok: true as const, detail: "closed" })),
  };
}

beforeEach(() => {
  issues = new Map();
  calls = [];
  tracker.integration = { id: "ti1", owner: "o1", provider: "jira", auto_close_enabled: true } as Partial<TicketIntegrationRow>;
  tracker.client = fakeClient();
  recheck.requestRecheck.mockReset();
  recheck.requestRecheck.mockResolvedValue({ ok: true, recheck: { id: "r1", status: "queued", requestedAt: NOW.toISOString() }, message: "queued" });
  db = memoryDb({
    threat_exposures: [
      { id: "e1", owner: "o1", threat_id: "t1", asset_id: "a1", status: "open", verdict: "exposed", due_at: "2026-12-31T00:00:00.000Z" },
      { id: "e2", owner: "o1", threat_id: "t1", asset_id: "a2", status: "verified_fixed", verdict: "not_seen", due_at: null },
    ],
    threats: [{ id: "t1", slug: "big-bug", name: "Big bug" }],
    threat_cves: [{ threat_id: "t1", cve_id: "CVE-2026-1234" }],
    threat_assets: [
      { id: "a1", owner: "o1", kind: "web_host", asset_key: "www.example.test", label: "www.example.test" },
      { id: "a2", owner: "o1", kind: "web_host", asset_key: "shop.example.test", label: "shop.example.test" },
    ],
    users: [],
  });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

const make = (exposureId = "e1") => createThreatTicket(db.client, { ownerId: "o1", actorId: "u1", exposureId, siteUrl: "https://www.example.test" });
const links = () => db.rows("ticket_links");
const status = (id: string) => db.rows("threat_exposures").find((r) => r.id === id)!.status;

describe("createThreatTicket", () => {
  it("makes one ticket for an exposure and records it against the exposure", async () => {
    expect(await make()).toEqual({ ok: true, created: true, issueKey: "SEC-1", issueUrl: "https://jira.example.test/browse/SEC-1" });
    expect(links()).toHaveLength(1);
    expect(links()[0]).toMatchObject({ owner: "o1", provider: "jira", target_host: "www.example.test", check_id: "threat_watch.big-bug", exposure_id: "e1", issue_key: "SEC-1", closed_at: null });
    expect(db.rows("threat_exposure_events").map((e) => e.kind)).toEqual(["ticket_created"]);
    expect(db.rows("audit_logs").map((a) => a.action)).toEqual(["threat_ticket.created"]);
  });

  it("returns the open ticket instead of making a second", async () => {
    await make();
    expect(await make()).toMatchObject({ ok: true, created: false, issueKey: "SEC-1" });
    expect(calls.filter((c) => c.startsWith("create"))).toHaveLength(1);
  });

  it("refuses with no tracker connected, and for nothing open to fix", async () => {
    tracker.integration = null;
    expect(await make()).toMatchObject({ ok: false, status: 409, code: "no_integration" });
    tracker.integration = { id: "ti1", owner: "o1", provider: "jira" } as Partial<TicketIntegrationRow>;
    expect(await make("e2")).toMatchObject({ ok: false, status: 409, code: "nothing_open" });
    expect(await make("nope")).toMatchObject({ ok: false, status: 404 });
    expect(links()).toHaveLength(0);
  });

  it("says when the tracker refuses, and records nothing", async () => {
    tracker.client = { ...fakeClient(), createIssue: vi.fn(async () => ({ ok: false as const, error: "401 from jira: token secret-ish" })) };
    const r = await make();
    expect(r).toMatchObject({ ok: false, status: 502, code: "tracker_refused" });
    expect(JSON.stringify(r)).not.toContain("secret");
    expect(links()).toHaveLength(0);
  });
});

describe("threatTicketText", () => {
  it("says what and where, links to the threat, and that closing the ticket isn't a fix", () => {
    const t = threatTicketText(
      { owner: "o1", verdict: "exposed", due_at: "2026-12-31T00:00:00.000Z", threat: { id: "t1", slug: "big-bug", name: "Big bug", cves: ["CVE-2026-1234"] }, asset: { kind: "web_host", key: "www.example.test", label: "www.example.test" } },
      "https://www.example.test"
    );
    expect(t.title).toBe("[Threat Watch] Big bug on www.example.test");
    expect(t.body).toContain("www.example.test is exposed to Big bug (CVE-2026-1234)");
    expect(t.body).toContain("Fix by: 2026-12-31");
    expect(t.body).toContain("doesn't mark it fixed");
    expect(t.reportUrl).toBe("https://www.example.test/dashboard/threats/big-bug?account=o1");
  });
});

describe("closeVerifiedThreatTickets", () => {
  it("closes the ticket of a confirmed fix, then comments", async () => {
    await make();
    expect(await closeVerifiedThreatTickets(db.client, "o1", ["e1"])).toEqual({ closed: 1, failed: 0 });
    expect(calls.slice(-2)).toEqual(["close:SEC-1", "comment:SEC-1"]);
    expect(links()[0].closed_at).not.toBeNull();
    expect(db.rows("audit_logs").at(-1)).toMatchObject({ action: "threat_ticket.closed", actor: null });
    expect(await closeVerifiedThreatTickets(db.client, "o1", ["e1"])).toEqual({ closed: 0, failed: 0 });
  });

  it("leaves tickets alone when automatic closing is off", async () => {
    await make();
    tracker.integration = { ...tracker.integration, auto_close_enabled: false };
    expect(await closeVerifiedThreatTickets(db.client, "o1", ["e1"])).toEqual({ closed: 0, failed: 0 });
    expect(links()[0].closed_at).toBeNull();
  });

  it("counts a refusal and never throws", async () => {
    await make();
    tracker.client = { ...tracker.client!, closeIssue: vi.fn(async () => ({ ok: false as const, error: "nope" })) };
    expect(await closeVerifiedThreatTickets(db.client, "o1", ["e1"])).toEqual({ closed: 0, failed: 1 });
    db.fail({ table: "ticket_links", op: "select", message: "boom" });
    expect(await closeVerifiedThreatTickets(db.client, "o1", ["e1"])).toEqual({ closed: 0, failed: 0 });
  });
});

describe("pollResolvedThreatTickets", () => {
  const poll = () => pollResolvedThreatTickets(db.client, { now: NOW });

  it("a resolved ticket asks for one recheck and never marks anything fixed", async () => {
    await make();
    issues.set("SEC-1", "done");
    expect(await poll()).toMatchObject({ asked: 1, resolved: 1, rechecks: 1, deferred: 0, errors: [] });
    expect(recheck.requestRecheck).toHaveBeenCalledTimes(1);
    expect(recheck.requestRecheck.mock.calls[0][1]).toMatchObject({ ownerId: "o1", actorId: null, exposureId: "e1", source: "ticket_resolved" });
    expect(status("e1")).toBe("open");
    expect(links()[0].resolved_seen_at).toBe(NOW.toISOString());
    expect(db.rows("threat_exposure_events").at(-1)).toMatchObject({ kind: "ticket_resolved", actor: null, detail: { outcome: "recheck_queued" } });
    // Asked once: the next run doesn't ask again.
    await poll();
    expect(recheck.requestRecheck).toHaveBeenCalledTimes(1);
  });

  it("over the recheck limits, it waits for the next run", async () => {
    await make();
    issues.set("SEC-1", "done");
    recheck.requestRecheck.mockResolvedValueOnce({ ok: false, status: 429, error: "limit", code: "rate_limited" });
    expect(await poll()).toMatchObject({ resolved: 1, rechecks: 0, deferred: 1 });
    expect(links()[0].resolved_seen_at ?? null).toBeNull();
    expect(await poll()).toMatchObject({ rechecks: 1 });
  });

  it("a recheck the allowlist refuses is recorded, not retried", async () => {
    await make();
    issues.set("SEC-1", "done");
    recheck.requestRecheck.mockResolvedValueOnce({ ok: false, status: 409, error: "verify first", code: "domain_not_verified" });
    expect(await poll()).toMatchObject({ resolved: 1, rechecks: 0, deferred: 0 });
    expect(db.rows("threat_exposure_events").at(-1)).toMatchObject({ detail: { outcome: "domain_not_verified" } });
    expect(status("e1")).toBe("open");
  });

  it("asks nothing for an open ticket, and again after a reopened one is resolved again", async () => {
    await make();
    expect(await poll()).toMatchObject({ asked: 1, resolved: 0 });
    issues.set("SEC-1", "done");
    await poll();
    issues.set("SEC-1", "open");
    await poll();
    expect(links()[0].resolved_seen_at).toBeNull();
    issues.set("SEC-1", "done");
    await poll();
    expect(recheck.requestRecheck).toHaveBeenCalledTimes(2);
  });

  it("an already settled exposure needs no recheck", async () => {
    await make();
    db.rows("threat_exposures")[0].status = "not_affected";
    issues.set("SEC-1", "done");
    expect(await poll()).toMatchObject({ resolved: 1, rechecks: 0 });
    expect(recheck.requestRecheck).not.toHaveBeenCalled();
    expect(resolvedTicketAction("verified_fixed")).toBe("settled");
    expect(resolvedTicketAction("patched_unverified")).toBe("recheck");
  });

  it("retries closing the ticket of a confirmed fix that didn't close at the time", async () => {
    await make();
    db.rows("threat_exposures")[0].status = "verified_fixed";
    expect(await poll()).toMatchObject({ closed: 1, asked: 0 });
    expect(links()[0].closed_at).not.toBeNull();
    expect(recheck.requestRecheck).not.toHaveBeenCalled();
  });

  it("reports a failed read", async () => {
    db.fail({ table: "ticket_links", op: "select", message: "boom", once: true });
    expect((await poll()).errors[0]).toContain("boom");
  });
});
