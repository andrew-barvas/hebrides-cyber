import { beforeEach, describe, expect, it, vi } from "vitest";
import { clientReportsOf, runDueClientReport, saveClientReport, stopClientReport, type ClientReportDeps } from "./clientReports";
import type { ScheduledReport } from "./scheduledReports";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const NOW = new Date("2027-01-04T09:15:00Z");
const finding = (severity: string, checkId: string) => ({ checkId, severity, title: `Problem ${checkId}`, detail: "d" });
const due: ScheduledReport & { client_id: string } = {
  id: "r1", owner: "o1", kind: "client", client_id: "bakery", target_url: null, frequency: "monthly", format: "pdf",
  recipients: ["ann@bakery.test", "bob@bakery.test"], enabled: true, last_sent: null, next_due: "2027-01-04T09:00:00.000Z",
};

let db: MemoryDb;
beforeEach(() => {
  db = memoryDb({
    scheduled_reports: [{ ...due }],
    subscriptions: [{ id: "sub", owner: "o1", plan: "agency", status: "active", brand_name: "Harbour & Co", brand_logo_url: null }],
    finding_triage: [],
    monitored_targets: [
      { id: "t1", owner: "o1", target_url: "https://bakery.test/" },
      { id: "t2", owner: "o1", target_url: "https://garage.test/" },
    ],
    scans: [
      { id: "s1", owner: "o1", status: "completed", target_url: "https://bakery.test/", created_at: "2027-01-03T00:00:00Z" },
      { id: "s2", owner: "o1", status: "completed", target_url: "https://garage.test/", created_at: "2027-01-03T00:00:00Z" },
    ],
    scan_results: [
      { id: "x1", scan_id: "s1", score: 90, findings: [finding("medium", "crumbs")], results: { findings: [finding("medium", "crumbs")] } },
      { id: "x2", scan_id: "s2", score: 40, findings: [finding("critical", "oil")], results: { findings: [finding("critical", "oil")] } },
    ],
    clients: [
      { id: "bakery", owner: "o1", name: "Bakery <Ltd>", archived_at: null },
      { id: "garage", owner: "o1", name: "Garage", archived_at: null },
      { id: "theirs", owner: "o2", name: "Theirs", archived_at: null },
    ],
    client_sites: [
      { id: "l1", owner: "o1", host: "bakery.test", client_id: "bakery" },
      { id: "l2", owner: "o1", host: "garage.test", client_id: "garage" },
    ],
  });
});
const row = () => db.rows("scheduled_reports")[0];
const deps = (over: Partial<ClientReportDeps> = {}) => ({
  now: NOW,
  planCheck: async () => "ok" as const,
  send: vi.fn<ClientReportDeps["send"]>(async () => ({ ok: true })),
  ...over,
});
const run = (d: ClientReportDeps) => runDueClientReport(db.client, due, d);

describe("runDueClientReport", () => {
  it("sends each person that client's sites only, under the agency's brand, and is due again next month", async () => {
    const d = deps();
    expect(await run(d)).toMatchObject({ kind: "sent", delivered: ["ann@bakery.test", "bob@bakery.test"] });
    const mails = vi.mocked(d.send).mock.calls.map(([m]) => m);
    expect(mails.map((m) => m.to)).toEqual(["ann@bakery.test", "bob@bakery.test"]);
    const mail = mails[0];
    expect(mail.subject).toBe("Security report: Bakery <Ltd>");
    expect(mail.html).toContain("Bakery &lt;Ltd&gt;");
    expect(mail.html).toContain("bakery.test");
    expect(mail.html).toContain("Harbour &amp; Co set this up to reach you each month. To stop it, ask them.");
    expect(mail.html).not.toMatch(/garage|Problem oil|Hebrides Cyber|\/dashboard/i);
    expect(mail.attachments[0].filename).toBe("security-report-2027-01-04.pdf");
    expect(Buffer.from(mail.attachments[0].content).subarray(0, 4).toString()).toBe("%PDF");
    expect(row()).toMatchObject({ last_sent: NOW.toISOString(), next_due: "2027-02-04T09:00:00.000Z" });
  });

  it("without a brand, says who it is from", async () => {
    db.rows("subscriptions")[0].brand_name = null;
    const d = deps();
    await run(d);
    expect(vi.mocked(d.send).mock.calls[0][0].html).toContain("Someone with a Hebrides Cyber account set this up");
  });

  it.each([
    ["the account has left the Agency plan", () => {}, { planCheck: async () => "denied" as const }, "not_entitled"],
    ["the client is archived", () => (db.rows("clients")[0].archived_at = NOW.toISOString()), {}, "archived"],
    ["the client has no sites", () => (db.tables.client_sites = []), {}, "no_sites"],
    ["none of its sites has been scanned", () => (db.tables.scans = []), {}, "not_scanned"],
  ])("sends nothing while %s, and stays due", async (_name, change, over, reason) => {
    change();
    const d = deps(over);
    expect(await run(d)).toEqual({ kind: "skipped", reason });
    expect(d.send).not.toHaveBeenCalled();
    expect(row().last_sent).toBeNull();
  });

  it.each(["subscriptions", "clients", "client_sites", "monitored_targets", "scans", "scan_results", "finding_triage"])("sends nothing when %s couldn't be read, and tries again next run", async (table) => {
    db.fail({ table, op: "select", message: "down" });
    const d = deps();
    await expect(run(d)).rejects.toThrow();
    expect(d.send).not.toHaveBeenCalled();
    expect(row().last_sent).toBeNull();
  });

  it("stops when the plan couldn't be read", async () => {
    await expect(run(deps({ planCheck: async () => "error" }))).rejects.toThrow(/plan/);
  });

  it("stays due when nobody got it, and says who didn't when only some did", async () => {
    expect((await run(deps({ send: vi.fn(async () => ({ ok: false, error: "no" })) }))).kind).toBe("undelivered");
    expect(row().last_sent).toBeNull();
    const some = await run(deps({ send: vi.fn(async ({ to }) => (to.startsWith("bob") ? { ok: false, error: "bounced" } : { ok: true })) }));
    expect(some).toMatchObject({ kind: "sent", failed: [{ recipient: "bob@bakery.test", error: "bounced" }] });
  });

  it("never emails more people than the form allows, however the row was written", async () => {
    const d = deps();
    await runDueClientReport(db.client, { ...due, recipients: Array.from({ length: 50 }, (_, i) => `p${i}@bakery.test`) }, d);
    expect(d.send).toHaveBeenCalledTimes(5);
  });
});

describe("setting one up", () => {
  const save = (clientId: string, over: object = {}) => saveClientReport(db.client, "o1", clientId, { frequency: "weekly", recipients: ["Ann@Garage.test", "ann@garage.test "], ...over }, NOW);

  it("adds one that is due now, with each address once", async () => {
    expect(await save("garage")).toEqual({ ok: true });
    expect(db.rows("scheduled_reports")[1]).toMatchObject({ owner: "o1", kind: "client", client_id: "garage", frequency: "weekly", format: "pdf", recipients: ["ann@garage.test"], next_due: NOW.toISOString() });
  });

  it("changes the one it has, and doesn't send again for a new address", async () => {
    Object.assign(row(), { last_sent: "2027-01-01T00:00:00.000Z", next_due: "2027-02-01T00:00:00.000Z" });
    await save("bakery", { frequency: "monthly", recipients: ["new@bakery.test"] });
    expect(db.rows("scheduled_reports")).toHaveLength(1);
    expect(row()).toMatchObject({ recipients: ["new@bakery.test"], next_due: "2027-02-01T00:00:00.000Z" });
    await save("bakery", { frequency: "weekly" });
    expect(row()).toMatchObject({ frequency: "weekly", next_due: "2027-01-08T00:00:00.000Z" });
  });

  it("refuses another account's client, and an archived one", async () => {
    expect(await save("theirs")).toMatchObject({ ok: false, status: 404 });
    db.rows("clients")[1].archived_at = NOW.toISOString();
    expect(await save("garage")).toMatchObject({ ok: false, status: 409 });
    expect(db.rows("scheduled_reports")).toHaveLength(1);
  });

  it("lists them by client, and stops one", async () => {
    const before = await clientReportsOf(db.client, "o1");
    expect(before.ok && before.reports.get("bakery")).toEqual({ frequency: "monthly", recipients: due.recipients, lastSent: null, nextDue: due.next_due });
    expect(await stopClientReport(db.client, "o2", "bakery")).toMatchObject({ ok: false, status: 404 });
    expect(await stopClientReport(db.client, "o1", "bakery")).toEqual({ ok: true });
    expect(db.rows("scheduled_reports")).toHaveLength(0);
  });

  it("says so when they can't be read or saved", async () => {
    db.fail({ table: "scheduled_reports", op: "select", message: "down" });
    expect(await clientReportsOf(db.client, "o1")).toMatchObject({ ok: false, status: 500 });
    expect(await save("garage")).toMatchObject({ ok: false, status: 500 });
  });
});
