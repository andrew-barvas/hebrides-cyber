import { describe, it, expect, vi, beforeEach } from "vitest";
import { sendMonthlyDigest } from "./monthlyDigest";
import type { Finding } from "./scanners";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const { sendEmailMock } = vi.hoisted(() => ({ sendEmailMock: vi.fn() }));

vi.mock("./email", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./email")>();
  return { ...actual, sendEmail: sendEmailMock };
});

const finding = (overrides: Partial<Finding> = {}): Finding => ({
  severity: "medium",
  title: "Missing header",
  detail: "detail",
  checkId: "headers.missing",
  ...overrides,
});

const DAYS = 24 * 60 * 60 * 1000;
const now = Date.now();

/** One completed scan with its stored result. */
type Scan = { id: string; url: string; daysAgo: number; score: number; findings?: Finding[]; extended?: Record<string, unknown>; base?: Record<string, unknown> };
type Account = { owner: string; email?: string; sites: string[]; scans?: Scan[] };

function database(...accounts: Account[]): MemoryDb {
  const at = (daysAgo: number) => new Date(now - daysAgo * DAYS).toISOString();
  return memoryDb({
    subscriptions: accounts.map((a) => ({ id: `sub-${a.owner}`, owner: a.owner, status: "active" })),
    users: accounts.flatMap((a) => (a.email ? [{ id: a.owner, email: a.email }] : [])),
    monitored_targets: accounts.flatMap((a) => a.sites.map((target_url) => ({ id: `${a.owner} ${target_url}`, owner: a.owner, target_url }))),
    scans: accounts.flatMap((a) => (a.scans ?? []).map((s) => ({ id: s.id, owner: a.owner, status: "completed", target_url: s.url, created_at: at(s.daysAgo) }))),
    scan_results: accounts.flatMap((a) => (a.scans ?? []).map((s) => ({ id: `result-${s.id}`, scan_id: s.id, score: s.score, results: { findings: s.findings ?? [], ...s.base, ...(s.extended ? { extended: s.extended } : {}) } }))),
  });
}

type FakeQuery = { select: (columns: string) => FakeQuery; in: (column: string, ids: string[]) => FakeQuery };

/** Calls back with the ids of each read of whole stored results. */
function onWholeRead(db: MemoryDb, callback: (ids: string[]) => void) {
  const client = db.client as unknown as { from: (table: string) => FakeQuery };
  const from = client.from;
  client.from = (table) => {
    const query = from(table);
    const { select, in: within } = query;
    query.select = (columns) => {
      if (table === "scan_results" && columns.split(", ").includes("results")) {
        query.in = (column, ids) => {
          callback(ids);
          return within(column, ids);
        };
      }
      return select(columns);
    };
    return query;
  };
}

const SITE = "https://example.com";

describe("sendMonthlyDigest", () => {
  beforeEach(() => {
    sendEmailMock.mockReset().mockResolvedValue({ ok: true });
  });

  it("throws if the active-subscriptions query itself errors", async () => {
    const db = database();
    db.fail({ table: "subscriptions", op: "select", message: "connection refused" });
    await expect(sendMonthlyDigest(db.client)).rejects.toThrow("connection refused");
  });

  it.each<[string, Account]>([
    ["no monitored targets", { owner: "owner-1", email: "jo@example.com", sites: [] }],
    ["no email on file", { owner: "owner-1", sites: [SITE], scans: [{ id: "s", url: SITE, daysAgo: 1, score: 80 }] }],
    ["no completed scans in the lookback window", { owner: "owner-1", email: "jo@example.com", sites: [SITE], scans: [{ id: "s", url: SITE, daysAgo: 60, score: 80 }] }],
  ])("skips an owner with %s", async (_name, account) => {
    expect(await sendMonthlyDigest(database(account).client)).toEqual({ ok: true, sent: 0, skipped: 1, errors: [] });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("sends a digest with a score delta and new/fixed counts when a valid comparison scan exists", async () => {
    const db = database({
      owner: "owner-1",
      email: "jo@example.com",
      sites: [SITE],
      scans: [
        { id: "scan-latest", url: SITE, daysAgo: 0, score: 80, findings: [finding({ checkId: "headers.missing" })] },
        { id: "scan-old", url: SITE, daysAgo: 25, score: 60, findings: [finding({ checkId: "headers.missing" }), finding({ checkId: "tls.expired" })] },
      ],
    });

    expect(await sendMonthlyDigest(db.client)).toEqual({ ok: true, sent: 1, skipped: 0, errors: [] });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
    const call = sendEmailMock.mock.calls[0][0];
    expect(call.to).toBe("jo@example.com");
    expect(call.html).toContain("example.com");
    expect(call.html).toContain("/dashboard/scans/scan-latest");
    expect(call.html).toContain("80/100 (+20)");
    // headers.missing persisted (unchanged), tls.expired resolved (fixed), nothing new.
    expect(call.html).toContain("0 new");
    expect(call.html).toContain("1 fixed");
  });

  it.each<[string, string, Pick<Scan, "extended" | "base">, string]>([
    ["a deep tool that didn't run", "nuclei.exposed-panel", {}, "0 fixed"],
    ["a deep tool that was switched off while another one ran", "nuclei.exposed-panel", { extended: { nuclei: { status: "not_configured" }, nmap: { status: "completed" } } }, "0 fixed"],
    ["a deep tool that errored", "nuclei.exposed-panel", { extended: { nuclei: { status: "error" } } }, "0 fixed"],
    ["a deep tool that ran and didn't find it", "nuclei.exposed-panel", { extended: { nuclei: { status: "completed" } } }, "1 fixed"],
    ["a base check that errored", "tls.expired", { base: { tls: { status: "error" } } }, "0 fixed"],
    ["a base check that ran and didn't find it", "tls.expired", { base: { tls: { status: "checked" } } }, "1 fixed"],
    ["a customer's own check that didn't run", "custom-nuclei:internal-admin", {}, "0 fixed"],
    ["a customer's own checks that ran without that template", "custom-nuclei:internal-admin", { extended: { customNuclei: { status: "completed", templatesRun: ["another"] } } }, "0 fixed"],
    ["a customer's own check that ran and didn't find it", "custom-nuclei:internal-admin", { extended: { customNuclei: { status: "completed", templatesRun: ["internal-admin"] } } }, "1 fixed"],
  ])("counts a missing finding as fixed only if the latest scan could have seen it: %s", async (_name, checkId, latest, want) => {
    const scans: Scan[] = [
      { id: "scan-latest", url: SITE, daysAgo: 0, score: 80, ...latest },
      { id: "scan-old", url: SITE, daysAgo: 25, score: 60, findings: [finding({ checkId })] },
    ];
    await sendMonthlyDigest(database({ owner: "owner-1", email: "jo@example.com", sites: [SITE], scans }).client);
    expect(sendEmailMock.mock.calls[0][0].html).toContain(want);
  });

  it("reads whole results a few at a time, and only for sites where a finding is gone", async () => {
    const sites = Array.from({ length: 12 }, (_, i) => `https://s${i}.example.com`);
    // The first site still has its finding; the other eleven don't.
    const scans = sites.flatMap((url, i): Scan[] => [
      { id: `latest-${i}`, url, daysAgo: 0, score: 80, findings: i === 0 ? [finding()] : [] },
      { id: `old-${i}`, url, daysAgo: 25, score: 60, findings: [finding()] },
    ]);
    const db = database({ owner: "owner-1", email: "jo@example.com", sites, scans });
    const wholeReads = new Set<string[]>();
    onWholeRead(db, (ids) => wholeReads.add(ids));

    await sendMonthlyDigest(db.client);

    const reads = [...wholeReads];
    expect(reads.flat().sort()).toEqual(sites.slice(1).map((_, i) => `result-latest-${i + 1}`).sort());
    expect(Math.max(...reads.map((ids) => ids.length))).toBeLessThanOrEqual(5);
    expect(sendEmailMock.mock.calls[0][0].html.match(/1 fixed/g)).toHaveLength(11);
  });

  it("claims nothing fixed when the latest result is deleted before its coverage is read", async () => {
    const scans: Scan[] = [
      { id: "scan-latest", url: SITE, daysAgo: 0, score: 80 },
      { id: "scan-old", url: SITE, daysAgo: 25, score: 60, findings: [finding()] },
    ];
    const db = database({ owner: "owner-1", email: "jo@example.com", sites: [SITE], scans });
    onWholeRead(db, () => {
      db.tables.scan_results = db.tables.scan_results.filter((r) => r.id !== "result-scan-latest");
    });

    await sendMonthlyDigest(db.client);
    expect(sendEmailMock.mock.calls[0][0].html).toContain("0 fixed");
  });

  it("reports an error instead of a count when the latest scan's coverage can't be read", async () => {
    const scans: Scan[] = [
      { id: "scan-latest", url: SITE, daysAgo: 0, score: 80 },
      { id: "scan-old", url: SITE, daysAgo: 25, score: 60, findings: [finding()] },
    ];
    const db = database({ owner: "owner-1", email: "jo@example.com", sites: [SITE], scans });
    // Scores take two pages (the rows, then the empty one) and so do findings; coverage is next.
    db.fail({ table: "scan_results", op: "select", message: "coverage unavailable", after: 4 });

    expect(await sendMonthlyDigest(db.client)).toMatchObject({ sent: 0, errors: ["owner-1: coverage unavailable"] });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("does not compute a delta when no scan is old enough to count as a real comparison", async () => {
    const scans = [
      { id: "scan-latest", url: SITE, daysAgo: 0, score: 90 },
      { id: "scan-too-recent", url: SITE, daysAgo: 2, score: 70 },
    ];
    await sendMonthlyDigest(database({ owner: "owner-1", email: "jo@example.com", sites: [SITE], scans }).client);

    const call = sendEmailMock.mock.calls[0][0];
    expect(call.html).toContain("no prior scan to compare");
    expect(call.html).not.toContain("(+");
  });

  it("records a per-owner error and keeps processing the remaining owners", async () => {
    const account = (n: number): Account => ({ owner: `owner-${n}`, email: `${n}@example.com`, sites: [`https://${n}.example.com`], scans: [{ id: `scan-${n}`, url: `https://${n}.example.com`, daysAgo: 0, score: 100 }] });
    sendEmailMock.mockResolvedValueOnce({ ok: false, error: "Resend responded 500" }).mockResolvedValueOnce({ ok: true });

    const result = await sendMonthlyDigest(database(account(1), account(2)).client);

    expect(result.sent).toBe(1);
    expect(result.skipped).toBe(0);
    expect(result.errors).toEqual(["owner-1: Resend responded 500"]);
  });
});
