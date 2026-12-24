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
type Scan = { id: string; url: string; daysAgo: number; score: number; findings?: Finding[]; extended?: Record<string, unknown> };
type Account = { owner: string; email?: string; sites: string[]; scans?: Scan[] };

function database(...accounts: Account[]): MemoryDb {
  const at = (daysAgo: number) => new Date(now - daysAgo * DAYS).toISOString();
  return memoryDb({
    subscriptions: accounts.map((a) => ({ id: `sub-${a.owner}`, owner: a.owner, status: "active" })),
    users: accounts.flatMap((a) => (a.email ? [{ id: a.owner, email: a.email }] : [])),
    monitored_targets: accounts.flatMap((a) => a.sites.map((target_url) => ({ id: `${a.owner} ${target_url}`, owner: a.owner, target_url }))),
    scans: accounts.flatMap((a) => (a.scans ?? []).map((s) => ({ id: s.id, owner: a.owner, status: "completed", target_url: s.url, created_at: at(s.daysAgo) }))),
    scan_results: accounts.flatMap((a) => (a.scans ?? []).map((s) => ({ id: `result-${s.id}`, scan_id: s.id, score: s.score, results: { findings: s.findings ?? [], ...(s.extended ? { extended: s.extended } : {}) } }))),
  });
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

  it.each<[string, Record<string, unknown> | undefined, string]>([
    ["didn't run the check", undefined, "0 fixed"],
    ["ran without that template", { customNuclei: { status: "completed", templatesRun: ["another"] } }, "0 fixed"],
    ["ran that template", { customNuclei: { status: "completed", templatesRun: ["internal-admin"] } }, "1 fixed"],
  ])("counts a customer's own check as fixed only if the latest scan ran it: %s", async (_name, extended, want) => {
    const scans: Scan[] = [
      { id: "scan-latest", url: SITE, daysAgo: 0, score: 80, extended },
      { id: "scan-old", url: SITE, daysAgo: 25, score: 60, findings: [finding({ checkId: "custom-nuclei:internal-admin" })] },
    ];
    await sendMonthlyDigest(database({ owner: "owner-1", email: "jo@example.com", sites: [SITE], scans }).client);
    expect(sendEmailMock.mock.calls[0][0].html).toContain(want);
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
