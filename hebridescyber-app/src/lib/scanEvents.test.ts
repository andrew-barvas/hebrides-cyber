import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ScanReport } from "./scanReport";
import { MAX_EVENT_FINDINGS, queueNewFindings, queueScanFailed } from "./scanEvents";
import { memoryDb } from "./threatWatch/testDb";

const world = (events: string[]) => memoryDb({ webhooks: [{ id: "w1", owner: "o1", events, disabled_at: null }, { id: "w2", owner: "o2", events, disabled_at: null }], webhook_deliveries: [] });
type Sent = { event_id: string; event_type: string; webhook_id: string; payload: { id: string; event: string; created_at: string; data: Record<string, unknown> } };
const sent = (d: ReturnType<typeof world>) => d.rows("webhook_deliveries") as unknown as Sent[];

type Found = ScanReport["findings"][number];
const finding = (over: Partial<Found> = {}): Found => ({ check_id: "headers.csp", severity: "low", title: "No CSP", detail: "long detail", remediation: "add one", status: "new", ...over });
const report = (findings: Found[], over: Partial<ScanReport> = {}) =>
  ({ scan_id: "s1", target_url: "https://shop.example.com", status: "completed", created_at: "2026-12-26T10:00:00.000Z", score: 70, compared_to_previous_scan: true, findings, critical_paths: [], ...over }) as ScanReport;

let errors: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  errors = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

describe("queueNewFindings", () => {
  it("queues one event with the new findings, worst first, for the owner's subscribed webhooks", async () => {
    const d = world(["findings.new"]);
    await queueNewFindings(d.client, "o1", report([finding(), finding({ status: "unchanged", title: "Old" }), finding({ severity: "critical", title: "Bad", cve_ids: ["CVE-2026-1"], check_id: "x.y" })]), null);
    expect(sent(d)).toHaveLength(1);
    const [row] = sent(d);
    expect(row).toMatchObject({ webhook_id: "w1", event_type: "findings.new" });
    expect(row.payload).toMatchObject({ id: row.event_id, event: "findings.new" });
    expect(row.payload.data).toEqual({
      scan_id: "s1", target_url: "https://shop.example.com", score: 70, new_finding_count: 2, truncated: false,
      findings: [
        { check_id: "x.y", severity: "critical", title: "Bad", cve_ids: ["CVE-2026-1"] },
        { check_id: "headers.csp", severity: "low", title: "No CSP", cve_ids: [] },
      ],
      links: { scan: "https://www.hebridescyber.co.uk/dashboard/scans/s1" },
    });
  });

  it("queues the same scan once, however often it is told", async () => {
    const d = world(["findings.new"]);
    await queueNewFindings(d.client, "o1", report([finding()]), null);
    await queueNewFindings(d.client, "o1", report([finding()]), null);
    expect(sent(d)).toHaveLength(1);
  });

  it.each([
    ["a first scan has nothing to compare with", report([finding({ status: null })], { compared_to_previous_scan: false })],
    ["nothing is new", report([finding({ status: "unchanged" })])],
    ["what's new is already triaged", report([finding({ triage: { state: "accepted_risk", reason: "ok", expires_at: null, triaged_at: "t" } as Found["triage"] })])],
  ])("says nothing when %s", async (_why, r) => {
    const d = world(["findings.new"]);
    await queueNewFindings(d.client, "o1", r, null);
    expect(sent(d)).toEqual([]);
  });

  it("leaves out what was only missing from the scan before because that one couldn't look", async () => {
    const d = world(["findings.new"]);
    const r = report([finding({ check_id: "nuclei.old" }), finding({ check_id: "headers.csp" })]);
    await queueNewFindings(d.client, "o1", r, new Set(["headers.csp"]));
    expect(sent(d)[0].payload.data).toMatchObject({ new_finding_count: 1, findings: [{ check_id: "headers.csp" }] });
    const none = world(["findings.new"]);
    await queueNewFindings(none.client, "o1", r, new Set());
    expect(sent(none)).toEqual([]);
  });

  it("never cuts a character in half, which the database refuses", async () => {
    const d = world(["findings.new"]);
    await queueNewFindings(d.client, "o1", report([finding({ title: `${"a".repeat(199)}😀` })]), null);
    expect((sent(d)[0].payload.data.findings as Array<{ title: string }>)[0].title).toBe("a".repeat(199));
  });

  it("tries again when the queue can't be reached for a moment", async () => {
    vi.useFakeTimers();
    try {
      const d = world(["findings.new"]);
      d.fail({ table: "webhooks", op: "select", message: "blip", once: true });
      const done = queueNewFindings(d.client, "o1", report([finding()]), null);
      await vi.runAllTimersAsync();
      await done;
      expect(sent(d)).toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("isn't sent to a webhook that only wants finished scans", async () => {
    const d = world(["scan.completed"]);
    await queueNewFindings(d.client, "o1", report([finding()]), null);
    expect(sent(d)).toEqual([]);
  });

  it("stays inside the queue's 64 KB row, and says it was cut", async () => {
    const d = world(["findings.new"]);
    const many = Array.from({ length: 400 }, (_, i) => finding({ title: "漢".repeat(5000), check_id: `c.${i}`.padEnd(3000, "漢"), cve_ids: Array.from({ length: 200 }, (_, n) => `CVE-2026-${10000 + n}`) }));
    await queueNewFindings(d.client, "o1", report(many), null);
    const { payload } = sent(d)[0];
    expect(payload.data).toMatchObject({ new_finding_count: 400, truncated: true });
    const listed = payload.data.findings as unknown[];
    expect(listed.length).toBeGreaterThan(10);
    expect(listed.length).toBeLessThanOrEqual(MAX_EVENT_FINDINGS);
    expect(Buffer.byteLength(JSON.stringify(payload))).toBeLessThan(60_000);
  });

  it("never throws, and logs no site name, when it can't be queued", async () => {
    const d = world(["findings.new"]);
    vi.spyOn(d.client, "from").mockImplementation(() => {
      throw new Error("https://shop.example.com is down");
    });
    await expect(queueNewFindings(d.client, "o1", report([finding()]), null)).resolves.toBeUndefined();
    expect(errors).toHaveBeenCalled();
    expect(JSON.stringify(errors.mock.calls)).not.toContain("shop.example.com");
  });
});

describe("queueScanFailed", () => {
  const job = { id: "j1", owner: "o1", target_url: "https://shop.example.com", scan_id: "s1", failure_code: "ownership" };

  it("queues the reason in the words the customer's own email uses", async () => {
    const d = world(["scan.failed"]);
    await queueScanFailed(d.client, job);
    await queueScanFailed(d.client, job);
    expect(sent(d)).toHaveLength(1);
    const { data, event } = sent(d)[0].payload;
    expect(event).toBe("scan.failed");
    expect(data).toMatchObject({ scan_id: "s1", target_url: "https://shop.example.com", reason: "ownership", links: { scan: "https://www.hebridescyber.co.uk/dashboard/scans/s1" } });
    expect(String(data.message)).toMatch(/\w+ .*\./);
  });

  it("links to the list of scans when there is no scan to open", async () => {
    const d = world(["scan.failed"]);
    await queueScanFailed(d.client, { ...job, scan_id: null });
    expect(sent(d)[0].payload.data).toMatchObject({ scan_id: null, links: { scan: "https://www.hebridescyber.co.uk/dashboard/scans" } });
  });
});
