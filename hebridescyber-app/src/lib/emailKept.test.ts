// The emails nothing else would send again are kept when they aren't accepted.
import { beforeEach, describe, expect, it, vi } from "vitest";

const { sendEmail } = vi.hoisted(() => ({ sendEmail: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail }));

import { sendCriticalAlertEmail } from "./scanAlerts";
import { sendScanCompletionEmail } from "./scanCompletionEmail";
import { notifyScanFailed } from "./scanFailureEmail";
import type { ScanReport } from "./scanReport";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";
import { recordWebhookFailure } from "./webhookHealth";

const report = (scan_id: string, findings = [{ check_id: "a.b", severity: "critical", title: "Bad", status: "new" }]) =>
  ({ scan_id, target_url: "https://shop.example/", status: "completed", score: 60, new_finding_count: 1, fixed_finding_count: 0, findings }) as unknown as ScanReport;
const hook = { id: "w1", owner: "me", name: "SOC", url: "https://hooks.example.test/a", failure_count: 19 };

let db: MemoryDb;
const kept = () => db.rows("email_waiting").map((r) => [r.owner, r.person, r.subject]);

beforeEach(() => {
  sendEmail.mockReset().mockResolvedValue({ ok: false, error: "Resend responded 503" });
  vi.spyOn(console, "error").mockImplementation(() => {});
  db = memoryDb({
    users: [{ id: "me", email: "me@shop.example" }],
    subscriptions: [{ owner: "me", plan: "pro", status: "active", notify_email: true, notify_score_threshold: null, notify_severity_min: null }],
    webhooks: [{ ...hook }],
    scan_jobs: [{ id: "j1", owner: "me", target_url: "https://shop.example/", scan_id: null, status: "failed", failure_code: "site_unreachable", failure_notified_at: null, failure_emailed_at: null, cancel_requested_at: null, retest_check_ids: null, created_at: "2027-01-02T09:00:00Z", finished_at: "2027-01-02T09:10:00Z" }],
  });
});

describe("an email that isn't accepted is kept", () => {
  it("about an urgent finding, one for each scan", async () => {
    await sendCriticalAlertEmail(db.client, "me", report("s1"));
    await sendCriticalAlertEmail(db.client, "me", report("s2"));
    expect(kept()).toEqual([["me", "me", "New critical finding on shop.example"], ["me", "me", "New critical finding on shop.example"]]);
  });

  it("about a finished scan, only the site's latest", async () => {
    await sendScanCompletionEmail(db.client, "me", report("s1"));
    await sendScanCompletionEmail(db.client, "me", report("s2"));
    expect(kept()).toEqual([["me", "me", "Scan complete: shop.example — 60/100"]]);
    expect(db.rows("email_waiting")[0].html).toContain("/dashboard/scans/s2");
  });

  it("about a scan that failed", async () => {
    await notifyScanFailed(db.client, "j1", "https://x.test");
    expect(kept()).toEqual([["me", "me", expect.stringContaining("shop.example")]]);
  });

  it("about a webhook we switched off", async () => {
    await recordWebhookFailure(db.client, hook, "HTTP 400", new Date());
    expect(kept()).toEqual([["me", "me", "We've stopped sending to one of your webhooks"]]);
  });
});
