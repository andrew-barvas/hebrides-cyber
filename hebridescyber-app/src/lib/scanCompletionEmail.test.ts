import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeSupabase } from "./phishing/testFixtures";
import type { ScanReport } from "./scanReport";

const { sendEmail } = vi.hoisted(() => ({ sendEmail: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail }));

import { sendScanCompletionEmail } from "./scanCompletionEmail";

const SUB = { status: "active", notify_email: true, notify_score_threshold: null, notify_severity_min: null };
const report = (over: object = {}) =>
  ({
    scan_id: "scan-1",
    target_url: "https://shop.example/",
    status: "completed",
    score: 64,
    new_finding_count: 1,
    fixed_finding_count: 2,
    findings: [{ severity: "critical", title: "a", status: "new" }, { severity: "high", title: "b", status: "unchanged" }],
    ...over,
  }) as unknown as ScanReport;
const db = (sub: object | null, user: object | null = { email: "ann@acme.example" }) => fakeSupabase((c) => ({ data: c.table === "subscriptions" ? sub : user })).client;

let logged: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  sendEmail.mockReset().mockResolvedValue({ ok: true });
  logged = vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("sendScanCompletionEmail", () => {
  it("emails the owner the score and a link to the scan", async () => {
    await sendScanCompletionEmail(db(SUB), "owner-1", report());
    expect(sendEmail).toHaveBeenCalledTimes(1);
    const mail = sendEmail.mock.calls[0][0] as { to: string; subject: string; html: string };
    expect(mail.to).toBe("ann@acme.example");
    expect(mail.subject).toBe("Scan complete: shop.example — 64/100");
    expect(mail.html).toContain("/dashboard/scans/scan-1");
  });

  it.each([
    ["there is no subscription", null, {}],
    ["the plan has lapsed", { ...SUB, status: "past_due" }, {}],
    ["they turned it off", { ...SUB, notify_email: false }, {}],
    ["the score is above their threshold", { ...SUB, notify_score_threshold: 60 }, {}],
    ["nothing new is severe enough", { ...SUB, notify_severity_min: "critical" }, { new_finding_count: 0 }],
  ])("sends nothing when %s", async (_why, sub, over) => {
    await sendScanCompletionEmail(db(sub), "owner-1", report(over));
    expect(sendEmail).not.toHaveBeenCalled();
  });

  it("sends nothing without an address", async () => {
    await sendScanCompletionEmail(db(SUB, null), "owner-1", report());
    expect(sendEmail).not.toHaveBeenCalled();
  });

  it("copes with a scan that has no score", async () => {
    await sendScanCompletionEmail(db(SUB), "owner-1", report({ score: null, findings: [] }));
    expect((sendEmail.mock.calls[0][0] as { subject: string }).subject).toContain("—/100");
  });

  it("never fails the scan, and logs the scan's id but not the address", async () => {
    sendEmail.mockResolvedValueOnce({ ok: false, error: "rejected ann@acme.example" });
    await sendScanCompletionEmail(db(SUB), "owner-1", report());
    sendEmail.mockRejectedValueOnce(new Error("down"));
    await sendScanCompletionEmail(db(SUB), "owner-1", report());
    expect(logged).toHaveBeenCalledTimes(2);
    const text = JSON.stringify(logged.mock.calls);
    expect(text).toContain("scan-1");
    expect(text).not.toContain("ann@acme.example");
  });
});
