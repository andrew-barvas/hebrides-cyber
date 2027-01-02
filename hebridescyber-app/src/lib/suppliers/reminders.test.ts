import { beforeEach, describe, expect, it, vi } from "vitest";

const { sendEmail, recordNotice } = vi.hoisted(() => ({ sendEmail: vi.fn(), recordNotice: vi.fn() }));
vi.mock("../email", async (original) => ({ ...(await original<typeof import("../email")>()), sendEmail }));
vi.mock("../notices", () => ({ recordNotice }));
import { memoryDb } from "../threatWatch/testDb";
import { newlyDue, sendSupplierReminders, supplierEmail } from "./reminders";
import { dueNow, reviewedThisYear } from "./types";

const now = new Date("2027-03-15T08:00:00Z");
const today = "2027-03-15";
const supplier = (id: string, over: Record<string, unknown> = {}) => ({ id, owner: "ann", name: `Supplier ${id}`, certificates: [], next_review_on: null, reminded_on: null, ...over });
const database = (suppliers: Array<Record<string, unknown>>) => memoryDb({ suppliers, users: [{ id: "ann", email: "ann@example.test" }, { id: "bob", email: "bob@example.test" }] });

beforeEach(() => {
  sendEmail.mockReset().mockResolvedValue({ ok: true });
  recordNotice.mockReset();
});

describe("what needs doing about a supplier", () => {
  const cert = (expiresOn: string | null) => ({ next_review_on: null, certificates: [{ name: "ISO 27001", expiresOn }] });

  it("counts a review from the day it is due", () => {
    expect(dueNow({ next_review_on: "2027-03-16", certificates: [] }, today)).toEqual([]);
    expect(dueNow({ next_review_on: today, certificates: [] }, today)).toEqual([{ on: today, text: "Review due 15 March 2027" }]);
  });

  it("counts a certificate from 30 days before it runs out, and says when it has", () => {
    expect(dueNow(cert(null), today)).toEqual([]);
    expect(dueNow(cert("2027-04-15"), today)).toEqual([]);
    expect(dueNow(cert("2027-04-14"), today)).toEqual([{ on: today, text: "ISO 27001 runs out on 14 April 2027" }]);
    expect(dueNow(cert(today), today)[0].text).toBe("ISO 27001 runs out on 15 March 2027");
    expect(dueNow(cert("2027-03-14"), today)[0].text).toBe("ISO 27001 ran out on 14 March 2027");
  });

  it("counts a review as this year's for twelve months", () => {
    expect([null, "2026-03-14", "2026-03-15", today].map((d) => reviewedThisYear({ last_reviewed_on: d }, today))).toEqual([false, false, true, true]);
  });
});

describe("supplier reminders", () => {
  it("sends each account one email, once for each date", async () => {
    const db = database([
      supplier("a", { next_review_on: "2027-03-15" }),
      supplier("b", { certificates: [{ name: "ISO 27001", expiresOn: "2027-04-01" }] }),
      supplier("later", { next_review_on: "2027-03-16" }),
      supplier("c", { owner: "bob", next_review_on: "2027-03-01", reminded_on: "2027-03-01" }),
    ]);
    expect(await sendSupplierReminders(db.client, { now })).toEqual({ due: 2, sent: 1, errors: [] });
    expect(sendEmail).toHaveBeenCalledTimes(1);
    expect(sendEmail).toHaveBeenCalledWith(expect.objectContaining({ to: "ann@example.test", subject: "2 suppliers need a look" }));
    expect(recordNotice).toHaveBeenCalledWith(db.client, { owner: "ann", kind: "supplier-due", title: "2 suppliers need a look", path: "/dashboard/suppliers" });
    expect(await sendSupplierReminders(db.client, { now })).toEqual({ due: 0, sent: 0, errors: [] });
    // The next day, only the supplier whose date has come since.
    expect(await sendSupplierReminders(db.client, { now: new Date("2027-03-16T08:00:00Z") })).toEqual({ due: 1, sent: 1, errors: [] });
    expect(sendEmail).toHaveBeenLastCalledWith(expect.objectContaining({ subject: "A supplier needs a look: Supplier later" }));
  });

  it("writes again about a supplier whose other date comes due", () => {
    const row = { id: "a", owner: "ann", name: "A", next_review_on: "2027-03-01", reminded_on: "2027-03-01", certificates: [{ name: "SOC 2", expiresOn: "2027-04-10" }] };
    expect(newlyDue(row, today)).toEqual(["SOC 2 runs out on 10 April 2027"]);
  });

  it("gives the dates back when the email doesn't go, naming nobody", async () => {
    sendEmail.mockResolvedValue({ ok: false, error: "refused ann@example.test" });
    const db = database([supplier("a", { next_review_on: today }), supplier("b", { next_review_on: today, reminded_on: "2026-03-15" })]);
    const out = await sendSupplierReminders(db.client, { now });
    expect(out).toMatchObject({ due: 2, sent: 0, errors: [expect.not.stringContaining("example.test")] });
    expect(db.tables.suppliers.map((s) => s.reminded_on)).toEqual([null, "2026-03-15"]);
    expect(recordNotice).not.toHaveBeenCalled();
  });

  it("does nothing before the migration, and fails loudly when it can't read", async () => {
    const db = database([supplier("a", { next_review_on: today })]);
    db.fail({ table: "suppliers", op: "select", message: "no such table", code: "42P01", once: true });
    expect(await sendSupplierReminders(db.client, { now })).toEqual({ due: 0, sent: 0, errors: [] });
    db.fail({ table: "suppliers", op: "select", message: "timeout" });
    await expect(sendSupplierReminders(db.client, { now })).rejects.toThrow(/could not read the supplier registers/i);
  });

  it("writes a supplier's name as text", () => {
    expect(supplierEmail([{ name: "<b>Acme</b>", lines: ["Review due 1 March 2027"] }], "https://www.hebridescyber.co.uk").html).toContain("&lt;b&gt;Acme&lt;/b&gt;");
  });
});
