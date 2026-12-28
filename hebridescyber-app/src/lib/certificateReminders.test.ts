// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";
import { certificateNotice, sendCertificateReminders, stageFor } from "./certificateReminders";

const now = new Date("2026-12-25T07:00:00Z");
const inDays = (n: number) => new Date(now.getTime() + n * 86_400_000).toISOString();
const cert = (left: number, lifetime = 365) => ({ validTo: inDays(left), validFrom: inDays(left - lifetime) });

describe("stageFor", () => {
  it.each([[31, null], [30, 30], [15, 30], [14, 14], [7.5, 14], [7, 7], [2.5, 7], [1.5, 1], [0.5, 1], [-1, null]] as const)("%s days left is stage %s", (left, stage) => {
    expect(stageFor(cert(left), now)).toBe(stage);
  });
  it("leaves a certificate that renews itself alone until a week is left", () => {
    expect(stageFor(cert(29, 90), now)).toBeNull();
    expect(stageFor(cert(6, 90), now)).toBe(7);
  });
  it("leaves out stages a short certificate reaches every time it renews on schedule", () => {
    expect(stageFor(cert(6, 47), now)).toBeNull();
    expect(stageFor(cert(1.5, 47), now)).toBe(1);
    expect(stageFor(cert(1.5, 6), now)).toBeNull();
  });
  it("says nothing without an end date", () => {
    expect(stageFor({ validTo: null, validFrom: null }, now)).toBeNull();
  });
});

describe("sendCertificateReminders", () => {
  let db: FakeDb;
  const left: Record<string, number | null> = {};
  const deliver = vi.fn();
  const read = vi.fn(async (host: string) => {
    const days = left[host];
    return days == null ? null : { host, subject: host, subjectAltNames: [], issuer: "Test CA", ...cert(days), daysUntilExpiry: Math.floor(days), fingerprint: null, trustProblem: null };
  });
  const run = () => sendCertificateReminders(db as unknown as SupabaseClient, { read, safe: async () => undefined, deliver, now });

  beforeEach(() => {
    Object.assign(left, { "a.test": 10, "b.test": 200, "down.test": null });
    read.mockClear();
    deliver.mockReset().mockResolvedValue({ delivered: true, errors: [] });
    const target = (id: string, owner: string, target_url: string) => ({ id, owner, target_url });
    db = fakeDb({
      monitored_targets: [target("1", "paid", "https://a.test/"), target("2", "paid", "https://b.test"), target("3", "paid", "https://down.test"), target("4", "paid", "http://plain.test"), target("5", "free", "https://free.test"), target("6", "paid", "https://a.test:8443")],
      subscriptions: [{ owner: "paid", plan: "basic", status: "active" }, { owner: "free", plan: "basic", status: "canceled" }],
      users: [{ id: "paid", email: "p@x.test", is_admin: false }, { id: "free", email: "f@x.test", is_admin: false }],
    });
  });

  it("sends nothing about a site that gave no answer", async () => {
    for (let i = 0; i < 3; i++) read.mockResolvedValueOnce("no-answer" as never);
    expect(await run()).toEqual({ sites: 3, unanswered: 3, sent: 0, errors: [] });
  });

  it("reminds a paying account once per stage, and again after the next stage", async () => {
    expect(await run()).toEqual({ sites: 3, unanswered: 1, sent: 1, errors: [] });
    expect(read.mock.calls.flat().sort()).toEqual(["a.test", "b.test", "down.test"]);
    expect(deliver.mock.calls[0][3].lines).toEqual([expect.stringContaining("a.test: runs out on")]);
    expect((await run()).sent).toBe(0);
    left["a.test"] = 6;
    db.tables.certificate_reminders[0].valid_to = inDays(6);
    expect((await run()).sent).toBe(1);
    expect(deliver).toHaveBeenCalledTimes(2);
  });

  it("tries again tomorrow when nothing could be delivered, and names no customer in its errors", async () => {
    deliver.mockResolvedValue({ delivered: false, errors: ["email failed: p@x.test refused"] });
    const got = await run();
    expect(got.sent).toBe(0);
    expect(got.errors.join()).not.toContain("p@x.test");
    expect(db.tables.certificate_reminders).toEqual([]);
    deliver.mockRejectedValue(new Error("boom a.test"));
    expect((await run()).errors.join()).not.toContain("a.test");
    expect(db.tables.certificate_reminders).toEqual([]);
  });

  it("sends nothing to an account that switched these off, and claims nothing", async () => {
    db.tables.subscriptions[0].alerts_off = ["certificates"];
    expect(await run()).toMatchObject({ sent: 0, errors: [] });
    expect(deliver).not.toHaveBeenCalled();
    expect(db.tables.certificate_reminders ?? []).toEqual([]);
  });

  it("fails loudly when the sites can't be read, and reports a plan that can't be", async () => {
    db.failing.subscriptions = { message: "down" };
    expect((await run()).errors).toContain("an account's plan could not be read");
    db.failing.monitored_targets = { message: "down" };
    await expect(run()).rejects.toThrow("down");
  });
});

it("escapes what the certificate says", () => {
  const n = certificateNotice([{ host: "a.test", validTo: inDays(3), stage: 7, issuer: "<b>CA</b>" }, { host: "b.test", validTo: inDays(3), stage: 7, issuer: "x" }], "https://www.hebridescyber.co.uk");
  expect(n.html).toContain("&lt;b&gt;CA");
  expect(n.subject).toBe("2 of your certificates run out soon");
});
