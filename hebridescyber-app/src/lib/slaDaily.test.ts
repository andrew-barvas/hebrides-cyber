// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { sendDailySlaAlerts } from "./slaDaily";

const now = new Date("2026-12-25T07:00:00Z");
const finding = (id: string, owner: string, target_host: string, over: object = {}) => ({ id, owner, target_host, resolved_at: null, sla_breach_notified_at: null, ...over });
const db = () =>
  fakeDb({
    subscriptions: [{ id: "s1", owner: "agency", plan: "agency", status: "active" }, { id: "s2", owner: "basic", plan: "basic", status: "active" }, { id: "s3", owner: "left", plan: "agency", status: "canceled" }],
    users: [{ id: "agency", is_admin: false }, { id: "admin", is_admin: true }],
    monitored_targets: [["agency", "a.test"], ["agency", "fixed.test"], ["agency", "told.test"], ["basic", "b.test"], ["left", "l.test"], ["admin", "x.test"]].map(([owner, h], i) => ({ id: `${i}`, owner, target_url: `https://${h}/` })),
    finding_lifecycle: [
      finding("8", "agency", "removed.test"),
      finding("1", "agency", "a.test"), finding("2", "agency", "a.test"), finding("3", "agency", "fixed.test", { resolved_at: "2026-12-01" }), finding("4", "agency", "told.test", { sla_breach_notified_at: "2026-12-01" }),
      finding("5", "basic", "b.test"), finding("6", "left", "l.test"), finding("7", "admin", "x.test"),
    ],
  });

it("checks each site once, only for accounts with remediation targets and something left to tell", async () => {
  const send = vi.fn(async () => [] as string[]);
  const d = db();
  expect(await sendDailySlaAlerts(d as unknown as SupabaseClient, now, send)).toEqual({ sites: 2, errors: [] });
  expect(send.mock.calls.map((c) => (c as unknown[]).slice(1))).toEqual([["agency", "a.test", now], ["admin", "x.test", now]]);
});

it("reports an alert that couldn't be sent", async () => {
  const send = vi.fn(async (_db: unknown, owner: string) => (owner === "agency" ? ["email failed: no key"] : []));
  expect((await sendDailySlaAlerts(db() as unknown as SupabaseClient, now, send)).errors).toEqual(["email failed: no key"]);
});

it("reports what it couldn't read", async () => {
  const send = vi.fn(async () => [] as string[]);
  const d = db();
  d.failing.finding_lifecycle = { message: "down" };
  expect((await sendDailySlaAlerts(d as unknown as SupabaseClient, now, send)).errors).toHaveLength(2);
  d.failing.subscriptions = { message: "down" };
  await expect(sendDailySlaAlerts(d as unknown as SupabaseClient, now, send)).rejects.toThrow("down");
  expect(send).not.toHaveBeenCalled();
});
