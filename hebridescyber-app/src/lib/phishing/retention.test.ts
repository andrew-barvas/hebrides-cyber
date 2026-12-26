import { describe, expect, it } from "vitest";
import { applyPhishingRetention } from "./retention";
import { fakeSupabase, has } from "./testFixtures";

const NOW = new Date("2026-12-12T12:00:00Z");

describe("applyPhishingRetention", () => {
  it("summarises an old campaign before deleting its recipients, and deletes old closed assignments", async () => {
    const { client, calls } = fakeSupabase((call) => {
      if (call.table === "phishing_campaigns" && call.op === "select") return { data: [{ id: "c1", summary: null }, { id: "c2", summary: { delivered: 1 } }, { id: "c3", summary: null }] };
      if (call.table === "phishing_recipients" && call.op === "select") {
        if (has(call, "eq", "campaign_id", "c3")) return { data: [] };
        return { data: [{ id: "r1", department: null, delivery_status: "sent" }] };
      }
      if (call.table === "phishing_events") return { data: [{ id: "ev1", recipient_id: "r1", type: "reported" }] };
      if (call.table === "training_assignments") return { data: [{ id: "a1" }] };
      return {};
    });
    const r = await applyPhishingRetention(client, NOW);
    expect(r).toEqual({ ok: true, summarised: 1, campaignsCleared: 2, assignmentsDeleted: 2, errors: [] });
    const cutoff = "2025-12-12T12:00:00.000Z";
    expect(has(calls[0], "lt", "window_end", cutoff)).toBe(true);
    const update = calls.find((c) => c.op === "update");
    expect(update?.values).toMatchObject({ summary: { delivered: 1, reported: 1, reportRate: 100 } });
    const ops = calls.map((c) => `${c.table}:${c.op}`);
    expect(ops.indexOf("phishing_campaigns:update")).toBeLessThan(ops.indexOf("phishing_recipients:delete"));
    expect(calls.filter((c) => c.table === "phishing_recipients" && c.op === "delete")).toHaveLength(2);
    expect(calls.filter((c) => c.table === "training_assignments").map((c) => c.filters[0][1])).toEqual(["completed_at", "waived_at"]);
  });

  it("keeps the detail when the summary can't be written", async () => {
    const { client, calls } = fakeSupabase((call) => {
      if (call.table === "phishing_campaigns" && call.op === "select") return { data: [{ id: "c1", summary: null }] };
      if (call.table === "phishing_campaigns" && call.op === "update") return { error: { message: "boom" } };
      if (call.table === "phishing_recipients") return { data: [{ id: "r1", department: null, delivery_status: "sent" }] };
      return { data: [] };
    });
    const r = await applyPhishingRetention(client, NOW);
    expect(r.ok).toBe(false);
    expect(r.errors[0]).toMatch(/summary of c1: boom/);
    expect(calls.some((c) => c.table === "phishing_recipients" && c.op === "delete")).toBe(false);
  });

  it("no-ops before the migration and reports other errors", async () => {
    const missing = fakeSupabase(() => ({ error: { code: "42P01", message: 'relation "phishing_campaigns" does not exist' } }));
    expect(await applyPhishingRetention(missing.client, NOW)).toMatchObject({ ok: true, summarised: 0 });
    const broken = fakeSupabase(() => ({ error: { code: "XX000", message: "down" } }));
    expect(await applyPhishingRetention(broken.client, NOW)).toMatchObject({ ok: false, errors: ["phishing_campaigns: down"] });
  });

  it("reports recipient, event, delete and assignment errors without stopping", async () => {
    const { client } = fakeSupabase((call) => {
      if (call.table === "phishing_campaigns") return { data: [{ id: "c1", summary: null }, { id: "c2", summary: null }, { id: "c3", summary: {} }] };
      if (call.table === "phishing_recipients" && call.op === "select") {
        if (has(call, "eq", "campaign_id", "c1")) return { error: { message: "r" } };
        return { data: [{ id: "x", department: null, delivery_status: "sent" }] };
      }
      if (call.table === "phishing_events") return { error: { message: "e" } };
      if (call.table === "phishing_recipients" && call.op === "delete") return { error: { message: "d" } };
      if (call.table === "training_assignments") return { error: { message: "a" } };
      return {};
    });
    const r = await applyPhishingRetention(client, NOW);
    expect(r.ok).toBe(false);
    expect(r.errors).toEqual(["recipients of c1: r", "events of c2: e", "deleting recipients of c3: d", "training_assignments (completed_at): a", "training_assignments (waived_at): a"]);
  });
});
