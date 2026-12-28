// @vitest-environment node
import { beforeEach, describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { loadFindingHistory } from "./findingHistory";

const ME = "11111111-1111-4111-8111-111111111111";
const DEV = "22222222-2222-4222-8222-222222222222";
const OTHER = "33333333-3333-4333-8333-333333333333";
const HOST = "shop.example";
const CHECK = "headers.csp-absent";
const KEY = `${HOST}/${CHECK}`;
let db: ReturnType<typeof fakeDb>;

const log = (created_at: string, action: string, metadata: object, over: object = {}) => ({ id: `${created_at}${action}`, resource_type: "finding", resource_id: null, actor: ME, actor_email: "me@shop.example", owner: null, created_at, action, metadata, ...over });
const item = (over: object = {}) => ({ owner: ME, host: HOST, check_id: CHECK, ...over });
const load = async (owner = ME) => {
  const got = await loadFindingHistory(db as unknown as SupabaseClient, owner, HOST, CHECK);
  if (!got.ok) throw new Error(got.error.message);
  return got.entries;
};
const texts = async (owner = ME) => (await load(owner)).map((e) => e.text);

beforeEach(() => {
  db = fakeDb({
    finding_lifecycle: [{ owner: ME, target_host: HOST, check_id: CHECK, first_seen_at: "2026-11-01T00:00:00Z", resolved_at: null }],
    users: [{ id: ME, email: "me@shop.example" }, { id: DEV, email: "dev@shop.example" }],
    audit_logs: [],
  });
});

describe("loadFindingHistory", () => {
  it("tells the finding's story, newest first", async () => {
    db.tables.finding_lifecycle[0].resolved_at = "2026-12-20T00:00:00Z";
    db.tables.audit_logs = [
      log("2026-11-02T00:00:00Z", "finding.triaged", { items: [item({ state: "snoozed", reason: "After the sale" })] }),
      log("2026-11-03T00:00:00Z", "finding.untriaged", { items: [item({ state: "snoozed" })] }),
      log("2026-11-04T00:00:00Z", "finding.assigned", { assignee: DEV, items: [item()] }),
      log("2026-11-05T00:00:00Z", "finding.status_changed", { owner: ME, host: HOST, check_id: CHECK, from: "open", to: "in_progress" }, { actor_email: "dev@shop.example" }),
      log("2026-11-06T00:00:00Z", "finding.comment_added", { owner: ME, host: HOST, check_id: CHECK }),
      log("2026-11-07T00:00:00Z", "finding.unassigned", { items: [item()] }),
    ];
    const entries = await load();
    expect(entries.map((e) => e.text)).toEqual([
      "No longer found by a scan",
      "Unassigned",
      "Comment added",
      "Moved from Open to In progress",
      "Assigned to dev@shop.example",
      "Decision removed (was Snoozed)",
      "Marked Snoozed",
      "First found by a scan",
    ]);
    expect(entries.find((e) => e.text === "Marked Snoozed")).toMatchObject({ by: "me@shop.example", reason: "After the sale" });
    expect(entries[3].by).toBe("dev@shop.example");
    expect(entries[0].by).toBeNull();
  });

  it("keeps an earlier fix after the finding comes back", async () => {
    db.tables.finding_lifecycle[0].first_seen_at = "2026-12-10T00:00:00Z";
    db.tables.audit_logs = [log("2026-12-10T00:05:00Z", "finding.reopened", { items: [item({ first_seen_at: "2026-10-01T00:00:00Z", resolved_at: "2026-10-20T00:00:00Z", found_at: "2026-12-10T00:00:00Z" })] }, { actor: null, actor_email: null })];
    expect((await load()).map((e) => [e.text, e.at])).toEqual([
      ["Found again by a scan", "2026-12-10T00:00:00Z"],
      ["No longer found by a scan", "2026-10-20T00:00:00Z"],
      ["First found by a scan", "2026-10-01T00:00:00Z"],
    ]);
  });

  it("takes only this account's entry about this finding out of a bulk change", async () => {
    db.tables.audit_logs = [log("2026-11-02T00:00:00Z", "finding.triaged", { items: [item({ check_id: "other", state: "false_positive", reason: "Not this one" }), item({ state: "accepted_risk", reason: "Fine" })] })];
    expect(await load()).toEqual([expect.objectContaining({ text: "Marked Accepted / authorised", reason: "Fine" }), expect.objectContaining({ text: "First found by a scan" })]);
  });

  it("never shows another account's history of the same address", async () => {
    db.tables.audit_logs = [
      log("2026-11-02T00:00:00Z", "finding.triaged", { items: [item({ owner: OTHER, state: "snoozed", reason: "Secret" })] }, { resource_id: KEY }),
      log("2026-11-03T00:00:00Z", "finding.status_changed", { owner: OTHER, host: HOST, check_id: CHECK, from: "open", to: "mitigated" }, { resource_id: KEY }),
      log("2026-11-04T00:00:00Z", "finding.assigned", { assignee: DEV, count: 1 }, { resource_id: KEY, actor: OTHER }),
    ];
    expect(await texts()).toEqual(["First found by a scan"]);
    expect(await texts(OTHER)).toHaveLength(3);
  });

  it("reads assignments recorded before they listed their findings", async () => {
    db.tables.audit_logs = [log("2026-11-04T00:00:00Z", "finding.assigned", { assignee: DEV, count: 1 }, { resource_id: KEY })];
    expect(await texts()).toContain("Assigned to dev@shop.example");
  });

  it("shows when a long reason was cut", async () => {
    db.tables.audit_logs = [log("2026-11-02T00:00:00Z", "finding.triaged", { items: [item({ state: "snoozed", reason: "x".repeat(200) })] })];
    expect((await load())[0].reason).toBe(`${"x".repeat(200)}…`);
  });

  it("copes with a person whose details have been erased", async () => {
    db.tables.audit_logs = [log("2026-11-04T00:00:00Z", "finding.assigned", { assignee: "[erased]", items: [item()] }, { actor: null, actor_email: null })];
    expect((await load())[0]).toMatchObject({ text: "Assigned to a former team member", by: "A former team member" });
  });

  it("shows changes for a finding no scan has a record of", async () => {
    db.tables.finding_lifecycle = [];
    expect(await load()).toEqual([]);
    db.failing.finding_lifecycle = { code: "42P01", message: "missing" };
    expect(await load()).toEqual([]);
  });

  it.each(["finding_lifecycle", "audit_logs", "users"])("fails, rather than leaving a gap, when %s can't be read", async (table) => {
    db.tables.audit_logs = [log("2026-11-04T00:00:00Z", "finding.assigned", { assignee: DEV, items: [item()] })];
    db.failing[table] = { message: "down" };
    expect((await loadFindingHistory(db as unknown as SupabaseClient, ME, HOST, CHECK)).ok).toBe(false);
  });
});
