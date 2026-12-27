// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const audit = vi.hoisted(() => vi.fn());
vi.mock("./audit", () => ({ logAuditEvent: audit }));

import { groupByClient, type Client } from "./clientGroups";
import { createClient, deleteClient, loadClients, setSiteClient, updateClient } from "./clients";

/** Answers each table's query with `answers[table]` and keeps every call made. */
function fake(answers: Record<string, { data?: unknown; error?: { message: string; code?: string } | null }>) {
  const calls: unknown[][] = [];
  const sb = {
    from: (table: string) => {
      const chain: unknown = new Proxy({}, {
        get: (_t, prop: string) => {
          if (prop === "then") return (done: (v: unknown) => void) => done({ data: null, error: null, ...answers[table] });
          return (...args: unknown[]) => (calls.push([table, prop, ...args]), chain);
        },
      });
      return chain;
    },
  } as unknown as SupabaseClient;
  return { sb, calls };
}
const ROW = { id: "c1", name: "Acme", contact_name: "Jo", contact_email: "jo@acme.test", archived_at: null };
const ACME: Client = { id: "c1", name: "Acme", contactName: "Jo", contactEmail: "jo@acme.test", archived: false };
const NOW = new Date("2026-12-27T12:00:00Z");

beforeEach(() => {
  audit.mockReset();
});

describe("clients", () => {
  it("lists only the account's clients and its sites that have one", async () => {
    const { sb, calls } = fake({ clients: { data: [ROW] }, monitored_targets: { data: [{ id: "s1", client_id: "c1" }] } });
    expect(await loadClients(sb, "u1")).toEqual({ clients: [ACME], sites: { s1: "c1" } });
    expect(calls).toContainEqual(["clients", "eq", "owner", "u1"]);
    expect(calls).toContainEqual(["monitored_targets", "eq", "owner", "u1"]);
  });

  it.each(["clients", "monitored_targets"])("doesn't pass off a failed read of %s as an empty list", async (table) => {
    await expect(loadClients(fake({ [table]: { error: { message: "down" } } }).sb, "u1")).rejects.toThrow("down");
  });

  it("saves blank contact details as none, and keeps them out of the audit log", async () => {
    const { sb, calls } = fake({ clients: { data: ROW } });
    expect(await createClient(sb, "u1", { name: "Acme", contactName: "", contactEmail: "jo@acme.test" })).toEqual({ status: "ok", client: ACME });
    expect(calls).toContainEqual(["clients", "insert", { owner: "u1", name: "Acme", contact_name: null, contact_email: "jo@acme.test" }]);
    expect(audit).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(audit.mock.calls[0][1])).not.toMatch(/jo/i);
  });

  it("says why a client wasn't added", async () => {
    expect(await createClient(fake({ clients: { error: { message: "duplicate", code: "23505" } } }).sb, "u1", { name: "Acme" })).toEqual({ status: "name_taken" });
    expect(await createClient(fake({ clients: { error: { message: "clients_limit", code: "23514" } } }).sb, "u1", { name: "Acme" })).toEqual({ status: "too_many" });
    await expect(createClient(fake({ clients: { error: { message: "down" } } }).sb, "u1", { name: "Acme" })).rejects.toThrow("down");
    expect(audit).not.toHaveBeenCalled();
  });

  it("changes only what was sent", async () => {
    const { sb, calls } = fake({ clients: { data: { ...ROW, archived_at: NOW.toISOString() } } });
    expect(await updateClient(sb, "u1", "c1", { archived: true }, NOW)).toEqual({ status: "ok", client: { ...ACME, archived: true } });
    expect(calls).toContainEqual(["clients", "update", { archived_at: NOW.toISOString() }]);
    expect(calls).toContainEqual(["clients", "eq", "owner", "u1"]);
    await updateClient(sb, "u1", "c1", { archived: false }, NOW);
    expect(calls).toContainEqual(["clients", "update", { archived_at: null }]);
  });

  it("finds nothing to change, delete or assign on another account", async () => {
    const none = () => fake({}).sb;
    expect(await updateClient(none(), "u1", "c9", { name: "x" })).toEqual({ status: "not_found" });
    expect(await deleteClient(none(), "u1", "c9")).toBe(false);
    expect(await setSiteClient(none(), "u1", "s9", null)).toBe(false);
    expect(await setSiteClient(fake({ monitored_targets: { error: { message: "fk", code: "23503" } } }).sb, "u1", "s1", "theirs")).toBe(false);
    expect(audit).not.toHaveBeenCalled();
  });

  it("records a deletion and a site moving", async () => {
    expect(await deleteClient(fake({ clients: { data: { name: "Acme" } } }).sb, "u1", "c1")).toBe(true);
    const { sb, calls } = fake({ monitored_targets: { data: { target_url: "https://a.test" } } });
    expect(await setSiteClient(sb, "u1", "s1", "c1")).toBe(true);
    expect(calls).toContainEqual(["monitored_targets", "update", { client_id: "c1" }]);
    expect(calls).toContainEqual(["monitored_targets", "eq", "owner", "u1"]);
    expect(audit.mock.calls.map((c) => c[1].action)).toEqual(["client.deleted", "site_client.updated"]);
  });
});

describe("groupByClient", () => {
  const sites = [{ id: "a" }, { id: "b" }, { id: "c" }];
  const zed = { ...ACME, id: "c2", name: "Zed" };

  it("puts sites under their client, then those with none", () => {
    expect(groupByClient(sites, { clients: [ACME, zed], sites: { c: "c1", a: "c2" } })).toEqual([
      { client: ACME, sites: [{ id: "c" }] },
      { client: zed, sites: [{ id: "a" }] },
      { client: null, sites: [{ id: "b" }] },
    ]);
  });

  it("never loses a site, and leaves an unassigned list as it was", () => {
    expect(groupByClient(sites, null)).toEqual([{ client: null, sites }]);
    expect(groupByClient(sites, { clients: [ACME], sites: { a: "gone" } })).toEqual([{ client: null, sites }]);
  });
});
