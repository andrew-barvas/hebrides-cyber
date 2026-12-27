import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it } from "vitest";
import { memoryDb } from "../threatWatch/testDb";
import { readOnlyDb } from "./readOnlyDb";

describe("readOnlyDb", () => {
  it("reads", async () => {
    const db = memoryDb({ scans: [{ id: "s1", owner: "a" }, { id: "s2", owner: "b" }] });
    const { data } = await readOnlyDb(db.client).from("scans").select("id").eq("owner", "a");
    expect(data).toEqual([{ id: "s1" }]);
  });

  it("refuses every write, whoever asks", () => {
    const db = memoryDb({ scan_jobs: [] });
    const table = readOnlyDb(db.client).from("scan_jobs");
    expect(() => table.insert({ target_url: "https://a.example" })).toThrow(/read-only/);
    expect(() => table.upsert({})).toThrow(/read-only/);
    expect(() => table.update({})).toThrow(/read-only/);
    expect(() => table.delete()).toThrow(/read-only/);
    expect(db.rows("scan_jobs")).toEqual([]);
  });

  it("runs only the database functions known to read, and nothing else a client can do", () => {
    const db = memoryDb();
    const sb = readOnlyDb({ ...db.client, auth: { admin: {} }, storage: {} } as unknown as SupabaseClient);
    expect(() => sb.rpc("claim_scan_job")).toThrow(/read-only/);
    expect(() => sb.auth).toThrow(/read-only/);
    expect(() => sb.storage).toThrow(/read-only/);
    db.functions.threat_exposure_page = () => [];
    expect(() => sb.rpc("threat_exposure_page", {})).not.toThrow();
  });
});
