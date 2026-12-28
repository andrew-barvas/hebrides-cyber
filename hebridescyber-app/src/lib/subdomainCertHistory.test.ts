import { describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { pastCertHosts } from "./subdomainCertHistory";

const SCANS = [
  { id: "1", target_url: "https://example.com/" },
  { id: "2", target_url: "https://example.com/shop" },
  { id: "3", target_url: "https://other.example" },
];
const ISSUE = { certName: "*.example.com", hosts: ["a.example.com"], state: "expired" };

type Reply = { data: unknown; error: { message: string } | null };
function db(results: Reply, scans: Reply = { data: SCANS, error: null }) {
  const asked: string[][] = [];
  const query = (reply: Reply, after = "") => ({
    eq: () => query(reply, after),
    in: (_: string, ids: string[]) => {
      if (!after) asked.push(ids);
      return query(reply, after);
    },
    gt: (_: string, id: string) => query(reply, id),
    order: () => ({ limit: async () => ({ ...reply, data: ((reply.data ?? []) as { id: string }[]).filter((r) => r.id > after) }) }),
  });
  const from = vi.fn((table: string) => ({ select: () => query(table === "scans" ? scans : results) }));
  return { client: { from } as unknown as SupabaseClient, asked };
}

describe("pastCertHosts", () => {
  it("collects every certificate reported on this site, whatever page was scanned", async () => {
    const { client, asked } = db({ data: [{ id: "r1", issues: [ISSUE] }, { id: "r2", issues: null }], error: null });
    expect(await pastCertHosts(client, "owner", "https://example.com")).toEqual([{ certName: "*.example.com", hosts: ["a.example.com"] }]);
    expect(asked[0]).toEqual(["1", "2"]);
  });

  it("is null, never empty, when either read fails", async () => {
    const failed = { data: null, error: { message: "down" } };
    expect(await pastCertHosts(db(failed).client, "owner", "https://example.com")).toBeNull();
    expect(await pastCertHosts(db({ data: [], error: null }, failed).client, "owner", "https://example.com")).toBeNull();
  });

  it("is null when the database client throws", async () => {
    const client = { from: () => { throw new Error("no connection"); } } as unknown as SupabaseClient;
    expect(await pastCertHosts(client, "owner", "https://example.com")).toBeNull();
  });
});
