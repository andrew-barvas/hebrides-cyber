// @vitest-environment node
import { describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { buildSystemMap, loadSystemMap, type ScopeSystem } from "./engagementSystemMap";
import type { ScanEvidence } from "./siteChanges";

const site = (over: { ips?: string[]; cert?: string; on?: string; category?: string; unread?: boolean } = {}): ScanEvidence =>
  ({
    ips: over.ips,
    tls: over.cert ? { status: "checked", isHttps: true, certFingerprint: over.cert } : { status: "error", isHttps: true, note: "" },
    fingerprint: over.unread ? { status: "error", note: "" } : { status: "checked", technologies: over.on ? [{ name: over.on, category: over.category ?? "CDN", version: null, confidence: "high" }] : [] },
  }) as unknown as ScanEvidence;
const scope: ScopeSystem[] = [{ host: "shop.test", included: true }, { host: "old.test", included: false }, { host: "gone.test", included: false, taken_out_at: "2027-01-01T00:00:00Z" }];
const scans = (o: Record<string, ScanEvidence | ScanEvidence[]>) => Object.entries(o).map(([host, s]) => ({ host, scans: [s].flat() }));
const names = (g: { systems: Array<{ host: string; place: string }> }) => g.systems.map((s) => `${s.host} ${s.place}`);

describe("buildSystemMap", () => {
  it("groups what shares an address with a tested system, and says what each one is", () => {
    const map = buildSystemMap(scope, scans({ "shop.test": site({ ips: ["192.0.2.1"] }), "old.test": site({ ips: ["192.0.2.1"] }), "gone.test": site({ ips: ["192.0.2.1"] }), "blog.test": site({ ips: ["192.0.2.1"] }), "far.test": site({ ips: ["192.0.2.9"] }) }));
    expect(map.groups).toHaveLength(1);
    expect(map.groups[0]).toMatchObject({ addresses: ["192.0.2.1"], certificate: false, unsure: false });
    expect(names(map.groups[0])).toEqual(["old.test left_out", "gone.test taken_out", "shop.test in", "blog.test outside"]);
    expect(map).toMatchObject({ alone: [], behind: [], unknown: [] });
  });

  it("says nothing about systems that only share with each other outside the test", () => {
    const map = buildSystemMap(scope, scans({ "shop.test": site({ ips: ["192.0.2.1"] }), "a.test": site({ ips: ["192.0.2.5"] }), "b.test": site({ ips: ["192.0.2.5"] }) }));
    expect(map).toMatchObject({ groups: [], alone: ["shop.test"] });
  });

  it("puts everything the same systems share in one group", () => {
    const both = site({ ips: ["192.0.2.2", "192.0.2.1"], cert: "AA" });
    expect(buildSystemMap(scope, scans({ "shop.test": both, "blog.test": both })).groups).toMatchObject([{ addresses: ["192.0.2.1", "192.0.2.2"], certificate: true }]);
  });

  it.each([["Cloudflare", "CDN"], ["Imperva", "WAF"], ["Vercel", "Hosting"], ["Shopify", "E-commerce"]])("never links systems by an address or certificate %s gives out", (on, category) => {
    const shared = site({ ips: ["192.0.2.1"], cert: "AA", on, category });
    const map = buildSystemMap(scope, scans({ "shop.test": shared, "blog.test": shared }));
    expect(map).toMatchObject({ groups: [], alone: [], unknown: [], behind: [{ host: "shop.test", network: on }] });
  });

  it("is less sure when it couldn't tell what a system is behind", () => {
    const map = buildSystemMap(scope, scans({ "shop.test": site({ ips: ["192.0.2.1"] }), "blog.test": site({ ips: ["192.0.2.1"], unread: true }) }));
    expect(map.groups[0].unsure).toBe(true);
  });

  it("uses an older scan when the last one couldn't tell, and calls no address unknown, not alone", () => {
    const map = buildSystemMap([...scope, { host: "new.test", included: true }, { host: "blank.test", included: true }], scans({ "shop.test": [site({ unread: true }), site({ ips: ["192.0.2.1"] })], "blog.test": site({ ips: ["192.0.2.1"] }), "blank.test": site() }));
    expect(map.groups).toMatchObject([{ unsure: false }]);
    expect(map.unknown).toEqual(["blank.test", "new.test"]);
    expect(map.alone).toEqual([]);
  });

  it("puts what was left out of the test first", () => {
    const three = [...scope, { host: "api.test", included: true }, { host: "web.test", included: true }];
    const map = buildSystemMap(three, scans({ "shop.test": site({ ips: ["192.0.2.1"] }), "web.test": site({ ips: ["192.0.2.1", "192.0.2.2"] }), "blog.test": site({ ips: ["192.0.2.2"] }), "api.test": site({ ips: ["192.0.2.3"] }), "old.test": site({ ips: ["192.0.2.3"] }) }));
    expect(map.groups.map((g) => g.addresses[0])).toEqual(["192.0.2.3", "192.0.2.2", "192.0.2.1"]);
  });
});

describe("loadSystemMap", () => {
  type Reply = { data: unknown; error: { message: string } | null };
  const asked: Array<[string, string, unknown[]]> = [];
  /** Answers each table's reads in turn, then nothing, as a paged read expects. */
  function db(replies: Record<string, Reply[]>) {
    asked.length = 0;
    return {
      from: (table: string) => {
        const q: Record<string, unknown> = {};
        for (const m of ["select", "eq", "is", "gte", "gt", "in", "order", "limit"])
          q[m] = (...args: unknown[]) => {
            asked.push([table, m, args]);
            return q;
          };
        q.then = (ok: (r: Reply) => unknown) => Promise.resolve(replies[table]?.shift() ?? { data: [], error: null }).then(ok);
        return q;
      },
    } as unknown as SupabaseClient;
  }
  const scan = (id: string, url: string, created_at: string) => ({ id, target_url: url, created_at });
  const NOW = new Date("2027-01-02T00:00:00Z");
  const seed = (): Record<string, Reply[]> => ({
    engagement_scope_hosts: [{ data: scope, error: null }],
    scans: [{ data: [scan("s1", "https://shop.test/", "2026-12-01T00:00:00Z"), scan("s2", "https://SHOP.test/a", "2026-12-20T00:00:00Z"), scan("s3", "https://shop.test/", "2026-10-01T00:00:00Z"), scan("s4", "https://blog.test/", "2026-12-02T00:00:00Z"), scan("s5", "nonsense", "2026-12-02T00:00:00Z")], error: null }],
    scan_results: [{ data: [{ scan_id: "s2", ...site({ ips: ["192.0.2.1"] }) }, { scan_id: "s4", ...site({ ips: ["192.0.2.1"] }) }], error: null }],
  });

  it("reads this customer's recent scans only, the last two of each system", async () => {
    const r = await loadSystemMap(db(seed()), { id: "e1", owner: "o1" }, NOW);
    expect(r.ok && r.data.groups.map(names)).toEqual([["shop.test in", "blog.test outside"]]);
    expect(r.ok && r.data.truncated).toBe(false);
    expect(asked).toContainEqual(["scans", "eq", ["owner", "o1"]]);
    expect(asked).toContainEqual(["scans", "gte", ["created_at", "2026-07-06T00:00:00.000Z"]]);
    expect(asked).toContainEqual(["engagement_scope_hosts", "eq", ["engagement_id", "e1"]]);
    expect(asked).toContainEqual(["scan_results", "in", ["scan_id", ["s2", "s1", "s4"]]]);
  });

  it("says when there were too many systems, and keeps the test's own", async () => {
    const many = Array.from({ length: 201 }, (_, i) => scan(`m${i}`, `https://m${i}.test/`, "2026-12-30T00:00:00Z"));
    const replies = seed();
    replies.scans[0].data = [...many, ...(replies.scans[0].data as object[])];
    const r = await loadSystemMap(db(replies), { id: "e1", owner: "o1" }, NOW);
    expect(r.ok && r.data.truncated).toBe(true);
    expect((asked.find((a) => a[0] === "scan_results" && a[1] === "in")![2][1] as string[]).slice(0, 2)).toEqual(["s2", "s1"]);
  });

  it.each(["engagement_scope_hosts", "scans", "scan_results"])("fails when %s can't be read, rather than showing nothing shared", async (table) => {
    expect(await loadSystemMap(db({ ...seed(), [table]: [{ data: null, error: { message: "down" } }] }), { id: "e1", owner: "o1" }, NOW)).toEqual({ ok: false, error: { message: "down" } });
  });
});
