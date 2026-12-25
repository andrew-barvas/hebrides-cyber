import { describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { buildSiteChanges, firstSeenServices, loadSiteChanges, type SiteEvidence } from "./siteChanges";

const port = (n: number, service = `svc${n}`) => ({ port: n, service, risk: "info", reason: "" });
const ports = (...n: number[]) => ({ status: "checked", openPorts: n.map((x) => port(x)), riskyPorts: [] });
const deep = (...n: number[]) => ({ status: "completed", ports: n.map((x) => port(x)) });
const tech = (...t: Array<[string, string | null]>) => ({ status: "checked", technologies: t.map(([name, version]) => ({ name, version, confidence: "high" })), riskySoftware: [] });
const cert = (fp: string, issuer = "R3") => ({ status: "checked", isHttps: true, certFingerprint: fp, issuer, certificateExpiresAt: "2027-03-01T00:00:00Z" });
const dns = (spf: string | null, mxHosts: string[] = ["mx.a"]) => ({ status: "checked", spf: { record: spf }, dmarc: { record: null }, mxHosts });
const error = { status: "error", note: "x" };

let n = 0;
const scan = (over: Record<string, unknown>, site = "shop.test"): SiteEvidence => {
  n++;
  return { site, at: new Date(Date.UTC(2026, 10, 1) + n * 86_400_000).toISOString(), ...over } as SiteEvidence;
};
const texts = (scans: SiteEvidence[]) => buildSiteChanges(scans).changes.map((c) => c.text);

describe("buildSiteChanges", () => {
  it("records nothing for a site's first scan, then what differs, newest first", () => {
    const out = texts([
      scan({ ports: ports(443), fingerprint: tech(["nginx", "1.24"]), tls: cert("a"), dns: dns("v=spf1 -all") }),
      scan({ ports: ports(443, 3306), fingerprint: tech(["nginx", "1.26"], ["WordPress", null]), tls: cert("b", "E7"), dns: dns("v=spf1 a -all", ["mx.b"]) }),
      scan({ ports: ports(443), fingerprint: tech(["WordPress", null]), tls: cert("b", "E7"), dns: dns("v=spf1 a -all", ["mx.b"]) }),
    ]);
    expect(out).toHaveLength(8);
    expect(out.slice(0, 2).sort()).toEqual(["Port 3306 (svc3306) no longer answers", "nginx is no longer seen"]);
    expect(out).toEqual(expect.arrayContaining([
      "Port 3306 (svc3306) now answers",
      "WordPress seen for the first time",
      "nginx changed from 1.24 to 1.26",
      "New certificate from E7, valid until 1 March 2027",
      "SPF record changed from v=spf1 -all to v=spf1 a -all",
      "Mail servers changed from mx.a to mx.b",
    ]));
  });

  it("records a site that stayed put moving to another network, once", () => {
    const at = (...ips: string[]) => scan({ ips });
    expect(texts([at("203.0.113.4"), at("203.0.113.4"), scan({}), at("192.0.2.1"), at("192.0.2.1")])).toEqual(["The site moved to a different network: 192.0.2.1 (before: 203.0.113.4)"]);
    expect(texts([at("203.0.113.4"), at("198.51.100.1"), at("192.0.2.1")])).toEqual([]);
  });

  it("treats a check that failed as a gap, not a change, and compares with the last good one", () => {
    const { changes, gaps } = buildSiteChanges([
      scan({ ports: ports(443, 22), fingerprint: tech(["nginx", null]), tls: cert("a") }),
      scan({ ports: error, fingerprint: { ...tech(), httpStatus: 503 }, tls: error }),
      scan({ ports: ports(443, 22, 21), fingerprint: tech(["nginx", null]), tls: cert("a") }),
    ]);
    expect(changes.map((c) => c.text)).toEqual(["Port 21 (svc21) now answers"]);
    expect(gaps).toHaveLength(1);
    expect(gaps[0].kinds).toEqual(["port", "software", "certificate"]);
  });

  it("doesn't read a host where nothing answered as every port closing", () => {
    expect(texts([scan({ ports: ports(443, 22) }), scan({ ports: ports() }), scan({ ports: ports(443, 22) })])).toEqual([]);
  });

  it("doesn't report a DNS record appearing or vanishing: a scan can't tell that from a failed lookup", () => {
    expect(texts([scan({ dns: dns(null, []) }), scan({ dns: dns("v=spf1 -all") }), scan({ dns: dns(null, []) })])).toEqual([]);
  });

  it("compares a deep port scan only with earlier deep ones, and reports a port once", () => {
    expect(texts([scan({ ports: ports(443) }), scan({ ports: ports(443), networkExposure: deep(443, 9999) })])).toEqual([]);
    expect(texts([scan({ ports: ports(443), networkExposure: deep(443) }), scan({ ports: ports(443, 22), networkExposure: deep(443, 22) })])).toEqual(["Port 22 (svc22) now answers"]);
  });

  it("follows a port that quick and deep scans saw at different times", () => {
    const both = scan({ ports: ports(443, 22), networkExposure: deep(443, 22) });
    const shut = scan({ ports: ports(443) });
    expect(texts([both, shut, scan({ ports: ports(443), networkExposure: deep(443) })])).toEqual(["Port 22 (svc22) no longer answers"]);
    expect(texts([both, shut, scan({ ports: ports(443, 22) })])).toEqual(["Port 22 (svc22) now answers", "Port 22 (svc22) no longer answers"]);
  });

  it("keeps sites apart", () => {
    expect(texts([scan({ ports: ports(443) }, "a.test"), scan({ ports: ports(22) }, "b.test")])).toEqual([]);
  });
});

describe("firstSeenServices", () => {
  const now = (over: Record<string, unknown>) => scan(over);
  it("finds ports and technology none of the earlier scans saw", () => {
    const before = [scan({ ports: ports(443), fingerprint: tech(["nginx", null]) })];
    const r = firstSeenServices(now({ ports: ports(443, 3306), fingerprint: tech(["nginx", "2"], ["Drupal", "10"]) }), before);
    expect(r).toEqual({ ports: [{ port: 3306, service: "svc3306" }], software: ["Drupal 10"] });
  });

  it("stays quiet about one that comes and goes, plain web ports, and a low-confidence guess", () => {
    const before = [scan({ ports: ports(443, 22), fingerprint: tech(["nginx", null]) }), scan({ ports: ports(443), fingerprint: tech(["nginx", null]) })];
    const guess = { status: "checked", technologies: [{ name: "Ghost", version: null, confidence: "low" }], riskySoftware: [] };
    expect(firstSeenServices(now({ ports: ports(443, 80, 22), fingerprint: guess }), before)).toEqual({ ports: [], software: [] });
  });

  it("has nothing to compare with on a first scan, or when the earlier checks failed", () => {
    const cur = now({ ports: ports(22), fingerprint: tech(["nginx", null]) });
    expect(firstSeenServices(cur, [])).toEqual({ ports: [], software: [] });
    expect(firstSeenServices(cur, [scan({ ports: error, fingerprint: error })])).toEqual({ ports: [], software: [] });
  });
});

describe("loadSiteChanges", () => {
  const NOW = new Date("2026-12-24T12:00:00Z");
  type Reply = { data: unknown; error: { message: string } | null };
  function db(replies: Record<string, Reply[]>) {
    return {
      from: (table: string) => {
        const q: Record<string, unknown> = {};
        for (const m of ["select", "eq", "neq", "gte", "lt", "gt", "in", "order", "limit"]) q[m] = () => q;
        q.then = (ok: (r: Reply) => unknown) => Promise.resolve(replies[table]?.shift() ?? { data: [], error: null }).then(ok);
        return q;
      },
    } as unknown as SupabaseClient;
  }
  const row = (id: string, created_at: string) => ({ id, target_url: "https://shop.test/", created_at });

  it("starts from the scan before the window and adds new hostnames", async () => {
    const r = await loadSiteChanges(db({
      scans: [{ data: [row("s2", "2026-12-20T00:00:00Z")], error: null }, { data: [row("s1", "2026-11-01T00:00:00Z")], error: null }],
      scan_results: [{ data: [{ scan_id: "s1", ports: ports(443) }, { scan_id: "s2", ports: ports(443, 22) }], error: null }],
      asset_inventory: [{ data: [{ id: "1", hostname: "New.shop.test", first_seen_at: "2026-12-22T00:00:00Z" }], error: null }],
    }), "o1", 30, NOW);
    expect(r).toMatchObject({ ok: true, truncated: false });
    expect(r.ok && r.changes.map((c) => [c.site, c.kind, c.text])).toEqual([
      ["new.shop.test", "host", "Hostname seen for the first time"],
      ["shop.test", "port", "Port 22 (svc22) now answers"],
    ]);
  });

  it("looks further back when the last scan's check failed, and lists nothing from before the window", async () => {
    const r = await loadSiteChanges(db({
      scans: [{ data: [row("s3", "2026-12-20T00:00:00Z")], error: null }, { data: [row("s2", "2026-11-02T00:00:00Z"), row("s1", "2026-11-01T00:00:00Z"), row("s0", "2026-10-31T00:00:00Z")], error: null }],
      scan_results: [{ data: [{ scan_id: "s0", ports: ports(443, 21) }, { scan_id: "s1", ports: ports(443) }, { scan_id: "s2", ports: error }, { scan_id: "s3", ports: ports(443, 22) }], error: null }],
    }), "o1", 30, NOW);
    expect(r.ok && r.changes.map((c) => c.text)).toEqual(["Port 22 (svc22) now answers"]);
    expect(r.ok && r.gaps).toEqual([]);
  });

  it.each(["scans", "scan_results", "asset_inventory"])("fails when %s can't be read, rather than showing no changes", async (table) => {
    const replies: Record<string, Reply[]> = { scans: [{ data: [row("s2", "2026-12-20T00:00:00Z")], error: null }, { data: [], error: null }] };
    replies[table] = [{ data: null, error: { message: "down" } }];
    expect((await loadSiteChanges(db(replies), "o1", 30, NOW)).ok).toBe(false);
  });
});
