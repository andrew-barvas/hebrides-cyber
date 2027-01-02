import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { memoryDb } from "./threatWatch/testDb";
import { checkAndSave, checkSoftwareParts, recheckSoftwareLists, softwareFlawNotice, type CheckDeps } from "./softwareLists";
import type { SoftwarePart } from "./softwareListParse";
import type { OsvVulnDetail } from "./scanners/osv";

const part = (n: string, v = "1.0.0"): SoftwarePart => ({ e: "npm", n, v });
const vuln = (id: string, n: string, severity: string, more: Partial<OsvVulnDetail> = {}): OsvVulnDetail =>
  ({ id, aliases: [], summary: `${n} flaw`, database_specific: { severity }, affected: [{ package: { ecosystem: "npm", name: n }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.0" }] }] }], ...more }) as OsvVulnDetail;

const FOUND: Record<string, string[]> = { minor: ["GHSA-low"], exploited: ["GHSA-med"], gone: ["GHSA-withdrawn"], mystery: ["GHSA-unread"] };
const DETAILS = [vuln("GHSA-low", "minor", "LOW"), vuln("GHSA-med", "exploited", "MODERATE", { aliases: ["CVE-2026-1111"] }), vuln("GHSA-withdrawn", "gone", "HIGH", { withdrawn: "2026-01-01T00:00:00Z" })];
const deps = (over: Partial<CheckDeps> = {}): CheckDeps => ({
  queryBatch: vi.fn(async (q) => ({ ok: true as const, vulnIds: q.map((p: { name: string }) => FOUND[p.name] ?? []) })),
  fetchDetails: vi.fn(async (ids: string[]) => ({ details: new Map(DETAILS.filter((d) => ids.includes(d.id)).map((d) => [d.id, d])), failed: [] })),
  kev: async () => new Map([["CVE-2026-1111", { ransomware: false }]]),
  ...over,
});

describe("checkSoftwareParts", () => {
  it("lists affected parts, exploited first, with the version that fixes them", async () => {
    const got = await checkSoftwareParts([part("safe"), part("minor"), part("mystery"), part("gone"), part("exploited")], deps());
    if (!got.ok) throw new Error(got.error);
    expect(got.result.affected.map((a) => [a.n, a.fixed])).toEqual([["exploited", "1.2.0"], ["minor", "1.2.0"], ["mystery", null]]);
    expect(got.result.flaws["GHSA-med"]).toMatchObject({ exploited: true, severity: "medium", cves: ["CVE-2026-1111"] });
    expect(got.result).toMatchObject({ checked: 5, exploitedKnown: true, withoutDetails: 1 });
    // Its details couldn't be read: still listed, without a made-up severity.
    expect(got.result.flaws["GHSA-unread"]).toMatchObject({ severity: null, exploited: false });
    // A withdrawn advisory claims nothing.
    expect(got.result.flaws).not.toHaveProperty("GHSA-withdrawn");
  });

  it("rates a malicious part critical, even when its record couldn't be read", async () => {
    const got = await checkSoftwareParts([part("minor"), part("evil")], deps({ queryBatch: async () => ({ ok: true, vulnIds: [["GHSA-low"], ["MAL-2026-1"]] }) }));
    if (!got.ok) throw new Error(got.error);
    expect(got.result.affected.map((a) => a.n)).toEqual(["evil", "minor"]);
    expect(got.result.flaws["MAL-2026-1"]).toMatchObject({ severity: "critical" });
  });

  it("fails when the lookup fails, rather than finding nothing", async () => {
    expect(await checkSoftwareParts([part("minor")], deps({ queryBatch: async () => ({ ok: false, error: "HTTP 503" }) }))).toEqual({ ok: false, error: "HTTP 503" });
  });

  it("says when the exploited list couldn't be read", async () => {
    for (const kev of [async () => null, async () => Promise.reject(new Error("down"))]) {
      const got = await checkSoftwareParts([part("exploited")], deps({ kev }));
      expect(got.ok && got.result).toMatchObject({ exploitedKnown: false });
    }
  });
});

describe("recheckSoftwareLists", () => {
  const NOW = new Date("2026-12-28T12:00:00.000Z");
  const hoursAgo = (h: number) => new Date(NOW.getTime() - h * 3_600_000).toISOString();
  const row = (id: string, over: Record<string, unknown> = {}) => ({ id, owner: "pro", components: [part("minor")], result: { old: true }, checked_at: hoursAgo(30), check_failed_at: null, ...over });
  const db = (lists: Array<Record<string, unknown>>) =>
    memoryDb({ software_lists: lists, users: [], subscriptions: [{ owner: "pro", plan: "pro", status: "active" }, { owner: "lapsed", plan: "pro", status: "cancelled" }] });
  beforeEach(() => vi.restoreAllMocks());

  it("checks only lists that are due, on a plan that covers it", async () => {
    const d = db([row("due"), row("never", { checked_at: null, result: null }), row("fresh", { checked_at: hoursAgo(2) }), row("lapsed", { owner: "lapsed" }), row("failing", { check_failed_at: hoursAgo(1) })]);
    const out = await recheckSoftwareLists(d.client as unknown as SupabaseClient, { now: NOW, deps: deps() });
    expect(out).toEqual({ checked: 2, failed: 0, told: 0, errors: [] });
    expect(d.rows("software_lists").filter((r) => r.checked_at === NOW.toISOString()).map((r) => r.id).sort()).toEqual(["due", "never"]);
  });

  it("keeps the last good result when a check fails, and stops if everything is failing", async () => {
    const d = db(["a", "b", "c", "d"].map((id) => row(id)));
    const broken = deps({ queryBatch: vi.fn(async () => ({ ok: false as const, error: "HTTP 503" })) });
    const out = await recheckSoftwareLists(d.client as unknown as SupabaseClient, { now: NOW, deps: broken });
    expect(out.failed).toBe(3);
    expect(out.errors).toEqual([expect.stringContaining("HTTP 503")]);
    expect(broken.queryBatch).toHaveBeenCalledTimes(3);
    for (const r of d.rows("software_lists")) expect(r).toMatchObject({ result: { old: true }, checked_at: hoursAgo(30) });
  });

  describe("telling the owner about a flaw now used in attacks", () => {
    const list = (over: Record<string, unknown> = {}) => row("till", { name: "Till", components: [part("exploited"), part("minor")], told_flaws: [], ...over });
    const run = async (d: ReturnType<typeof db>, deliver = vi.fn(async () => ({ delivered: true, errors: [] as string[] })), over: Partial<CheckDeps> = {}) => {
      const out = await recheckSoftwareLists(d.client as unknown as SupabaseClient, { now: NOW, deps: deps(over), deliver: deliver as never, siteUrl: "https://site.test" });
      return { out, deliver };
    };

    it("sends one alert, naming the part and the fix, and none the next day", async () => {
      const d = db([list()]);
      const first = await run(d);
      expect(first.out).toMatchObject({ told: 1, errors: [] });
      const notice = (first.deliver.mock.calls[0] as unknown[])[3];
      expect(notice).toMatchObject({ kind: "software_flaws", title: "Now used in attacks: a flaw in Till", lines: ["exploited 1.0.0: CVE-2026-1111. Fixed in 1.2.0"], dashboardUrl: "https://site.test/dashboard/threats/software" });
      expect(d.rows("software_lists")[0].told_flaws).toEqual(["GHSA-med"]);
      d.rows("software_lists")[0].checked_at = hoursAgo(30);
      const second = await run(d);
      expect(second.out).toMatchObject({ checked: 1, told: 0 });
      expect(second.deliver).not.toHaveBeenCalled();
    });

    it("tries again next time when nothing could be delivered", async () => {
      const d = db([list()]);
      const { out } = await run(d, vi.fn(async () => ({ delivered: false, errors: ["email failed: 500"] })));
      expect(out).toMatchObject({ told: 0, errors: ["email failed: 500"] });
      expect(d.rows("software_lists")[0].told_flaws).toEqual([]);
    });

    it("says nothing when the alert is switched off, or CISA's list couldn't be read", async () => {
      const off = db([list()]);
      off.rows("subscriptions")[0].alerts_off = ["software_flaws"];
      expect((await run(off)).deliver).not.toHaveBeenCalled();
      const blind = db([list()]);
      expect((await run(blind, undefined, { kev: async () => null })).deliver).not.toHaveBeenCalled();
      // Still to be told once the list can be read.
      expect(blind.rows("software_lists")[0].told_flaws).toEqual([]);
    });

    it("counts what someone sees on the page as told", async () => {
      const d = db([list()]);
      await checkAndSave(d.client as unknown as SupabaseClient, { id: "till", owner: "pro", components: [part("exploited")] }, NOW, deps());
      expect(d.rows("software_lists")[0].told_flaws).toEqual(["GHSA-med"]);
    });

    it("escapes the list's name and counts the parts it leaves out", () => {
      const affected = Array.from({ length: 12 }, (_, i) => ({ e: "npm" as const, n: `p${i}`, v: "1", flaws: ["G"], fixed: null }));
      const n = softwareFlawNotice({ name: "<b>Till" }, { checked: 12, affected, flaws: { G: { id: "G", cves: [], severity: null, exploited: true, summary: "" } }, exploitedKnown: true, withoutDetails: 0 }, ["G"], "https://site.test");
      expect(n.html).toContain("&lt;b&gt;Till");
      expect(n.html).not.toContain("<b>Till");
      expect(n.lines).toHaveLength(11);
      expect(n.lines[10]).toBe("…and 2 more parts, listed on the page");
    });
  });

  it("reports a read that fails", async () => {
    const d = db([row("due")]);
    d.fail({ table: "software_lists", op: "select", message: "down" });
    const out = await recheckSoftwareLists(d.client as unknown as SupabaseClient, { now: NOW, deps: deps() });
    expect(out.errors).toHaveLength(1);
  });
});
