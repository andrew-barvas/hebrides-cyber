import { readFileSync } from "node:fs";
import { join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeSupabase, has, type FakeCall, type FakeResult } from "../kitWatch/testFixtures";
import { MAX_NEW_DRAFTS_PER_FEED, MSRC_UPDATES_URL, NCSC_NEWS_URL, ORACLE_RSS_URL, msrcDocumentUrl, type AdvisoryCandidate } from "./advisoryFeeds";
import { NO_FACTS } from "./advisoryFacts";
import { NVD_SOURCES_URL, NVD_VENDORS, parseNvdPage } from "./nvdFeed";
import { NVD_PAUSE_MS, httpFetchText, readNvd, withRetries, runAdvisoryIntake, seedAdvisoryDrafts, type AdvisorySummary, type FetchText } from "./advisoryJob";

const { auditMock } = vi.hoisted(() => ({ auditMock: vi.fn() }));
vi.mock("../audit", () => ({ logAuditEvent: auditMock }));

const FIXTURES = join(__dirname, "__fixtures__", "advisories");
const fixture = (name: string) => readFileSync(join(FIXTURES, name), "utf8");

const NOW = new Date("2026-12-14T12:00:00Z");
const CSPU_PAGE = "https://www.oracle.com/security-alerts/cspunov2026.html";
const CSPU_CSAF = "https://www.oracle.com/docs/tech/security-alerts/cspunov2026csaf.json";

/** The recorded feeds by URL; anything else is a 404. */
const FEEDS: Record<string, string> = {
  [MSRC_UPDATES_URL]: fixture("msrc-updates.json"),
  [msrcDocumentUrl("2026-Dec")]: fixture("msrc-2026-Dec.json"),
  [msrcDocumentUrl("2026-Nov")]: fixture("msrc-2026-Nov.json"),
  [ORACLE_RSS_URL]: fixture("oracle-rss.xml"),
  [CSPU_PAGE]: fixture("oracle-cspunov2026.html"),
  [CSPU_CSAF]: fixture("oracle-cspunov2026csaf.json"),
  [NCSC_NEWS_URL]: fixture("ncsc-news.xml"),
  [NVD_SOURCES_URL]: JSON.stringify({ sources: NVD_VENDORS.map((v) => ({ sourceIdentifiers: [v.source] })) }),
};
const NVD_EMPTY = JSON.stringify({ totalResults: 0, vulnerabilities: [] });
const nvdFixture = JSON.parse(fixture("nvd.json")) as Record<string, unknown>;
const nvdSource = (url: string) => new URL(url).searchParams.get("sourceIdentifier");
const noPause = async () => {};
function feeds(overrides: Record<string, string | { error: string }> = {}): FetchText & { urls: string[] } {
  const urls: string[] = [];
  const fn = async (url: string) => {
    urls.push(url);
    const o = overrides[url];
    if (o !== undefined) return typeof o === "string" ? { ok: true as const, body: o } : { ok: false as const, error: o.error };
    if (nvdSource(url)) return { ok: true as const, body: NVD_EMPTY };
    if (nvdSource(url)) return { ok: true as const, body: NVD_EMPTY };
    return FEEDS[url] !== undefined ? { ok: true as const, body: FEEDS[url] } : { ok: false as const, error: "HTTP 404" };
  };
  return Object.assign(fn, { urls });
}

type Handler = (c: FakeCall) => FakeResult | undefined;
let nextId = 0;
/** An empty catalogue that accepts every write, unless a handler says otherwise. */
function db(handler: Handler = () => undefined) {
  return fakeSupabase((c) => {
    const special = handler(c);
    if (special) return special;
    if (c.table === "tool_kill_switches") return { data: [] };
    if (c.table === "threat_cves" && c.op === "select") return { data: [] };
    if (c.table === "threats" && c.op === "upsert") return { data: [{ id: `t${++nextId}` }] };
    if (c.table === "threat_sources" && c.op === "select") return { data: [] };
    return { data: [] };
  });
}

beforeEach(() => {
  auditMock.mockReset();
  nextId = 0;
});

describe("runAdvisoryIntake over the recorded feeds", () => {
  it("drafts NemesIIS and the other qualifying Microsoft CVEs, adds NCSC's source to the same draft, and audits each", async () => {
    const sb = db();
    const out = await runAdvisoryIntake(sb.client, { fetchText: feeds(), now: NOW, pause: noPause });
    expect(out.errors).toEqual([]);
    expect(out.candidates).toEqual({ msrc: 7, oracle: 0, nvd: 0, ncsc: 1 });
    // Exploited first, then by score.
    expect(out.drafted).toEqual(["CVE-2026-139934", "CVE-2026-142748", "CVE-2026-105519", "CVE-2026-112732", "CVE-2026-130095", "CVE-2026-132575", "CVE-2026-122273"]);
    // NCSC's NemesIIS alert names the same CVE: one draft, two sources.
    expect(out.enriched).toEqual(["CVE-2026-142748 (+NCSC)"]);

    const nemesiis = sb.calls.find((c) => c.table === "threats" && c.op === "upsert" && (c.values as { slug: string }).slug === "adv-cve-2026-142748")!;
    expect(nemesiis.values).toMatchObject({ status: "draft", origin: "advisory_auto", severity: "critical", disclosed_at: "2026-12-08", name: ".NET Framework Remote Code Execution Vulnerability" });
    expect(nemesiis.options).toEqual({ onConflict: "slug", ignoreDuplicates: true });
    const sources = sb.calls.filter((c) => c.table === "threat_sources" && c.op === "insert").map((c) => c.values as { threat_id: string; kind: string; url: string });
    expect(sources.filter((s) => s.threat_id === "t2").map((s) => s.kind)).toEqual(["vendor", "ncsc"]);
    expect(sources.every((s) => s.url.startsWith("https://msrc.microsoft.com/") || s.url.startsWith("https://www.ncsc.gov.uk/"))).toBe(true);
    expect(sb.calls.find((c) => c.table === "threat_cves" && c.op === "insert" && (c.values as { threat_id: string }).threat_id === "t2")?.values).toEqual({ threat_id: "t2", cve_id: "CVE-2026-142748" });

    expect(auditMock).toHaveBeenCalledTimes(7);
    expect(auditMock).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ actorId: null, action: "threat.drafted", metadata: expect.objectContaining({ source: "vendor-advisories", feed: "msrc", signal: "exploited", cves: ["CVE-2026-142748"] }) })
    );
  });

  it("reads Oracle's advisory page and CSAF file when a patch update is in the window", async () => {
    const fetchText = feeds();
    const out = await runAdvisoryIntake(db().client, { fetchText, now: new Date("2026-11-20T12:00:00Z"), pause: noPause }, { dryRun: true });
    expect(out.errors).toEqual([]);
    expect(fetchText.urls).toEqual(expect.arrayContaining([ORACLE_RSS_URL, CSPU_PAGE, CSPU_CSAF]));
    expect(out.candidates.oracle).toBe(3);
    expect(out.drafted).toEqual(expect.arrayContaining(["CVE-2026-114784", "CVE-2026-114835", "CVE-2026-91569"]));
  });

  it("skips a CVE the catalogue already has, and adds a source only to an auto-draft", async () => {
    const sb = db((c) => {
      if (c.table === "threat_cves" && c.op === "select")
        return {
          data: [
            { threat_id: "nemesiis", cve_id: "CVE-2026-142748", threats: { origin: "curated", status: "published" } },
            { threat_id: "kev-draft", cve_id: "CVE-2026-139934", threats: { origin: "kev_auto", status: "draft" } },
          ],
        };
      return undefined;
    });
    const out = await runAdvisoryIntake(sb.client, { fetchText: feeds(), now: NOW, pause: noPause });
    expect(out.drafted).not.toContain("CVE-2026-142748");
    expect(out.drafted).not.toContain("CVE-2026-139934");
    expect(out.enriched).toEqual(["CVE-2026-139934 (+Microsoft)"]);
    expect(out.known).toBe(2); // NemesIIS, from Microsoft and from NCSC
    expect(sb.calls.some((c) => c.table === "threat_sources" && c.op === "insert" && (c.values as { threat_id: string }).threat_id === "nemesiis")).toBe(false);
  });

  it("doesn't add a source twice", async () => {
    const sb = db((c) => {
      if (c.table === "threat_cves" && c.op === "select") return { data: [{ threat_id: "d1", cve_id: "CVE-2026-142748", threats: { origin: "advisory_auto", status: "draft" } }] };
      if (c.table === "threat_sources" && c.op === "select") return { data: [{ id: "s1" }] };
      return undefined;
    });
    const out = await runAdvisoryIntake(sb.client, { fetchText: feeds(), now: NOW, pause: noPause });
    expect(out.enriched).toEqual([]);
    expect(sb.calls.find((c) => c.table === "threat_sources" && c.op === "select" && has(c, "eq", "threat_id", "d1"))).toBeDefined();
  });

  it("stores each advisory's details, for drafts already in the catalogue too", async () => {
    const sb = db((c) => (c.table === "threat_cves" && c.op === "select" ? { data: [{ threat_id: "d1", cve_id: "CVE-2026-105519", threats: { origin: "advisory_auto", status: "draft" } }] } : undefined));
    const out = await runAdvisoryIntake(sb.client, { fetchText: feeds(), now: NOW, pause: noPause });
    const rows = sb.calls.find((c) => c.table === "threat_advisory_facts" && c.op === "upsert")!.values as Array<{ cve_id: string; feed: string; signal: string }>;
    expect(out.drafted).not.toContain("CVE-2026-105519");
    expect(rows.find((r) => r.cve_id === "CVE-2026-105519")).toMatchObject({ feed: "msrc", signal: "exploited", score: 8.1, exploited: true, retrieved_at: NOW.toISOString() });
    expect(rows.filter((r) => r.cve_id === "CVE-2026-142748").map((r) => r.feed)).toEqual(["msrc", "ncsc"]);
    expect([out.factsStored, out.factsPending]).toEqual([8, false]);
  });

  it("still drafts before migration 102, and reports any other failure to store the details", async () => {
    const pending = await runAdvisoryIntake(db((c) => (c.table === "threat_advisory_facts" ? { error: { code: "42P01", message: 'relation "threat_advisory_facts" does not exist' } } : undefined)).client, { fetchText: feeds(), now: NOW, pause: noPause });
    expect([pending.drafted.length, pending.factsPending, pending.errors]).toEqual([7, true, []]);
    const failed = await runAdvisoryIntake(db((c) => (c.table === "threat_advisory_facts" ? { error: { message: "down" } } : undefined)).client, { fetchText: feeds(), now: NOW, pause: noPause });
    expect(failed.errors).toEqual(["could not compare the fix advice: down"]);
  });

  it("writes nothing on a dry run", async () => {
    const sb = db();
    const out = await runAdvisoryIntake(sb.client, { fetchText: feeds(), now: NOW, pause: noPause }, { dryRun: true });
    expect(out.drafted).toHaveLength(7);
    expect(sb.calls.some((c) => c.op !== "select")).toBe(false);
    expect(auditMock).not.toHaveBeenCalled();
  });
});

describe("failures are errors, never nothing new", () => {
  it("reports each unreadable feed and carries on with the others", async () => {
    const out = await runAdvisoryIntake(db().client, {
      fetchText: feeds({ [MSRC_UPDATES_URL]: { error: "HTTP 503" }, [ORACLE_RSS_URL]: "<html>maintenance</html>", [NCSC_NEWS_URL]: { error: "timed out" } }),
      now: NOW,
      pause: noPause,
    });
    expect(out.errors).toEqual([
      "Microsoft: could not read the update list: HTTP 503",
      "Oracle: the security-alerts feed was not in the expected format",
      "NCSC: could not read the news feed: timed out",
    ]);
    expect(out.drafted).toEqual([]);
  });

  it("reports a month document that won't parse, and still drafts from the readable month", async () => {
    const out = await runAdvisoryIntake(db().client, { fetchText: feeds({ [msrcDocumentUrl("2026-Dec")]: "{not json" }), now: NOW, pause: noPause }, { dryRun: true });
    expect(out.errors).toEqual(["Microsoft: December 2026 is not a CVRF document (no Vulnerability list)"]);
    expect(out.drafted).toContain("CVE-2026-112732");
  });

  it("reports an Oracle advisory whose page links no CSAF file", async () => {
    const out = await runAdvisoryIntake(db().client, { fetchText: feeds({ [CSPU_PAGE]: "<p>moved</p>" }), now: new Date("2026-11-20T12:00:00Z"), pause: noPause }, { dryRun: true });
    expect(out.errors).toEqual(['Oracle: "Oracle Critical Security Patch Update Advisory - November 2026" links no CSAF file']);
  });

  it("reports a failed draft write", async () => {
    const sb = db((c) => (c.table === "threats" && c.op === "upsert" ? { error: { message: "down" } } : undefined));
    const out = await runAdvisoryIntake(sb.client, { fetchText: feeds(), now: NOW, pause: noPause });
    expect(out.errors).toContain("CVE-2026-142748: could not draft: down");
  });

  it("does nothing, quietly, before migration 096 (the origin CHECK refuses advisory_auto)", async () => {
    const sb = db((c) => (c.table === "threats" && c.op === "upsert" ? { error: { code: "23514", message: "violates check constraint" } } : undefined));
    const out = await runAdvisoryIntake(sb.client, { fetchText: feeds(), now: NOW, pause: noPause });
    expect(out.migrationPending).toBe(true);
    expect(out.errors).toEqual([]);
    expect(sb.calls.filter((c) => c.table === "threats" && c.op === "upsert")).toHaveLength(1);
  });

  it("treats a missing catalogue as migration pending", async () => {
    const out = await runAdvisoryIntake(db((c) => (c.table === "threat_cves" ? { error: { code: "42P01", message: 'relation "threat_cves" does not exist' } } : undefined)).client, { fetchText: feeds(), now: NOW, pause: noPause });
    expect(out.migrationPending).toBe(true);
  });

  it("stops when the kill switches can't be read, and skips when its switch is off", async () => {
    const unreadable = await runAdvisoryIntake(db((c) => (c.table === "tool_kill_switches" ? { error: { message: "x" } } : undefined)).client, { fetchText: feeds(), now: NOW, pause: noPause });
    expect(unreadable.errors).toEqual(["could not read the Threat Watch kill switches: nothing done"]);
    const fetchText = feeds();
    const off = await runAdvisoryIntake(db((c) => (c.table === "tool_kill_switches" ? { data: [{ tool_name: "threat_watch.advisory_seed", disabled: true }] } : undefined)).client, { fetchText, now: NOW, pause: noPause });
    expect(off.skipped).toMatch(/switch is off/);
    expect(fetchText.urls).toEqual([]);
  });
});

const summary = (): AdvisorySummary => ({ candidates: { msrc: 0, oracle: 0, nvd: 0, ncsc: 0 }, drafted: [], enriched: [], known: 0, listOnly: 0, deferred: { msrc: 0, oracle: 0, nvd: 0, ncsc: 0 }, notices: [], errors: [], skipped: null, migrationPending: false, factsStored: 0, factsPending: false });

describe("seedAdvisoryDrafts", () => {
  const candidate = (i: number): AdvisoryCandidate => ({
    feed: "oracle",
    key: `CVE-2026-${10000 + i}`,
    cveId: `CVE-2026-${10000 + i}`,
    title: `CVE-2026-${10000 + i} in Oracle Thing`,
    product: "Oracle Thing",
    score: 10,
    exploited: false,
    signal: "critical",
    severity: "critical",
    disclosedAt: "2026-11-17",
    source: { url: CSPU_PAGE, title: "Oracle Critical Security Patch Update Advisory - November 2026" },
    facts: NO_FACTS,
  });

  it("drafts at most the cap per feed and defers the rest", async () => {
    const s = summary();
    await seedAdvisoryDrafts(db().client, Array.from({ length: MAX_NEW_DRAFTS_PER_FEED + 3 }, (_, i) => candidate(i)), NOW, s, true);
    expect(s.drafted).toHaveLength(MAX_NEW_DRAFTS_PER_FEED);
    expect(s.deferred.oracle).toBe(3);
  });

  it("counts an NCSC alert whose slug exists already as known", async () => {
    const s = summary();
    const ncsc: AdvisoryCandidate = { ...candidate(0), feed: "ncsc", key: "ncsc-some-alert", cveId: null, source: { url: "https://www.ncsc.gov.uk/news/some-alert", title: "NCSC: Some alert" } };
    await seedAdvisoryDrafts(db((c) => (c.table === "threats" && c.op === "upsert" ? { data: [] } : undefined)).client, [ncsc], NOW, s, false);
    expect([s.drafted, s.known]).toEqual([[], 1]);
  });

  it("reports a draft whose CVE or source row failed", async () => {
    const s = summary();
    await seedAdvisoryDrafts(db((c) => (c.table === "threat_cves" && c.op === "insert" ? { error: { message: "dup" } } : undefined)).client, [candidate(0)], NOW, s, false);
    expect(s.errors).toEqual(["CVE-2026-10000: drafted but not complete: dup"]);
  });
});

describe("NVD", () => {
  const NVD_NOW = new Date("2026-12-27T12:00:00Z");
  /** NVD as recorded, unless a maker's answers are given. */
  const nvd = (over: Record<string, string | { error: string }> = {}): FetchText & { calls: Array<{ url: string; headers?: Record<string, string> }> } => {
    const calls: Array<{ url: string; headers?: Record<string, string> }> = [];
    const fn: FetchText = async (url, opts) => {
      calls.push({ url, headers: opts.headers });
      const source = nvdSource(url);
      const o = over[source ?? url];
      if (o !== undefined) return typeof o === "string" ? { ok: true, body: o } : { ok: false, error: o.error };
      if (!source) return { ok: true, body: FEEDS[url] };
      return { ok: true, body: nvdFixture[source] ? JSON.stringify(nvdFixture[source]) : NVD_EMPTY };
    };
    return Object.assign(fn, { calls });
  };

  it("asks once for each maker, at NVD's pace, with the key in a header and never in the address", async () => {
    const fetchText = nvd();
    const waits: number[] = [];
    const out = await readNvd(fetchText, NVD_NOW, { apiKey: "test-key", pause: async (ms) => void waits.push(ms) });
    expect(out.errors).toEqual([]);
    expect(fetchText.calls).toHaveLength(NVD_VENDORS.length + 1);
    expect(waits.every((ms) => ms === NVD_PAUSE_MS)).toBe(true);
    expect(fetchText.calls.every((c) => c.headers?.apiKey === "test-key" && !c.url.includes("test-key"))).toBe(true);
    expect(out.candidates.map((c) => c.cveId)).toEqual(expect.arrayContaining(["CVE-2026-131524", "CVE-2026-142383", "CVE-2026-152654"]));
  });

  it("tries a busy maker three times, then says so and reads the rest", async () => {
    const fetchText = nvd({ "psirt@cisco.com": { error: "HTTP 503" } });
    const out = await readNvd(fetchText, NVD_NOW, { pause: noPause });
    expect(fetchText.calls.filter((c) => nvdSource(c.url) === "psirt@cisco.com")).toHaveLength(3);
    expect(out.errors).toEqual(["NVD: could not read Cisco: HTTP 503"]);
    expect(out.candidates.some((c) => c.vendor === "Fortinet")).toBe(true);
  });

  it("reports a renamed maker, whose empty answer would look like nothing new", async () => {
    const sources = JSON.stringify({ sources: NVD_VENDORS.filter((v) => v.name !== "Cisco").map((v) => ({ sourceIdentifiers: [v.source] })) });
    const fetchText = nvd({ [NVD_SOURCES_URL]: sources });
    const out = await readNvd(fetchText, NVD_NOW, { pause: noPause });
    expect(out.errors).toEqual(["NVD: no longer lists Cisco as psirt@cisco.com, so its advisories were not read"]);
    expect(fetchText.calls.some((c) => nvdSource(c.url) === "psirt@cisco.com")).toBe(false);
  });

  it("reports a changed format, and stops at once when NVD is down", async () => {
    const odd = await readNvd(nvd({ "psirt@cisco.com": '{"items":[]}', "f5sirt@f5.com": '{"totalResults":1,"vulnerabilities":[{"record":{}}]}' }), NVD_NOW, { pause: noPause });
    expect(odd.errors).toEqual(["NVD: the answer for Cisco is not a list of CVEs", "NVD: the answer for F5 is a list of CVEs in a format we don't recognise"]);
    const down = nvd({ [NVD_SOURCES_URL]: { error: "timed out" } });
    expect((await readNvd(down, NVD_NOW, { pause: noPause })).errors).toEqual(["NVD: could not read its list of sources: timed out"]);
    expect(down.calls).toHaveLength(3);
  });

  it("reads the next page when there is one", async () => {
    const one = nvdFixture["psirt@cisco.com"] as { vulnerabilities: unknown[] };
    const fetchText = nvd({ "psirt@cisco.com": JSON.stringify({ ...one, totalResults: 2 }) });
    await readNvd(fetchText, NVD_NOW, { pause: noPause });
    expect(fetchText.calls.filter((c) => nvdSource(c.url) === "psirt@cisco.com").map((c) => new URL(c.url).searchParams.get("startIndex"))).toEqual([null, "1"]);
  });

  const apple = () => parseNvdPage(nvdFixture["product-security@apple.com"], NVD_VENDORS.find((v) => v.name === "Apple")!, NVD_NOW).candidates.map((c) => ({ ...c, source: { ...c.source, url: "https://support.apple.com/en-us/149230" } }));

  it("makes one draft from one advisory that names several flaws", async () => {
    const s = summary();
    await seedAdvisoryDrafts(db().client, apple(), NVD_NOW, s, false);
    expect([s.drafted.length, s.listOnly]).toEqual([1, 2]);
    // The next run finds the link and drafts nothing.
    const again = summary();
    await seedAdvisoryDrafts(db((c) => (c.table === "threat_sources" && c.op === "select" ? { data: [{ url: "https://support.apple.com/en-us/149230" }] } : undefined)).client, apple(), NVD_NOW, again, false);
    expect([again.drafted, again.listOnly]).toEqual([[], 3]);
  });

  it("still drafts one being exploited, whatever else its advisory covers", async () => {
    const s = summary();
    await seedAdvisoryDrafts(db().client, apple().map((c, i) => ({ ...c, exploited: i < 2 })), NVD_NOW, s, false);
    expect([s.drafted.length, s.listOnly]).toEqual([2, 1]);
  });

  it("drafts nothing when it can't tell which advisories have a draft", async () => {
    const s = summary();
    await seedAdvisoryDrafts(db((c) => (c.table === "threat_sources" && c.op === "select" ? { error: { message: "down" } } : undefined)).client, apple(), NVD_NOW, s, false);
    expect([s.drafted, s.errors]).toEqual([[], ["could not read which advisories have a draft: down"]]);
  });

  it("leaves a plugin flaw to the automatic list unless it is being exploited", async () => {
    const plugin = parseNvdPage(nvdFixture["security@wordfence.com"], NVD_VENDORS.find((v) => v.source === "security@wordfence.com")!, NVD_NOW).candidates;
    const s = summary();
    await seedAdvisoryDrafts(db().client, plugin, NVD_NOW, s, false);
    expect([s.drafted, s.listOnly]).toEqual([[], 1]);
    await seedAdvisoryDrafts(db().client, plugin.map((c) => ({ ...c, exploited: true })), NVD_NOW, s, false);
    expect(s.drafted).toEqual(["CVE-2026-135648"]);
  });
});

describe("httpFetchText", () => {
  it("answers HTTP errors, oversize bodies and network failures as errors", async () => {
    const realFetch = globalThis.fetch;
    try {
      globalThis.fetch = vi.fn(async () => new Response("nope", { status: 503 })) as typeof fetch;
      expect(await httpFetchText("https://x.test/", { maxBytes: 10, timeoutMs: 1000 })).toEqual({ ok: false, error: "HTTP 503" });
      globalThis.fetch = vi.fn(async () => new Response("x".repeat(20), { status: 200 })) as typeof fetch;
      expect((await httpFetchText("https://x.test/", { maxBytes: 10, timeoutMs: 1000 })).ok).toBe(false);
      globalThis.fetch = vi.fn(async () => new Response("ok", { status: 200 })) as typeof fetch;
      expect(await httpFetchText("https://x.test/", { accept: "application/json", maxBytes: 10, timeoutMs: 1000 })).toEqual({ ok: true, body: "ok" });
      globalThis.fetch = vi.fn(async () => {
        throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ENOTFOUND" } });
      }) as typeof fetch;
      expect(await httpFetchText("https://x.test/", { maxBytes: 10, timeoutMs: 1000 })).toEqual({ ok: false, error: "ENOTFOUND" });
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});

describe("withRetries", () => {
  const limits = { maxBytes: 10, timeoutMs: 1000 };
  const answers = (...errors: string[]) => {
    const calls: string[] = [];
    const fetchText: FetchText = async (url) => {
      const error = errors[calls.length];
      calls.push(url);
      return error ? { ok: false, error } : { ok: true, body: "fine" };
    };
    return { calls, fetchText };
  };

  it("tries a failed download again, waiting longer each time", async () => {
    const waits: number[] = [];
    const a = answers("timed out", "HTTP 503");
    expect(await withRetries(a.fetchText, async (ms) => void waits.push(ms))("https://x.test/", limits)).toEqual({ ok: true, body: "fine" });
    expect(a.calls).toHaveLength(3);
    expect(waits).toEqual([5_000, 10_000]);
  });

  it("gives up after three tries with the last error", async () => {
    const a = answers("ENOTFOUND", "HTTP 502", "timed out", "never asked");
    expect(await withRetries(a.fetchText, async () => undefined)("https://x.test/", limits)).toEqual({ ok: false, error: "timed out" });
    expect(a.calls).toHaveLength(3);
  });

  it("doesn't ask again when the answer wouldn't change", async () => {
    for (const error of ["HTTP 404", "HTTP 403", "larger than 4 MB"]) {
      const a = answers(error);
      expect(await withRetries(a.fetchText, async () => undefined)("https://x.test/", limits)).toEqual({ ok: false, error });
      expect(a.calls).toHaveLength(1);
    }
    const busy = answers("HTTP 429");
    expect((await withRetries(busy.fetchText, async () => undefined)("https://x.test/", limits)).ok).toBe(true);
  });

  it("is what the scheduled run reads the makers' feeds through", async () => {
    let failed = false;
    const ok = feeds();
    const once: FetchText = async (url, opts) => {
      if (url === NCSC_NEWS_URL && !failed) {
        failed = true;
        return { ok: false, error: "timed out" };
      }
      return ok(url, opts);
    };
    const out = await runAdvisoryIntake(db().client, { fetchText: once, now: NOW, pause: noPause }, { dryRun: true });
    expect(failed).toBe(true);
    expect(out.errors).toEqual([]);
  });
});
