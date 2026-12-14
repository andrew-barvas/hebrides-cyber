import { describe, expect, it } from "vitest";
import { fakeSupabase } from "../kitWatch/testFixtures";
import { buildSnapshot, threatDraftSchema } from "./catalogue";
import { loadBoard, loadPublishedThreat, toCard } from "./board";
import { summariseMatches, dryRunCounts } from "./dryRun";
import { isThreatSwitch, parseThreatSwitches, readThreatSwitches, threatWatchEnabled } from "./config";
import { STARTER_THREATS } from "./starters";

const snapshot = (version = 1) =>
  JSON.parse(JSON.stringify(buildSnapshot(threatDraftSchema.parse({ ...STARTER_THREATS[0].draft, blogSlug: "nemesiis-briefing" }), { version, publishedAt: "2026-12-14T00:00:00Z" })));
const published = { id: "t1", slug: "nemesiis", published_at: "2026-12-10T00:00:00Z", current_version: 2 };
const intel = { cve_id: "CVE-2026-142748", kev_date_added: "2026-12-09", kev_ransomware: true, epss: "0.9999", epss_percentile: "0.99987", public_exploit_seen_at: "2026-12-14T06:00:00Z", intel_refreshed_at: "2026-12-14T06:00:00Z" };

describe("toCard", () => {
  it("shows the snapshot's text and the live intel, with the exploit signal as yes/no", () => {
    const card = toCard(published, snapshot(2), [intel as never]);
    expect(card).toMatchObject({ slug: "nemesiis", name: "NemesIIS", version: 2, publishedAt: "2026-12-10T00:00:00Z", blogPath: "/blog/nemesiis-briefing" });
    expect(card.cves).toEqual([
      { cveId: "CVE-2026-142748", kevDateAdded: "2026-12-09", kevRansomware: true, epss: 0.9999, epssPercentile: 0.99987, publicExploit: "yes", publicExploitSeenAt: "2026-12-14T06:00:00Z", intelRefreshedAt: "2026-12-14T06:00:00Z" },
    ]);
    const noIntel = toCard(published, snapshot(), []);
    expect(noIntel.cves[0]).toMatchObject({ publicExploit: "unknown", kevDateAdded: null, epss: null });
    const notSeen = toCard(published, snapshot(), [{ ...intel, public_exploit_seen_at: null } as never]);
    expect(notSeen.cves[0].publicExploit).toBe("no");
  });
});

describe("loadBoard and loadPublishedThreat", () => {
  const db = (over: Record<string, unknown> = {}) =>
    fakeSupabase((c) => {
      if (c.table in over) return over[c.table] as never;
      if (c.table === "threats") return { data: c.columns && c.filters.some(([k, col]) => k === "eq" && col === "slug") ? published : [published] };
      if (c.table === "threat_versions") return { data: [{ threat_id: "t1", version: 1, snapshot: snapshot(1) }, { threat_id: "t1", version: 2, snapshot: snapshot(2) }] };
      if (c.table === "threat_cves") return { data: [{ ...intel, threat_id: "t1" }] };
      return { data: [] };
    });

  it("shows only published threats, from the current version's snapshot", async () => {
    const sb = db();
    const board = await loadBoard(sb.client);
    expect(board.ok && board.threats.map((t) => [t.slug, t.version])).toEqual([["nemesiis", 2]]);
    expect(sb.calls[0].filters).toContainEqual(["eq", "status", "published"]);
  });

  it("leaves off a published threat whose snapshot is unreadable, never falling back to the draft", async () => {
    const board = await loadBoard(db({ threat_versions: { data: [{ threat_id: "t1", version: 2, snapshot: { schema: 99 } }] } }).client);
    expect(board).toEqual({ ok: true, threats: [] });
    expect(await loadBoard(db({ threats: { data: [] } }).client)).toEqual({ ok: true, threats: [] });
  });

  it("maps errors: 503 before the migration, 500 otherwise", async () => {
    expect(await loadBoard(db({ threats: { error: { code: "PGRST205", message: "missing" } } }).client)).toMatchObject({ ok: false, status: 503 });
    expect(await loadBoard(db({ threat_cves: { error: { message: "boom" } } }).client)).toMatchObject({ ok: false, status: 500 });
    expect(await loadPublishedThreat(db({ threats: { error: { message: "boom" } } }).client, "x")).toMatchObject({ ok: false, status: 500 });
    expect(await loadPublishedThreat(db({ threats: { error: { code: "42P01", message: "m" } } }).client, "x")).toMatchObject({ ok: false, status: 503 });
    expect(await loadPublishedThreat(db({ threat_versions: { error: { message: "boom" } } }).client, "nemesiis")).toMatchObject({ ok: false, status: 500 });
  });

  it("finds one published threat by slug, and nothing for a draft", async () => {
    const found = await loadPublishedThreat(db().client, "nemesiis");
    expect(found.ok && found.threat?.name).toBe("NemesIIS");
    expect(await loadPublishedThreat(db({ threats: { data: null } }).client, "iis2bleed")).toEqual({ ok: true, threat: null });
  });
});

describe("dry run (E-68 stub)", () => {
  it("counts each asset once at its strongest verdict, and the accounts", () => {
    expect(
      summariseMatches([
        { owner: "a", target_host: "a.test", cve_id: "CVE-1", confidence: "possibly_affected" },
        { owner: "a", target_host: "a.test", cve_id: "CVE-2", confidence: "affected" },
        { owner: "a", target_host: "b.test", cve_id: "CVE-1", confidence: "possibly_affected" },
        { owner: "b", target_host: "a.test", cve_id: "CVE-1", confidence: "affected" },
        { owner: "c", target_host: "c.test", cve_id: "CVE-1", confidence: "other" },
      ])
    ).toEqual({ exposed: 2, possiblyExposed: 1, accounts: 2, matchedCves: ["CVE-1", "CVE-2"], engine: "e68_stub" });
  });

  it("reads uncleared E-68 matches for the CVEs, and degrades before the ledger exists", async () => {
    const sb = fakeSupabase(() => ({ data: [{ owner: "a", target_host: "a.test", cve_id: "CVE-1", confidence: "affected" }] }));
    expect(await dryRunCounts(sb.client, ["CVE-1"])).toMatchObject({ ok: true, counts: { exposed: 1 } });
    expect(sb.calls[0].filters).toContainEqual(["is", "cleared_at", null]);
    expect(await dryRunCounts(sb.client, [])).toMatchObject({ ok: true, counts: { exposed: 0, accounts: 0 } });
    expect(await dryRunCounts(fakeSupabase(() => ({ error: { code: "42P01", message: "m" } })).client, ["CVE-1"])).toMatchObject({ ok: true });
    expect(await dryRunCounts(fakeSupabase(() => ({ error: { message: "boom" } })).client, ["CVE-1"])).toMatchObject({ ok: false, status: 500 });
  });
});

describe("config", () => {
  it("is off unless THREAT_WATCH_ENABLED is exactly true", () => {
    expect(threatWatchEnabled({})).toBe(false);
    expect(threatWatchEnabled({ THREAT_WATCH_ENABLED: "1" })).toBe(false);
    expect(threatWatchEnabled({ THREAT_WATCH_ENABLED: "true" })).toBe(true);
  });

  it("reads only its own switches, and null when the table can't be read", async () => {
    expect([...parseThreatSwitches([{ tool_name: "threat_watch.board", disabled: true }, { tool_name: "zap", disabled: true }, { tool_name: "threat_watch.kev_seed", disabled: false }])]).toEqual(["threat_watch.board"]);
    expect(isThreatSwitch("zap")).toBe(false);
    expect(await readThreatSwitches(fakeSupabase(() => ({ error: { message: "x" } })).client)).toBeNull();
    expect([...((await readThreatSwitches(fakeSupabase(() => ({ data: [{ tool_name: "threat_watch.kev_seed", disabled: true }] })).client)) ?? [])]).toEqual(["threat_watch.kev_seed"]);
  });
});
