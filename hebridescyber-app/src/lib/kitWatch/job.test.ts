import { beforeEach, describe, expect, it, vi } from "vitest";

const { sendEmailMock, slackThreatMock, slackNoticeMock, teamsThreatMock, teamsNoticeMock } = vi.hoisted(() => ({
  sendEmailMock: vi.fn(),
  slackThreatMock: vi.fn(),
  slackNoticeMock: vi.fn(),
  teamsThreatMock: vi.fn(),
  teamsNoticeMock: vi.fn(),
}));
vi.mock("@/lib/email", async (orig) => ({ ...(await orig<typeof import("@/lib/email")>()), sendEmail: sendEmailMock }));
const { keepMock } = vi.hoisted(() => ({ keepMock: vi.fn() }));
vi.mock("../chatWaiting", async (orig) => ({ ...(await orig<typeof import("../chatWaiting")>()), keepChatAlert: keepMock }));
vi.mock("@/lib/slack", async (orig) => ({ ...(await orig<typeof import("@/lib/slack")>()), sendSlackThreatAlert: slackThreatMock, sendSlackNotice: slackNoticeMock }));
vi.mock("@/lib/msTeams", async (orig) => ({ ...(await orig<typeof import("@/lib/msTeams")>()), sendTeamsThreatAlert: teamsThreatMock, sendTeamsNotice: teamsNoticeMock }));

import type { EolEntry } from "@/lib/scanners/endOfLife";
import {
  buildEolEmail,
  eolNoticeLine,
  evaluatorFor,
  kitAlertItems,
  kitWatchAllowed,
  recordSeenKitAlerts,
  runKitWatchCheck,
  eolNoticeDue,
  saveKitEvaluation,
  type KitDeps,
  type KitItemRow,
} from "./job";
import type { KitEvaluation } from "./evaluate";
import { criterion, fakeSupabase, has, kevIndex, memoryStore, type FakeCall, type FakeResult } from "./testFixtures";

const NOW = new Date("2026-12-03T12:00:00Z");
const OWNER = "aaaaaaaa-0000-4000-8000-000000000001";

const row = (over: Partial<KitItemRow> = {}): KitItemRow => ({
  id: "11111111-1111-4111-8111-111111111111",
  owner: OWNER,
  catalogue_id: "fortinet-fortigate",
  other_name: null,
  label: "Office firewall",
  model: null,
  version: "7.0.12",
  quantity: 1,
  notes: null,
  created_at: "2026-11-01T00:00:00Z",
  updated_at: "2026-11-01T00:00:00Z",
  version_updated_at: null,
  check_status: "pending",
  check_note: null,
  checked_at: null,
  eol: null,
  eol_notified_at: null,
  ...over,
});

const KEV = kevIndex([["CVE-2024-21762", { dateAdded: "2024-02-09", ransomware: true }]]);
const FORTIOS_EOL: EolEntry[] = [{ cycle: "7.0", eol: "2025-09-30" }, { cycle: "7.4", eol: "2028-11-11" }];

const deps = (over: Partial<KitDeps> = {}): KitDeps => ({
  kev: KEV,
  openIndexStore: async () => memoryStore([criterion("CVE-2024-21762", "o", "fortinet", "fortios", { start_including: "7.0.0", end_excluding: "7.0.14" })]),
  fetchEolProduct: async () => FORTIOS_EOL,
  now: NOW,
  ...over,
});

type Responder = (call: FakeCall) => FakeResult | undefined;
function db(items: KitItemRow[], extra: Responder = () => undefined) {
  return fakeSupabase((call) => {
    const custom = extra(call);
    if (custom) return custom;
    if (call.table === "subscriptions") {
      return {
        data: [
          { id: "sub-1", owner: OWNER, plan: "pro", status: "active", slack_webhook_url: "https://hooks.slack.com/services/T/B/x", ms_teams_webhook_url: "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x" },
          { id: "sub-2", owner: "basic-owner", plan: "basic", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null },
        ],
      };
    }
    if (call.table === "users" && call.columns === "id") return { data: [] };
    if (call.table === "users") return { data: { email: "owner@example.com" } };
    if (call.table === "kit_items" && call.op === "select") return { data: has(call, "eq", "owner", OWNER) ? items : [] };
    if (call.table === "emerging_threat_alerts" && call.op === "upsert") {
      return { data: (call.values as Array<{ target_host: string; cve_id: string }>).map((v, i) => ({ id: `alert-${i}`, target_host: v.target_host, cve_id: v.cve_id, notified_at: null })) };
    }
    if (call.table === "emerging_threat_alerts" && call.op === "select") return { data: [] };
    return {};
  });
}

beforeEach(() => {
  sendEmailMock.mockReset().mockResolvedValue({ ok: true });
  slackThreatMock.mockReset().mockResolvedValue(undefined);
  keepMock.mockReset().mockResolvedValue(undefined);
  slackNoticeMock.mockReset().mockResolvedValue(undefined);
  teamsThreatMock.mockReset().mockResolvedValue(undefined);
  teamsNoticeMock.mockReset().mockResolvedValue(undefined);
});

describe("runKitWatchCheck", () => {
  it("checks a Pro owner's kit, records and sends the KEV alert, and sends the end-of-life notice once", async () => {
    const { client, calls } = db([row()]);
    const summary = await runKitWatchCheck(client, deps(), { siteUrl: "https://www.example.test" });

    expect(summary).toMatchObject({ ownersChecked: 1, itemsChecked: 1, byStatus: { checked: 1 }, kevMatches: 1, notified: 1, eolNotified: 1, migrationPending: false, errors: [] });

    const saved = calls.find((c) => c.table === "kit_items" && c.op === "update" && (c.values as Record<string, unknown>).check_status)!;
    expect(saved.values).toMatchObject({ check_status: "checked", eol: { product: "fortios", cycle: "7.0", state: "unsupported", eolDate: "2025-09-30" } });

    const upsert = calls.find((c) => c.table === "emerging_threat_alerts" && c.op === "upsert")!;
    expect(upsert.values).toEqual([
      expect.objectContaining({ owner: OWNER, target_host: "kit:11111111-1111-4111-8111-111111111111", cve_id: "CVE-2024-21762", confidence: "affected", detected_version: "7.0.12", kit_item_id: "11111111-1111-4111-8111-111111111111", cleared_at: null, scan_id: null }),
    ]);

    // KEV alert: email, Slack and Teams; then the end-of-life notice on all three.
    expect(sendEmailMock).toHaveBeenCalledTimes(2);
    const [kevMail, eolMail] = sendEmailMock.mock.calls.map((c) => c[0]);
    expect(kevMail.subject).toBe("Actively exploited: CVE-2024-21762 affects Office firewall");
    expect(kevMail.html).toContain("https://www.example.test/dashboard/cyber-essentials/kit");
    expect(kevMail.html).toContain("You told us Office firewall is Fortinet FortiGate firewall (FortiOS) version 7.0.12");
    expect(eolMail.subject).toBe("Office firewall no longer gets security updates");
    expect(slackThreatMock.mock.calls[0][1][0]).toMatchObject({ host: "Office firewall", reportUrl: "https://www.example.test/dashboard/cyber-essentials/kit" });
    expect(slackNoticeMock).toHaveBeenCalledWith(expect.any(String), expect.stringMatching(/no longer gets security updates/), [expect.stringMatching(/stopped getting security updates on 30 September 2025/)], "https://www.example.test/dashboard/cyber-essentials/kit");
    expect(teamsNoticeMock).toHaveBeenCalledTimes(1);

    const stamp = calls.find((c) => c.table === "kit_items" && c.op === "update" && (c.values as Record<string, unknown>).eol_notified_at)!;
    expect(has(stamp, "in", "id", ["11111111-1111-4111-8111-111111111111"])).toBe(true);
  });

  it("doesn't repeat an end-of-life notice already sent", async () => {
    const { client } = db([row({ eol_notified_at: "2026-11-01T00:00:00Z", version: "7.4.4" })]);
    const summary = await runKitWatchCheck(client, deps());
    expect(summary.eolNotified).toBe(0);
    expect(summary.kevMatches).toBe(0);
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("writes and sends nothing on a dry run, but logs each item", async () => {
    const log = vi.fn();
    const { client, calls } = db([row()]);
    const summary = await runKitWatchCheck(client, deps(), { dryRun: true, log });
    expect(summary.kevMatches).toBe(1);
    expect(calls.filter((c) => c.op !== "select")).toEqual([]);
    expect(log).toHaveBeenCalledWith(expect.stringContaining("item 11111111-1111-4111-8111-111111111111: checked, 1 KEV match(es), unsupported"));
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("checks nothing without the KEV feed", async () => {
    const { client, calls } = db([row()]);
    const summary = await runKitWatchCheck(client, deps({ kev: null }));
    expect(summary.errors).toEqual(["CISA KEV feed could not be read — no kit was checked"]);
    expect(calls).toEqual([]);
  });

  it("stops quietly before migration 088", async () => {
    const { client } = db([], (c) => (c.table === "kit_items" ? { error: { code: "42P01", message: "relation does not exist" } } : undefined));
    const summary = await runKitWatchCheck(client, deps());
    expect(summary.migrationPending).toBe(true);
    expect(summary.errors).toEqual([]);
  });

  it("reports a read failure for one owner and carries on", async () => {
    const { client } = db([], (c) => (c.table === "kit_items" ? { error: { message: "timeout" } } : undefined));
    const summary = await runKitWatchCheck(client, deps());
    expect(summary.errors).toEqual([`owner ${OWNER}: could not load kit items: timeout`]);
  });

  it("marks items 'error' when the index can't be opened, and sends no KEV alert", async () => {
    const { client, calls } = db([row({ version: "7.4.4" })]);
    const summary = await runKitWatchCheck(client, deps({ openIndexStore: async () => Promise.reject(new Error("no storage")) }));
    expect(summary.byStatus).toEqual({ error: 1 });
    const saved = calls.find((c) => c.table === "kit_items" && c.op === "update")!;
    expect(saved.values).toMatchObject({ check_status: "error" });
  });

  it("leaves an alert unstamped when no channel delivered, and stops on a missing ledger", async () => {
    sendEmailMock.mockResolvedValue({ ok: false, error: "resend down" });
    slackThreatMock.mockRejectedValue(new Error("slack down"));
    teamsThreatMock.mockRejectedValue(new Error("teams down"));
    slackNoticeMock.mockRejectedValue(new Error("slack down"));
    teamsNoticeMock.mockRejectedValue(new Error("teams down"));
    const { client } = db([row()]);
    const summary = await runKitWatchCheck(client, deps());
    expect(summary.notified).toBe(0);
    expect(summary.eolNotified).toBe(0);
    expect(summary.errors.some((e) => e.includes("end-of-life email"))).toBe(true);
    expect(summary.errors.some((e) => e.includes("Slack end-of-life notice"))).toBe(true);
    expect(summary.errors.some((e) => e.includes("Teams end-of-life notice"))).toBe(true);

    const missing = db([row()], (c) => (c.table === "emerging_threat_alerts" && c.op === "upsert" ? { error: { code: "42703", message: "column kit_item_id does not exist" } } : undefined));
    expect((await runKitWatchCheck(missing.client, deps())).migrationPending).toBe(true);
  });

  it("keeps an end-of-life notice a channel refuses, to send again, when another got it", async () => {
    slackNoticeMock.mockRejectedValue(new Error("slack down"));
    expect((await runKitWatchCheck(db([row()]).client, deps())).eolNotified).toBe(1);
    expect(keepMock).toHaveBeenCalledExactlyOnceWith(expect.anything(), OWNER, "slack", expect.objectContaining({ text: expect.stringContaining("no longer gets security updates") }));
  });

  it("doesn't call an address it couldn't read a missing one", async () => {
    const { client } = db([row({ version: "7.4.4", eol: null })], (c) => (c.table === "users" && c.columns === "email" ? { error: { message: "down" } } : undefined));
    const r = await runKitWatchCheck(client, deps({ fetchEolProduct: async () => [{ cycle: "7.4", eol: "2020-01-01" }] }));
    expect(r.errors).toContain(`could not read the email address of owner ${OWNER}: down`);
    expect(r.errors.join()).not.toContain("no email address on file");
  });

  it("reports an owner without an email address and a failed stamp", async () => {
    const { client } = db([row({ version: "7.4.4", eol: null })], (c) => {
      if (c.table === "users" && c.columns === "email") return { data: null };
      return undefined;
    });
    const fixed = await runKitWatchCheck(client, deps({ fetchEolProduct: async () => [{ cycle: "7.4", eol: "2020-01-01" }] }));
    expect(fixed.errors).toContain(`owner ${OWNER} has no email address on file`);
    expect(fixed.eolNotified).toBe(1); // Slack and Teams still delivered

    const stampFails = db([row()], (c) => (c.table === "kit_items" && c.op === "update" && (c.values as Record<string, unknown>).eol_notified_at ? { error: { message: "nope" } } : undefined));
    const r = await runKitWatchCheck(stampFails.client, deps());
    expect(r.errors.some((e) => e.includes("could not mark it"))).toBe(true);
  });
});

describe("saveKitEvaluation", () => {
  const ev = (over: Partial<KitEvaluation> = {}): KitEvaluation => ({ status: "checked", note: null, matches: [], eol: null, ...over });

  it("clears only alerts raised against an earlier version that the check no longer finds", async () => {
    const open = [
      { id: "old-version", cve_id: "CVE-1", detected_version: "7.0.12" },
      { id: "same-version", cve_id: "CVE-2", detected_version: "7.4.4" },
      { id: "still-matched", cve_id: "CVE-3", detected_version: "7.0.12" },
    ];
    const { client, calls } = fakeSupabase((c) => (c.table === "emerging_threat_alerts" && c.op === "select" ? { data: open } : {}));
    const err = await saveKitEvaluation(client, row({ version: "7.4.4" }), ev({ matches: [{ cveId: "CVE-3", tier: "affected", reason: "version_in_range", vulnerabilityName: null, dateAdded: null, ransomware: false }] }), NOW);
    expect(err).toBeNull();
    const clear = calls.find((c) => c.table === "emerging_threat_alerts" && c.op === "update")!;
    expect(clear.values).toEqual({ cleared_at: NOW.toISOString() });
    expect(has(clear, "in", "id", ["old-version"])).toBe(true);
  });

  describe("an alert the customer marked updated", () => {
    const match = { cveId: "CVE-1", tier: "affected" as const, reason: "version_in_range" as const, vulnerabilityName: null, dateAdded: null, ransomware: false };
    const reopened = async (version: string | null, detected: string | null, tier: "affected" | "possibly_affected" = "affected") => {
      const { client, calls } = fakeSupabase((c) => (c.table === "emerging_threat_alerts" && c.op === "select" ? { data: [{ id: "a1", cve_id: "CVE-1", detected_version: detected, patched_on: "2026-11-20", cleared_at: null }] } : {}));
      expect(await saveKitEvaluation(client, row({ version }), ev({ matches: [{ ...match, tier }] }), NOW)).toBeNull();
      return calls.filter((c) => c.table === "emerging_threat_alerts" && c.op === "update").map((c) => c.values);
    };

    it("opens again when the new version they gave still has the flaw", async () => {
      expect(await reopened("7.2.5", "7.2.3")).toEqual([{ patched_on: null, resolution_note: null, resolved_at: null, resolved_by: null }]);
    });

    it("stays marked when they gave no new version, or we can't be sure", async () => {
      expect(await reopened("7.2.3", "7.2.3")).toEqual([]);
      expect(await reopened(null, "7.2.3")).toEqual([]);
      expect(await reopened("7.2", "7.2.3", "possibly_affected")).toEqual([]);
    });
  });

  it("forgets the end-of-life notice once the item is on a supported version, so the next one is sent", async () => {
    const told = { eol_notified_at: "2026-01-01T00:00:00Z", eol: { product: "fortios", cycle: "7.0", state: "unsupported" as const, eolDate: "2025-09-30" } };
    const saved = async (eol: KitEvaluation["eol"]) => {
      const { client, calls } = fakeSupabase();
      await saveKitEvaluation(client, row(told), ev({ eol }), NOW);
      return calls[0].values as Record<string, unknown>;
    };
    expect(await saved({ product: "fortios", cycle: "7.4", state: "supported", eolDate: null })).toMatchObject({ eol_notified_at: null });
    expect(await saved({ product: "fortios", cycle: "7.2", state: "unsupported", eolDate: "2026-09-30" })).toMatchObject({ eol_notified_at: null });
    expect(await saved(told.eol)).not.toHaveProperty("eol_notified_at");
    expect(eolNoticeDue({ eol: told.eol, eol_notified_at: told.eol_notified_at }, told.eol)).toBe(false);
    expect(eolNoticeDue({ eol: told.eol, eol_notified_at: told.eol_notified_at }, { ...told.eol, cycle: "7.2" })).toBe(true);
  });

  it("never clears after a check that didn't complete, and keeps the last end-of-life verdict", async () => {
    const { client, calls } = fakeSupabase();
    expect(await saveKitEvaluation(client, row(), ev({ status: "error", eol: undefined }), NOW)).toBeNull();
    expect(calls).toHaveLength(1);
    expect(calls[0].values).not.toHaveProperty("eol");
  });

  it("reports write and read failures", async () => {
    const failSave = fakeSupabase((c) => (c.table === "kit_items" ? { error: { message: "x" } } : {}));
    expect(await saveKitEvaluation(failSave.client, row(), ev(), NOW)).toMatch(/could not save its check/);
    const failRead = fakeSupabase((c) => (c.table === "emerging_threat_alerts" ? { error: { message: "y" } } : {}));
    expect(await saveKitEvaluation(failRead.client, row(), ev(), NOW)).toMatch(/could not read its alerts/);
    const failClear = fakeSupabase((c) => (c.table === "emerging_threat_alerts" && c.op === "select" ? { data: [{ id: "a", cve_id: "CVE-1", detected_version: null }] } : c.op === "update" && c.table === "emerging_threat_alerts" ? { error: { message: "z" } } : {}));
    expect(await saveKitEvaluation(failClear.client, row(), ev(), NOW)).toMatch(/could not clear/);
  });
});

describe("recordSeenKitAlerts", () => {
  const match = { cveId: "CVE-2024-21762", tier: "affected" as const, reason: "version_in_range" as const, vulnerabilityName: "x", dateAdded: "2024-02-09", ransomware: false };

  it("records what the customer sees as already notified, end of life included", async () => {
    const { client, calls } = fakeSupabase();
    const err = await recordSeenKitAlerts(client, row(), { status: "checked", note: null, matches: [match], eol: { product: "fortios", cycle: "7.0", state: "unsupported", eolDate: "2025-09-30" } }, NOW);
    expect(err).toBeNull();
    expect(calls.map((c) => `${c.table}:${c.op}`)).toEqual(["emerging_threat_alerts:upsert", "emerging_threat_alerts:update", "kit_items:update"]);
    expect(calls[1].values).toEqual({ notified_at: NOW.toISOString() });
    expect(calls[2].values).toEqual({ eol_notified_at: NOW.toISOString() });
  });

  it("does nothing for a clean check and reports failures", async () => {
    const clean = fakeSupabase();
    expect(await recordSeenKitAlerts(clean.client, row(), { status: "checked", note: null, matches: [], eol: null }, NOW)).toBeNull();
    expect(clean.calls).toEqual([]);
    const fail = fakeSupabase((c) => (c.op === "upsert" ? { error: { message: "x" } } : {}));
    expect(await recordSeenKitAlerts(fail.client, row(), { status: "checked", note: null, matches: [match], eol: null }, NOW)).toMatch(/could not record alerts/);
    const failStamp = fakeSupabase((c) => (c.op === "update" ? { error: { message: "x" } } : {}));
    expect(await recordSeenKitAlerts(failStamp.client, row(), { status: "checked", note: null, matches: [match], eol: null }, NOW)).toMatch(/could not mark alerts seen/);
  });
});

describe("helpers", () => {
  it("kitAlertItems carries the item's name, product and version", () => {
    const [a] = kitAlertItems(row({ label: null }), { status: "checked", note: null, matches: [{ cveId: "CVE-1", tier: "possibly_affected", reason: "partial_version", vulnerabilityName: null, dateAdded: null, ransomware: false }], eol: null }, NOW);
    expect(a.kit).toEqual({ itemId: row().id, name: "Fortinet FortiGate firewall (FortiOS)", catalogueId: "fortinet-fortigate" });
    expect(a.kev.dateAdded).toBe("2026-12-03");
    expect(a.match).toMatchObject({ tier: "possibly_affected", detectedVersion: "7.0.12" });
  });

  it("builds end-of-life copy for one and several items", () => {
    const n = { item: row(), eol: { product: "fortios", cycle: "7.0", state: "unsupported" as const, eolDate: null } };
    expect(eolNoticeLine(n)).toBe("Office firewall (Fortinet FortiGate firewall (FortiOS), 7.0) stopped getting security updates.");
    expect(buildEolEmail([n, n], "https://x.test").subject).toBe("2 items of your office kit no longer get security updates");
    expect(buildEolEmail([n], "https://x.test").html).toContain("https://x.test/dashboard/cyber-essentials/kit");
  });

  it("allows Pro and up, admins, and nobody lapsed", () => {
    const base = { ownerId: "o", slackWebhookUrl: null, teamsWebhookUrl: null };
    expect(kitWatchAllowed({ ...base, plan: "pro", status: "active", isAdmin: false })).toBe(true);
    expect(kitWatchAllowed({ ...base, plan: "agency", status: "active", isAdmin: false })).toBe(true);
    expect(kitWatchAllowed({ ...base, plan: "basic", status: "active", isAdmin: false })).toBe(false);
    expect(kitWatchAllowed({ ...base, plan: "pro", status: "past_due", isAdmin: false })).toBe(false);
    expect(kitWatchAllowed({ ...base, plan: null, status: null, isAdmin: true })).toBe(true);
  });

  it("evaluatorFor falls back to the real endoflife.date fetcher", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("[]", { status: 200 }));
    const evaluate = await evaluatorFor({ ...deps(), fetchEolProduct: undefined });
    const ev = await evaluate(row({ catalogue_id: "synology-dsm", version: "7.2.1" }));
    expect(ev.status).toBe("checked");
    expect(fetchMock).not.toHaveBeenCalled(); // DSM has no end-of-life product
    fetchMock.mockRestore();
  });
});
