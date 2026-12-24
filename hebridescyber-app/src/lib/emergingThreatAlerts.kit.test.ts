// Kit Watch's half of the 6-hourly emerging-threat run: brand-new KEV
// additions matched against declared office kit straight from NVD.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { sendEmailMock } = vi.hoisted(() => ({ sendEmailMock: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: sendEmailMock }));

import {
  alertLink,
  alertSteps,
  buildThreatAlertEmail,
  evidenceSentence,
  kitEvidenceSentence,
  ledgerRow,
  loadKitItems,
  matchKitItems,
  runEmergingThreatCheck,
  type AlertItem,
  type OwnerContext,
} from "./emergingThreatAlerts";
import { buildCveTechRanges, nvdRangesByTech, type KevAddition, type NvdCveRecord } from "./emergingThreats";
import { KEV_FEED_URL, resetThreatIntelCache } from "./scanners/threatIntel";
import type { KitItem } from "./kitWatch/evaluate";
import { fakeSupabase, has } from "./kitWatch/testFixtures";

const NOW = new Date("2026-12-03T12:00:00Z");
const OWNER = "owner-kit";
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const FORTIOS_NVD: NvdCveRecord = {
  id: "CVE-2026-0001",
  configurations: [
    {
      nodes: [
        {
          operator: "OR",
          cpeMatch: [
            { vulnerable: true, criteria: "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", versionStartIncluding: "7.4.0", versionEndExcluding: "7.4.9" },
            // A website technology too: the same record serves both paths.
            { vulnerable: true, criteria: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*" },
          ],
        },
      ],
    },
  ],
};

const kit = (over: Partial<KitItem> = {}): KitItem => ({
  id: "kit-1",
  owner: OWNER,
  catalogue_id: "fortinet-fortigate",
  other_name: null,
  label: "Office firewall",
  model: null,
  version: "7.4.3",
  ...over,
});

const KEV_ADD: KevAddition = { cveId: "CVE-2026-0001", vendorProject: "Fortinet", product: "FortiOS", vulnerabilityName: "Fortinet FortiOS SSL-VPN flaw", dateAdded: "2026-12-02", ransomware: false };

describe("NVD ranges for kit CPEs", () => {
  it("reads firmware (part o) criteria only for the CPEs it is given", () => {
    const extra = new Map([["o:fortinet:fortios", ["kit:kit-1", "kit:kit-2"]]]);
    const byTech = nvdRangesByTech(FORTIOS_NVD, extra);
    expect(byTech.get("kit:kit-1")).toEqual([{ source: "nvd", startIncluding: "7.4.0", endExcluding: "7.4.9" }]);
    expect(byTech.get("kit:kit-2")).toHaveLength(1);
    expect(byTech.get("Apache")).toEqual([{ source: "nvd", exact: "2.4.49" }]);
    // Without extras, firmware is ignored as before.
    expect([...nvdRangesByTech(FORTIOS_NVD).keys()]).toEqual(["Apache"]);
    expect(buildCveTechRanges("CVE-2026-0001", FORTIOS_NVD, [], extra).byTech.get("kit:kit-1")).toHaveLength(1);
  });
});

describe("matchKitItems", () => {
  const evaluated = [{ kev: KEV_ADD, nvd: FORTIOS_NVD, osv: [] }];

  it("matches an item in range, and calls an item without a version 'possibly affected'", () => {
    const items = matchKitItems([kit(), kit({ id: "kit-2", label: null, version: null }), kit({ id: "kit-3", version: "7.4.9" }), kit({ id: "kit-4", catalogue_id: "xero" })], evaluated, NOW);
    expect(items.map((i) => [i.host, i.match.tier, i.match.reason, i.match.detectedVersion])).toEqual([
      ["kit:kit-1", "affected", "version_in_range", "7.4.3"],
      ["kit:kit-2", "possibly_affected", "version_unknown", null],
    ]);
    expect(items[0]).toMatchObject({ scanId: null, kit: { itemId: "kit-1", name: "Office firewall", catalogueId: "fortinet-fortigate" }, match: { product: "Fortinet FortiGate firewall (FortiOS)" } });
    expect(items[1].kit!.name).toBe("Fortinet FortiGate firewall (FortiOS)");
  });

  it("is empty with no checkable kit", () => {
    expect(matchKitItems([kit({ catalogue_id: "xero" })], evaluated, NOW)).toEqual([]);
    expect(matchKitItems([], evaluated, NOW)).toEqual([]);
  });
});

describe("kit alert copy", () => {
  const item = (reason: AlertItem["match"]["reason"], version: string | null = "7.4.3"): AlertItem => ({
    host: "kit:kit-1",
    scanId: null,
    scannedAt: NOW.toISOString(),
    match: { cveId: "CVE-2026-0001", tech: "kit:kit-1", product: "Fortinet FortiGate firewall (FortiOS)", detectedVersion: version, packagedBy: null, tier: reason === "version_in_range" ? "affected" : "possibly_affected", reason },
    kev: KEV_ADD,
    kit: { itemId: "kit-1", name: "Office firewall", catalogueId: "fortinet-fortigate" },
  });

  it("explains each kind of evidence in terms of what the customer told us", () => {
    expect(evidenceSentence(item("version_in_range"))).toBe("You told us Office firewall is Fortinet FortiGate firewall (FortiOS) version 7.4.3, which is inside the version range listed as vulnerable.");
    expect(kitEvidenceSentence(item("version_unknown", null))).toMatch(/but not which version/);
    expect(kitEvidenceSentence(item("partial_version"))).toMatch(/can't place that exact release/);
    expect(kitEvidenceSentence(item("platform_specific"))).toMatch(/particular setups/);
    expect(kitEvidenceSentence(item("distro_packaged"))).toMatch(/particular setups/);
  });

  it("links to Kit Watch and uses the catalogue's update steps", () => {
    expect(alertLink(item("version_in_range"), "https://x.test")).toBe("https://x.test/dashboard/cyber-essentials/kit");
    expect(alertLink({ ...item("version_in_range"), kit: undefined, scanId: "s1" }, "https://x.test")).toBe("https://x.test/dashboard/scans/s1");
    expect(alertSteps(item("version_in_range"))[0]).toMatch(/System > Firmware/);
    expect(alertSteps(item("version_unknown", null))[0]).toMatch(/Check the exact FortiOS version of Office firewall/i);
    // A kit item whose catalogue entry has gone falls back to the generic steps.
    expect(alertSteps({ ...item("version_in_range"), kit: { itemId: "k", name: "n", catalogueId: "gone" } })[0]).toMatch(/^Upgrade /);
  });

  it("names the kit in the subject and the intro", () => {
    expect(buildThreatAlertEmail([item("version_in_range")], "https://x.test").subject).toBe("Actively exploited: CVE-2026-0001 affects Office firewall");
    expect(buildThreatAlertEmail([item("version_unknown", null)], "https://x.test").subject).toBe("Check Office firewall: CVE-2026-0001 is being actively exploited");
    const two = buildThreatAlertEmail([item("version_in_range"), item("partial_version")], "https://x.test");
    expect(two.subject).toBe("2 actively exploited vulnerabilities may affect your office kit");
    expect(two.html).toContain("the office kit you listed in Kit Watch");
    const mixed = buildThreatAlertEmail([item("version_in_range"), { ...item("version_in_range"), kit: undefined, host: "shop.example", scanId: "s" }], "https://x.test");
    expect(mixed.subject).toBe("2 actively exploited vulnerabilities may affect your sites and kit");
  });

  it("writes kit columns only for kit rows", () => {
    expect(ledgerRow(OWNER, item("version_in_range"))).toMatchObject({ kit_item_id: "kit-1", cleared_at: null, scan_id: null, target_host: "kit:kit-1" });
    expect(ledgerRow(OWNER, { ...item("version_in_range"), kit: undefined })).not.toHaveProperty("kit_item_id");
  });
});

describe("loadKitItems", () => {
  const owner = (over: Partial<OwnerContext> = {}): OwnerContext => ({ ownerId: OWNER, plan: "pro", status: "active", isAdmin: false, slackWebhookUrl: null, teamsWebhookUrl: null, ...over });

  it("reads Pro owners' kit and skips Basic and lapsed plans", async () => {
    const { client, calls } = fakeSupabase(() => ({ data: [kit()] }));
    expect(await loadKitItems(client, owner())).toHaveLength(1);
    expect(has(calls[0], "eq", "owner", OWNER)).toBe(true);
    expect(await loadKitItems(client, owner({ plan: "basic" }))).toEqual([]);
    expect(await loadKitItems(client, owner({ status: "past_due" }))).toEqual([]);
    expect(await loadKitItems(client, owner({ plan: null, status: null, isAdmin: true }))).toHaveLength(1);
    expect(calls).toHaveLength(2);
  });

  it("is empty before migration 088 and throws on other errors", async () => {
    expect(await loadKitItems(fakeSupabase(() => ({ error: { code: "42P01", message: "missing" } })).client, owner())).toEqual([]);
    await expect(loadKitItems(fakeSupabase(() => ({ error: { message: "timeout" } })).client, owner())).rejects.toThrow("Could not load kit items: timeout");
    expect(await loadKitItems(fakeSupabase(() => ({ data: null })).client, owner())).toEqual([]);
  });
});

describe("runEmergingThreatCheck with kit", () => {
  beforeEach(() => {
    resetThreatIntelCache();
    sendEmailMock.mockReset().mockResolvedValue({ ok: true });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const url = String(input);
        if (url === KEV_FEED_URL) return json({ vulnerabilities: [{ cveID: "CVE-2026-0001", vendorProject: "Fortinet", product: "FortiOS", vulnerabilityName: "SSL-VPN flaw", dateAdded: "2026-12-02" }] });
        if (url.startsWith("https://services.nvd.nist.gov/")) return json({ vulnerabilities: [{ cve: FORTIOS_NVD }] });
        if (url.startsWith("https://api.osv.dev/")) return new Response("", { status: 404 });
        throw new Error(`unexpected fetch ${url}`);
      })
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    resetThreatIntelCache();
  });

  it("alerts a Pro owner about their kit the same run a KEV entry is added", async () => {
    const { client, calls } = fakeSupabase((c) => {
      if (c.table === "subscriptions") return { data: has(c, "in", "owner") ? [] : [{ id: "sub-1", owner: OWNER, plan: "pro", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null }] };
      if (c.table === "users") return c.columns === "id" ? { data: [] } : { data: { email: "owner@example.com" } };
      if (c.table === "scans") return { data: [] };
      if (c.table === "kit_items") return { data: [kit()] };
      if (c.op === "upsert") return { data: (c.values as Array<{ target_host: string; cve_id: string }>).map((v) => ({ id: "a1", target_host: v.target_host, cve_id: v.cve_id, notified_at: null })) };
      return {};
    });
    const summary = await runEmergingThreatCheck(client, { now: NOW, sleep: () => Promise.resolve(), siteUrl: "https://x.test" });
    expect(summary).toMatchObject({ kitItemsChecked: 1, hostsChecked: 0, notified: 1, errors: [] });
    expect(summary.matches[0]).toMatchObject({ host: "kit:kit-1", ownerId: OWNER });
    expect(calls.find((c) => c.op === "upsert")!.values).toEqual([expect.objectContaining({ kit_item_id: "kit-1", target_host: "kit:kit-1", cve_id: "CVE-2026-0001" })]);
    expect(sendEmailMock.mock.calls[0][0].subject).toBe("Actively exploited: CVE-2026-0001 affects Office firewall");
  });

  it("reports a kit read failure for that owner", async () => {
    const { client } = fakeSupabase((c) => {
      if (c.table === "subscriptions") return { data: has(c, "in", "owner") ? [] : [{ id: "sub-1", owner: OWNER, plan: "pro", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null }] };
      if (c.table === "users") return { data: [] };
      if (c.table === "scans") return { data: [] };
      if (c.table === "kit_items") return { error: { message: "timeout" } };
      return {};
    });
    const summary = await runEmergingThreatCheck(client, { now: NOW, sleep: () => Promise.resolve() });
    expect(summary.errors).toEqual([`owner ${OWNER}: Could not load kit items: timeout`]);
  });
});
