// Acceptance (docs/ASSET-REGISTER.md §18, phase 1): Fix First ranks are
// unchanged for every existing account until someone edits context. The
// fixture runs the real back-fill (planAssetSync), the real context reader
// merge and the real ranker, and pins the order.
import { describe, expect, it } from "vitest";
import { buildTargetContexts, mergeRegisterContexts, rankFindings, type HostSignals, type RegisterContextRow } from "../estatePriority";
import type { FindingRow } from "../findingsView";
import { planAssetEdit } from "./edit";
import { webHostKey } from "./keys";
import { planAssetSync, type AssetInsert, type SourceObservation } from "./sync";

const now = new Date("2026-12-14T12:00:00Z");

const TARGETS = [
  { id: "mt1", target_url: "https://shop.example", criticality: "high", environment: "production", scan_profile: "safe" },
  { id: "mt2", target_url: "http://shop.example", criticality: "normal", environment: null, scan_profile: "safe" },
  { id: "mt3", target_url: "https://staging.shop.example", criticality: "normal", environment: "staging", scan_profile: "exposure" },
  { id: "mt4", target_url: "https://blog.example", criticality: "low", environment: "production", scan_profile: "safe" },
  { id: "mt5", target_url: "https://intranet.example", criticality: "normal", environment: null, scan_profile: "safe" },
] as const;

// Hosts only a scan or EASM has seen: subdomains with no monitored target.
const DISCOVERED = ["api.shop.example", "mail.blog.example", "old.intranet.example"];

const finding = (host: string, checkId: string, severity: FindingRow["severity"], over: Partial<FindingRow> = {}): FindingRow => ({
  key: `${host} ${checkId}`,
  host,
  checkId,
  checkBase: checkId,
  category: checkId.split(".")[0],
  severity,
  title: checkId,
  detail: null,
  firstSeenAt: "2026-11-01T00:00:00Z",
  ageDays: 43,
  slaState: null,
  slaDueAt: null,
  knownExploited: false,
  ransomware: false,
  epss: null,
  cvssScore: null,
  cveIds: [],
  scanId: "s1",
  triage: null,
  exploitabilityAssessment: null,
  ...over,
});

const FINDINGS: FindingRow[] = [
  finding("shop.example", "headers.hsts", "medium"),
  finding("shop.example", "tls.weak-cipher", "high"),
  finding("staging.shop.example", "headers.csp", "medium"),
  finding("staging.shop.example", "software.cve:CVE-2024-0001", "critical", { knownExploited: true, cveIds: ["CVE-2024-0001"] }),
  finding("blog.example", "cms.outdated", "high"),
  finding("blog.example", "headers.hsts", "medium"),
  finding("intranet.example", "network-exposure.open-port:3389", "high"),
  finding("api.shop.example", "headers.cors", "medium"),
  finding("api.shop.example", "tls.expired", "high"),
  finding("mail.blog.example", "dns.spf", "low"),
  finding("old.intranet.example", "network-exposure.open-port:22", "medium"),
];

const SIGNALS = new Map<string, HostSignals>([
  ["shop.example", { live: true, waf: null }],
  ["api.shop.example", { live: true, waf: "Cloudflare" }],
  ["blog.example", { live: true, waf: null }],
]);

/** The back-fill over the fixture, as the reconcile job's first run would plan it. */
function backfill(): AssetInsert[] {
  const observations: SourceObservation[] = [
    ...TARGETS.map((t) => ({
      kind: "web_host" as const,
      assetKey: webHostKey(t.target_url)!,
      label: webHostKey(t.target_url)!,
      source: "monitored_target" as const,
      sourceId: t.id,
      discoveredVia: "customer",
      seenAt: null,
      context: { criticality: t.criticality, environment: t.environment },
    })),
    ...[...TARGETS.map((t) => webHostKey(t.target_url)!), ...DISCOVERED].map((h) => ({
      kind: "web_host" as const,
      assetKey: h,
      label: h,
      source: "scan_inventory" as const,
      sourceId: `inv-${h}`,
      discoveredVia: null,
      seenAt: "2026-12-13T00:00:00Z",
    })),
  ];
  return planAssetSync({ existing: [], observations, completeSources: ["monitored_target", "scan_inventory"], now }).inserts;
}

const order = (rows: ReturnType<typeof rankFindings>) => rows.map((r) => `${r.priority.score} ${r.key}`);

describe("Fix First ranks through the register (§6.1)", () => {
  const today = buildTargetContexts(TARGETS.map((t) => ({ ...t })));
  const before = rankFindings(FINDINGS, today, SIGNALS);

  it("back-fills exactly one asset per host, http and https collapsed", () => {
    const inserts = backfill();
    expect(inserts.map((i) => i.asset_key).sort()).toEqual(
      ["api.shop.example", "blog.example", "intranet.example", "mail.blog.example", "old.intranet.example", "shop.example", "staging.shop.example"]
    );
  });

  it("is unchanged after the back-fill, before anyone edits", () => {
    const register: RegisterContextRow[] = backfill().map((i) => ({ asset_key: i.asset_key, criticality: i.criticality, environment: i.environment, context_updated_at: null }));
    const after = rankFindings(FINDINGS, mergeRegisterContexts(today, register), SIGNALS);
    expect(order(after)).toEqual(order(before));
    expect(order(after)).toMatchInlineSnapshot(`
      [
        "36 staging.shop.example software.cve:CVE-2024-0001",
        "24.8 shop.example tls.weak-cipher",
        "16.5 api.shop.example tls.expired",
        "15 intranet.example network-exposure.open-port:3389",
        "11.6 shop.example headers.hsts",
        "9.9 blog.example cms.outdated",
        "7.7 api.shop.example headers.cors",
        "7 old.intranet.example network-exposure.open-port:22",
        "5.6 staging.shop.example headers.csp",
        "4.6 blog.example headers.hsts",
        "2 mail.blog.example dns.spf",
      ]
    `);
  });

  it("is unchanged even if every back-filled value were read as a person's", () => {
    // The back-fill copies the monitored targets' context exactly, so trusting it changes nothing.
    const register: RegisterContextRow[] = backfill().map((i) => ({ asset_key: i.asset_key, criticality: i.criticality, environment: i.environment, context_updated_at: "2026-12-14T00:00:00Z" }));
    expect(order(rankFindings(FINDINGS, mergeRegisterContexts(today, register), SIGNALS))).toEqual(order(before));
  });

  it("moves only the edited host's findings once a person sets context, and both edit paths agree", () => {
    const api = backfill().find((i) => i.asset_key === "api.shop.example")!;
    const edit = planAssetEdit({
      asset: { id: "a-api", kind: "web_host", criticality: api.criticality, environment: api.environment, internet_facing_manual: null, internet_facing_note: null, ownership_mark: null, status: api.status, status_reason: api.status_reason, responsible_user: null, responsible_name: null, display_name: null, notes: null },
      edit: { criticality: "high" },
      role: "admin",
      actorId: "u1",
      sources: [],
      teamUserIds: new Set(),
      now,
    });
    expect(edit.ok).toBe(true);
    if (!edit.ok) return;
    const register: RegisterContextRow[] = [{ asset_key: "api.shop.example", criticality: edit.patch.criticality, environment: null, context_updated_at: edit.patch.context_updated_at }];
    const after = rankFindings(FINDINGS, mergeRegisterContexts(today, register), SIGNALS);
    const moved = after.filter((r) => {
      const prev = before.find((b) => b.key === r.key)!;
      return prev.priority.score !== r.priority.score;
    });
    expect(new Set(moved.map((r) => r.host))).toEqual(new Set(["api.shop.example"]));
    expect(moved.every((r) => r.priority.factors.some((f) => f.key === "criticality"))).toBe(true);
  });
});
