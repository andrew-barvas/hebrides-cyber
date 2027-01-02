import { describe, it, expect, vi } from "vitest";
import {
  backfillFirstSeen,
  canDetectFromResults,
  dedupeFindings,
  extendedToolOf,
  findingSource,
  isCovered,
  planLifecycleSync,
  scanCoverage,
  syncFindingLifecycle,
  type CurrentFinding,
  type HistoricalScan,
  type LifecycleDbRow,
} from "./findingLifecycle";
import { memoryDb } from "./threatWatch/testDb";

const SCAN_AT = "2026-09-27T09:00:00.000Z";
const daysBefore = (n: number) => new Date(Date.parse(SCAN_AT) - n * 86_400_000).toISOString();

const PASSIVE = scanCoverage(undefined);
const FULL = scanCoverage({ nuclei: { status: "completed" }, deepTls: { status: "completed" }, sqlmap: { status: "error" } });

function existing(overrides: Partial<LifecycleDbRow> = {}): LifecycleDbRow {
  return {
    owner: "o1",
    target_host: "shop.example",
    check_id: "headers.csp-absent",
    severity: "high",
    title: "CSP missing",
    source: "base",
    first_seen_at: daysBefore(20),
    last_seen_at: daysBefore(1),
    last_scan_id: "prev-scan",
    resolved_at: null,
    sla_warned_at: null,
    sla_breach_notified_at: null,
    ...overrides,
  };
}

const f = (checkId: string, overrides: Partial<CurrentFinding> = {}): CurrentFinding => ({
  checkId,
  severity: "high",
  title: checkId,
  source: "base",
  ...overrides,
});

function plan(existingRows: LifecycleDbRow[], current: CurrentFinding[], coverage = PASSIVE, backfill?: Map<string, string>) {
  return planLifecycleSync({ owner: "o1", host: "shop.example", scanId: "scan-now", scanAt: SCAN_AT, existing: existingRows, current, coverage, backfill });
}

describe("coverage and source", () => {
  it("reads which extended tools completed, ignoring failures", () => {
    expect([...FULL.completedTools]).toEqual(["nuclei", "deeptls"]);
    expect(FULL.extendedRan).toBe(true);
    expect(PASSIVE.extendedRan).toBe(false);
    expect(scanCoverage({ cloudPosture: { status: "checked" } }).completedTools.has("cloudposture")).toBe(true);
  });

  it("maps a checkId namespace to the tool that produced it", () => {
    const keys = ["nuclei", "deepTls", "dependencyManifest", "apiSpecInjection"];
    expect(findingSource("nuclei.finding:x", true, keys)).toBe("nuclei");
    expect(findingSource("deep-tls.cipher:x", true, keys)).toBe("deeptls");
    expect(findingSource("dependency-manifest.vuln:lodash", true, keys)).toBe("dependencymanifest");
    expect(findingSource("api-spec.auth-bypass:/x", true, keys)).toBe("apispecinjection");
    expect(findingSource("mystery.thing", true, keys)).toBe("extended");
    expect(findingSource("nuclei.lookalike", false, keys)).toBe("base");
  });

  it("only lets a scan vouch for sources it ran", () => {
    expect(isCovered("base", PASSIVE)).toBe(true);
    expect(isCovered("nuclei", PASSIVE)).toBe(false);
    expect(isCovered("nuclei", FULL)).toBe(true);
    expect(isCovered("sqlmap", FULL)).toBe(false); // errored this time
    expect(isCovered("extended", FULL)).toBe(true);
    expect(isCovered("extended", PASSIVE)).toBe(false);
  });

  // Regression: base findings were "covered" even when their check errored,
  // so a TLS timeout or a rate-limited WPScan lookup marked them fixed.
  it("does not let a base check that errored or had no key vouch for its findings", () => {
    const coverage = scanCoverage(undefined, {
      target_url: "https://shop.example",
      findings: [],
      tls: { status: "error", note: "timeout" },
      wpVulnDb: { status: "error", note: "429" },
      hibp: { status: "not_configured", note: "no key" },
      domainRegistration: { status: "error" },
      endOfLife: { status: "error", note: "endoflife.date lookup failed for: php" },
      takeover: { status: "error", note: "crt.sh failed" },
      subdomainCerts: { status: "error", note: "crt.sh failed" },
      headers: { status: "checked" },
      webapp: { status: "checked" },
    });
    expect(isCovered("base", coverage, "tls.expiring")).toBe(false);
    expect(isCovered("base", coverage, "wpvdb.plugin-vulnerability:elementor:123")).toBe(false);
    expect(isCovered("base", coverage, "hibp.breach:Adobe")).toBe(false);
    expect(isCovered("base", coverage, "domain.expiring")).toBe(false);
    expect(isCovered("base", coverage, "eol.unsupported:php")).toBe(false);
    expect(isCovered("base", coverage, "takeover.dangling-cname:old.example.com")).toBe(false);
    expect(isCovered("base", coverage, "subdomain-certs.expired:*.example.com")).toBe(false);
    expect(isCovered("base", coverage, "headers.csp-absent")).toBe(true);
    expect(isCovered("base", coverage, "webapp.missing-sri:script:https://cdn.x/a.js")).toBe(true);
    // Results stored before this was tracked: every base check counts as run.
    expect(isCovered("base", PASSIVE, "tls.expiring")).toBe(true);
  });

  it("keeps an open finding open when its check errored this scan", () => {
    const coverage = scanCoverage(undefined, { tls: { status: "error" } });
    expect(plan([existing({ check_id: "tls.expiring" })], [], coverage)).toEqual([]);
    expect(plan([existing({ check_id: "headers.csp-absent" })], [], coverage)).toEqual([
      expect.objectContaining({ check_id: "headers.csp-absent", resolved_at: SCAN_AT }),
    ]);
  });

  it("keeps a finding open when a check that ran couldn't evaluate it (incompleteChecks)", () => {
    // Shodan InternetDB was down: recon still ran (crt.sh answered), but its silence about CVEs isn't a fix.
    const coverage = scanCoverage(undefined, { recon: { status: "checked", incompleteChecks: ["recon.shodan-cves"] } });
    expect(isCovered("base", coverage, "recon.shodan-cves")).toBe(false);
    expect(isCovered("base", coverage, "recon.shodan-cves:203.0.113.7")).toBe(false);
    expect(isCovered("base", coverage, "recon.subdomains-found")).toBe(true);
    expect(plan([existing({ check_id: "recon.shodan-cves" })], [], coverage)).toEqual([]);
  });
});

it("a check the speed limit cut short doesn't count as having looked", () => {
  const extended = { sqlmap: { status: "completed" }, dalfox: { status: "completed" }, speedLimit: { perSecond: 2, engagementId: "e1", notRun: [], unfinished: ["sqlmap"] } };
  expect([...scanCoverage(extended).completedTools]).toEqual(["dalfox"]);
});

describe("planLifecycleSync", () => {
  it("opens a new row for a first sighting", () => {
    const [row] = plan([], [f("tls.hsts-missing", { severity: "medium" })]);
    expect(row).toMatchObject({
      check_id: "tls.hsts-missing", severity: "medium", first_seen_at: SCAN_AT, last_seen_at: SCAN_AT,
      last_scan_id: "scan-now", resolved_at: null,
    });
  });

  it("uses the backfilled date for a site's first sync", () => {
    const [row] = plan([], [f("tls.hsts-missing")], PASSIVE, new Map([["tls.hsts-missing", daysBefore(12)]]));
    expect(row.first_seen_at).toBe(daysBefore(12));
  });

  it("keeps the clock running for a finding that's still there", () => {
    const [row] = plan([existing({ sla_warned_at: daysBefore(2) })], [f("headers.csp-absent", { title: "CSP still missing" })]);
    expect(row).toMatchObject({ first_seen_at: daysBefore(20), last_seen_at: SCAN_AT, title: "CSP still missing", sla_warned_at: daysBefore(2) });
  });

  it("clears alert markers when the severity changes", () => {
    const [row] = plan([existing({ sla_warned_at: daysBefore(2) })], [f("headers.csp-absent", { severity: "critical" })]);
    expect(row).toMatchObject({ severity: "critical", first_seen_at: daysBefore(20), sla_warned_at: null });
  });

  it("resolves a base finding the scan no longer reports", () => {
    const [row] = plan([existing()], []);
    expect(row).toMatchObject({ check_id: "headers.csp-absent", resolved_at: SCAN_AT, first_seen_at: daysBefore(20) });
  });

  // The whole point of `source`: a passive on-demand scan can't see what the
  // active tools found, so its silence mustn't close the SLA clock.
  it("never lets a passive scan resolve an active-tool finding", () => {
    expect(plan([existing({ check_id: "nuclei.finding:cve-x", source: "nuclei" })], [])).toEqual([]);
  });

  it("resolves an active-tool finding once that tool runs again without it", () => {
    const [row] = plan([existing({ check_id: "nuclei.finding:cve-x", source: "nuclei" })], [], FULL);
    expect(row.resolved_at).toBe(SCAN_AT);
  });

  it("doesn't resolve when the producing tool errored this time", () => {
    expect(plan([existing({ check_id: "sqlmap.sqli:id", source: "sqlmap" })], [], FULL)).toEqual([]);
  });

  it("reopens a recently resolved finding with its original first-seen date", () => {
    const [row] = plan([existing({ resolved_at: daysBefore(3), sla_warned_at: daysBefore(5) })], [f("headers.csp-absent")]);
    expect(row).toMatchObject({ resolved_at: null, first_seen_at: daysBefore(20), sla_warned_at: daysBefore(5) });
  });

  it("counts the seventh day itself as recent", () => {
    const back = (resolvedAt: string) => plan([existing({ resolved_at: resolvedAt })], [f("headers.csp-absent")])[0].first_seen_at;
    expect(back(daysBefore(7))).toBe(daysBefore(20));
    expect(back(new Date(Date.parse(daysBefore(7)) - 1).toISOString())).toBe(SCAN_AT);
  });

  it("starts a fresh occurrence when it comes back long after being fixed", () => {
    const [row] = plan(
      [existing({ resolved_at: daysBefore(30), sla_warned_at: daysBefore(35), sla_breach_notified_at: daysBefore(32) })],
      [f("headers.csp-absent")]
    );
    expect(row).toMatchObject({ resolved_at: null, first_seen_at: SCAN_AT, sla_warned_at: null, sla_breach_notified_at: null });
  });

  it("leaves already-resolved rows alone", () => {
    expect(plan([existing({ resolved_at: daysBefore(3) })], [])).toEqual([]);
  });

  it("emits complete rows so an upsert can't null out columns", () => {
    const keys = Object.keys(plan([], [f("tls.x")])[0]).sort();
    expect(keys).toEqual(Object.keys(existing()).sort());
  });
});

describe("dedupeFindings", () => {
  it("keeps the most severe copy of a repeated checkId", () => {
    expect(dedupeFindings([f("a", { severity: "low" }), f("a", { severity: "critical" }), f("b")]).map((x) => [x.checkId, x.severity])).toEqual([
      ["a", "critical"],
      ["b", "high"],
    ]);
  });
});

describe("backfillFirstSeen", () => {
  const scan = (daysAgo: number, ids: string[], coverage = PASSIVE): HistoricalScan => ({
    createdAt: daysBefore(daysAgo),
    checkIds: new Set(ids),
    coverage,
  });

  it("walks back through consecutive sightings", () => {
    const history = [scan(1, ["a"]), scan(2, ["a"]), scan(3, []), scan(4, ["a"])];
    expect(backfillFirstSeen([f("a")], history, SCAN_AT).get("a")).toBe(daysBefore(2));
  });

  it("isn't interrupted by scans that couldn't have seen it", () => {
    const history = [scan(1, ["nuclei.x"], FULL), scan(2, []), scan(3, []), scan(4, ["nuclei.x"], FULL), scan(5, [], FULL)];
    expect(backfillFirstSeen([f("nuclei.x", { source: "nuclei" })], history, SCAN_AT).get("nuclei.x")).toBe(daysBefore(4));
  });

  it("dates a finding with no history to this scan", () => {
    expect(backfillFirstSeen([f("a")], [], SCAN_AT).get("a")).toBe(SCAN_AT);
  });
});

describe("syncFindingLifecycle", () => {
  function client(opts: { existing?: unknown[]; loadError?: { code: string; message: string }; history?: unknown[] }) {
    const upsert = vi.fn().mockResolvedValue({ error: null });
    const insert = vi.fn().mockResolvedValue({ error: null });
    const from = vi.fn((table: string) => {
      if (table === "audit_logs") return { insert };
      const builder: Record<string, unknown> = {};
      for (const m of ["select", "eq", "neq", "lt", "ilike", "order"]) builder[m] = () => builder;
      if (table === "finding_lifecycle") {
        builder.eq = () => builder;
        builder.limit = () => builder;
        // The page after the last row: always empty here (pagedRead.ts asks for it).
        builder.gt = () => ({ order: () => ({ limit: () => Promise.resolve({ data: [], error: null }) }) });
        builder.then = (resolve: (v: unknown) => unknown) =>
          Promise.resolve(opts.loadError ? { data: null, error: opts.loadError } : { data: (opts.existing ?? []).map((r, i) => ({ id: `row-${i}`, ...(r as object) })), error: null }).then(resolve);
        builder.upsert = upsert;
      } else {
        builder.limit = () => Promise.resolve({ data: opts.history ?? [] });
      }
      return builder;
    });
    return { client: { from } as never, upsert, from, insert };
  }

  const input = {
    ownerId: "o1",
    scanId: "scan-now",
    targetUrl: "https://Shop.Example/path",
    scanAt: SCAN_AT,
    findings: [
      { severity: "high" as const, title: "CSP missing", detail: "d", checkId: "headers.csp-absent" },
      { severity: "low" as const, title: "untracked", detail: "d" },
    ],
    extendedCheckIds: new Set<string>(),
    extended: undefined,
  };

  it("does nothing, quietly, before migration 043", async () => {
    const { client: c, upsert } = client({ loadError: { code: "42P01", message: "relation does not exist" } });
    expect(await syncFindingLifecycle(c, input)).toBeNull();
    expect(upsert).not.toHaveBeenCalled();
  });

  it("backfills a site's first sync from its scan history", async () => {
    const { client: c, upsert } = client({
      existing: [],
      history: [
        { target_url: "https://shop.example", created_at: daysBefore(1), scan_results: [{ results: { findings: [{ checkId: "headers.csp-absent" }] } }] },
        { target_url: "https://other.example", created_at: daysBefore(2), scan_results: [{ results: { findings: [] } }] },
        { target_url: "https://shop.example/", created_at: daysBefore(3), scan_results: [{ results: { findings: [{ checkId: "headers.csp-absent" }] } }] },
      ],
    });
    expect(await syncFindingLifecycle(c, input)).toBe("shop.example");
    const [rows, options] = upsert.mock.calls[0];
    expect(options).toEqual({ onConflict: "owner,target_host,check_id" });
    expect(rows).toHaveLength(1); // the finding without a checkId isn't tracked
    expect(rows[0]).toMatchObject({ target_host: "shop.example", check_id: "headers.csp-absent", first_seen_at: daysBefore(3) });
  });

  it("names what this scan opened: never seen before, or back after being fixed", async () => {
    const { client: c } = client({ existing: [existing({ check_id: "headers.csp-absent", first_seen_at: daysBefore(9), resolved_at: daysBefore(3) }), existing({ check_id: "still.open" })] });
    const opened = new Set<string>();
    const found = (checkId: string) => ({ checkId, severity: "high", title: checkId, detail: "", remediation: "" }) as never;
    await syncFindingLifecycle(c, { ...input, findings: [found("headers.csp-absent"), found("still.open"), found("brand.new")], opened });
    expect([...opened].sort()).toEqual(["brand.new", "headers.csp-absent"]);
  });

  it("records when a fixed finding comes back, with when it was fixed", async () => {
    const { client: c, insert } = client({ existing: [existing({ check_id: "headers.csp-absent", first_seen_at: daysBefore(9), resolved_at: daysBefore(3) }), existing({ check_id: "still.gone", resolved_at: daysBefore(3) })] });
    await syncFindingLifecycle(c, input);
    expect(insert).toHaveBeenCalledTimes(1);
    expect(insert.mock.calls[0][0]).toMatchObject({
      owner: "o1",
      actor: null,
      action: "finding.reopened",
      metadata: { items: [{ owner: "o1", host: "shop.example", check_id: "headers.csp-absent", first_seen_at: daysBefore(9), resolved_at: daysBefore(3), found_at: SCAN_AT }] },
    });
  });

  it("records nothing about a finding that was open already", async () => {
    const { client: c, insert } = client({ existing: [existing({ check_id: "headers.csp-absent" })] });
    await syncFindingLifecycle(c, input);
    expect(insert).not.toHaveBeenCalled();
  });

  it("skips the history walk once the site has rows", async () => {
    const { client: c, from } = client({ existing: [existing({ check_id: "headers.csp-absent" })] });
    await syncFindingLifecycle(c, input);
    expect(from).not.toHaveBeenCalledWith("scans");
  });
});

describe("over real rows", () => {
  const host = "shop.example";
  const past = (id: string, owner: string, at: string) => ({ id, owner, status: "completed", target_url: `https://${host}`, created_at: at, scan_results: [{ results: { findings: [f("headers.csp-absent")] } }] });
  const run = (db: ReturnType<typeof memoryDb>) => syncFindingLifecycle(db.client, { ownerId: "o1", scanId: "now", targetUrl: `https://${host}`, scanAt: SCAN_AT, findings: [{ severity: "high", title: "CSP missing", detail: "d", checkId: "headers.csp-absent" }], extendedCheckIds: new Set(), extended: undefined });

  it("dates a finding from this owner's earlier scans only, never a later one", async () => {
    const db = memoryDb({ finding_lifecycle: [], audit_logs: [], scans: [past("a", "o1", daysBefore(4)), past("b", "o2", daysBefore(9)), past("later", "o1", daysBefore(-1))] });
    await run(db);
    expect(db.rows("finding_lifecycle")).toMatchObject([{ owner: "o1", first_seen_at: daysBefore(4) }]);
  });

  it("leaves another account's findings on the same site alone", async () => {
    const theirs = { id: "x", ...existing({ owner: "o2", target_host: host, check_id: "headers.other" }) };
    const db = memoryDb({ finding_lifecycle: [{ ...theirs }], audit_logs: [], scans: [] });
    await run(db);
    expect(db.rows("finding_lifecycle").filter((r) => r.owner === "o2")).toEqual([expect.objectContaining(theirs)]);
    expect(db.rows("finding_lifecycle").filter((r) => r.check_id === "headers.other")).toHaveLength(1);
  });
});

describe("signed-in crawl coverage", () => {
  it("attributes crawl.auth.* findings to authCheck", () => {
    expect(findingSource("crawl.auth.mixed-content:/app", true, ["authCheck", "nuclei"])).toBe("authcheck");
    expect(findingSource("crawl.mixed-content:/", false, ["authCheck"])).toBe("base");
  });

  it("counts authCheck as covered only when its crawl finished", () => {
    const covered = (crawl?: { status: string }) => scanCoverage({ authCheck: { status: "checked", ...(crawl ? { crawl } : {}) } }).completedTools.has("authcheck");
    expect(covered()).toBe(true);
    expect(covered({ status: "checked" })).toBe(true);
    expect(covered({ status: "error" })).toBe(false);
    expect(covered({ status: "partial" })).toBe(false);
  });
});

describe("a tool held to its passive mode", () => {
  it("can't show that an active finding is fixed", () => {
    const ran = (off: boolean) => scanCoverage({ nuclei: { status: "completed", ...(off ? { activeTestingOff: true } : {}) } });
    expect(isCovered("nuclei", ran(false), "nuclei.x")).toBe(true);
    expect(isCovered("nuclei", ran(true), "nuclei.x")).toBe(false);
  });

  it("isn't a base check that saw only part", () => {
    expect(isCovered("base", scanCoverage(null, { sourceMaps: { status: "partial" } }), "sourceMaps.exposed")).toBe(false);
    expect(isCovered("base", scanCoverage(null, { sourceMaps: { status: "checked" } }), "sourceMaps.exposed")).toBe(true);
  });
});

describe("a check that moved from the base suite to an active tool", () => {
  it("isn't vouched for by the base check, only by the tool that does it now", () => {
    const id = "api-spec.schema-violation:POST:/orders";
    const base = { apiSpec: { status: "completed", findings: [] } };
    expect(isCovered("base", scanCoverage(null, base), id)).toBe(false);
    expect(isCovered("base", scanCoverage({ apiSpecInjection: { status: "completed", findings: [] } }, base), id)).toBe(true);
  });
});

describe("canDetectFromResults", () => {
  const sqli = { checkId: "sqlmap.sqli:id" };
  const hsts = { checkId: "headers.hsts" };

  it("a passive scan could not have seen an active-tool finding, but sees base findings", () => {
    const can = canDetectFromResults({ headers: { status: "checked" } });
    expect(can(sqli)).toBe(false);
    expect(can(hsts)).toBe(true);
  });

  it("an extended scan that completed the tool could have seen it; one that errored could not", () => {
    expect(canDetectFromResults({ extended: { sqlmap: { status: "completed" } } })(sqli)).toBe(true);
    expect(canDetectFromResults({ extended: { sqlmap: { status: "error" }, nmap: { status: "completed" } } })(sqli)).toBe(false);
  });

  it("a base check that errored looked at nothing", () => {
    expect(canDetectFromResults({ headers: { status: "error" } })(hsts)).toBe(false);
  });

  it("findings without a checkId, and missing results, are treated as detectable", () => {
    expect(canDetectFromResults(null)({})).toBe(true);
    expect(canDetectFromResults(undefined)(hsts)).toBe(true);
  });
});

describe("incompleteChecks (a completed tool's unevaluated sub-checks)", () => {
  const results = (incompleteChecks: string[]) => ({ extended: { networkExposure: { status: "completed", incompleteChecks } } });

  it("keeps a service-cve finding open when the CVE index couldn't be read", () => {
    const can = canDetectFromResults(results(["network-exposure.service-cve"]));
    expect(can({ checkId: "network-exposure.service-cve:22:CVE-2024-6387" })).toBe(false);
    // The rest of the tool's findings are still evidenced.
    expect(can({ checkId: "network-exposure.open-port:22" })).toBe(true);
  });

  it("narrows to one port or one CVE, matching on whole checkId segments", () => {
    const can = canDetectFromResults(results(["network-exposure.service-cve:22", "network-exposure.service-cve:443:CVE-2021-41773"]));
    expect(can({ checkId: "network-exposure.service-cve:22:CVE-2024-6387" })).toBe(false);
    expect(can({ checkId: "network-exposure.service-cve:2222:CVE-2024-6387" })).toBe(true);
    expect(can({ checkId: "network-exposure.service-cve:443:CVE-2021-41773" })).toBe(false);
    expect(can({ checkId: "network-exposure.service-cve:443:CVE-2021-42013" })).toBe(true);
  });

  it("ignores a malformed incompleteChecks value", () => {
    const coverage = scanCoverage({ networkExposure: { status: "completed", incompleteChecks: "network-exposure.service-cve" }, nmap: { status: "completed", incompleteChecks: [1, ""] } });
    expect(coverage.incompleteChecks?.size).toBe(0);
    expect(isCovered("networkexposure", { ...coverage, incompleteChecks: undefined }, "network-exposure.service-cve:22:CVE-1")).toBe(true);
  });
});

describe("a customer's own checks (custom-nuclei:<template>)", () => {
  const ID = "custom-nuclei:internal-admin";
  const ran = (templatesRun: unknown) => ({ nuclei: { status: "completed" }, customNuclei: { status: "completed", templatesRun, templatesSkipped: [] } });
  const cases: Array<[string, Record<string, unknown> | undefined, boolean]> = [
    ["a scan that ran no deep checks", undefined, false],
    ["a scan stored before this was recorded", { nuclei: { status: "completed" } }, false],
    ["custom checks that stopped part-way", { nuclei: { status: "completed" }, customNuclei: { status: "error", templatesRun: ["internal-admin"] } }, false],
    ["custom checks that errored", { nuclei: { status: "completed" }, customNuclei: { status: "error", note: "x" } }, false],
    ["custom checks that were paused", { nuclei: { status: "completed" }, customNuclei: { status: "paused" } }, false],
    ["custom checks that were off", { nuclei: { status: "completed" }, customNuclei: { status: "not_configured" } }, false],
    ["a run without this template (deleted, disabled or refused)", ran(["another"]), false],
    ["a record that can't be read", ran("internal-admin"), false],
    ["a run that included this template", ran(["internal-admin"]), true],
    ["a run that included it while nuclei's own templates errored", { ...ran(["internal-admin"]), nuclei: { status: "error" } }, true],
  ];

  it.each(cases)("%s", (_name, extended, fixed) => {
    expect(canDetectFromResults({ headers: { status: "checked" }, ...(extended ? { extended } : {}) })({ checkId: ID })).toBe(fixed);
    // Rows from before say "extended" or "base"; new ones say "nuclei".
    for (const source of ["nuclei", "extended", "base"]) {
      const [row] = plan([existing({ check_id: ID, source })], [], scanCoverage(extended));
      expect(row?.resolved_at ?? null).toBe(fixed ? SCAN_AT : null);
    }
  });

  it("stays open while it is still reported", () => {
    const [row] = plan([existing({ check_id: ID, source: "nuclei" })], [f(ID, { source: "nuclei" })], scanCoverage(ran(["internal-admin"])));
    expect(row).toMatchObject({ check_id: ID, resolved_at: null, last_seen_at: SCAN_AT });
  });

  it("belongs to the nuclei tool, whatever the template is called", () => {
    expect(extendedToolOf(ID)).toBe("nuclei");
    expect(findingSource("custom-nuclei:v1.2-admin", true, ["nuclei"])).toBe("nuclei");
  });

  it("says nothing about any other finding", () => {
    const coverage = scanCoverage({ nuclei: { status: "error" }, customNuclei: { status: "completed", templatesRun: ["internal-admin"] } });
    expect(coverage.extendedRan).toBe(false);
    expect(isCovered("nuclei", coverage, "nuclei.finding:internal-admin")).toBe(false);
  });
});
