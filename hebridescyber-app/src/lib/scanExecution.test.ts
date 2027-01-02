// Wiring test for executeScan: drives a "safe" scan end to end with every
// check and notifier stubbed, to pin down what runs, in what order, and
// that nothing after completion can turn a completed scan into a failure.
import { describe, it, expect, vi, beforeEach } from "vitest";

// These cover what runs with active testing on; activeTesting.test.ts covers it off.
vi.mock("@/lib/activeTesting", async (original) => ({ ...(await original<typeof import("@/lib/activeTesting")>()), activeTestingEnabled: () => activeTesting.on }));

const { activeTesting, calls, attackSurfaceMock, lookalikeMock, whatwafMock, customChecksMock, pausedChecksMock, nucleiMock, record, engineFault, posture, proofMock, reportMock, slackMock, teamsMock } = vi.hoisted(() => {
  const calls: string[] = [];
  return {
    activeTesting: { on: true },
    calls,
    posture: { cloud: vi.fn(), prowler: vi.fn(), m365: vi.fn(), workspace: vi.fn() },
    proofMock: vi.fn(),
    reportMock: vi.fn(),
    slackMock: vi.fn(async () => {}),
    teamsMock: vi.fn(async () => {}),
    engineFault: { throws: false },
    attackSurfaceMock: vi.fn(),
    lookalikeMock: vi.fn(),
    whatwafMock: vi.fn(),
    customChecksMock: vi.fn(async () => ({ findings: [], record: { status: "not_configured" } })),
    pausedChecksMock: vi.fn(async () => ({ status: "paused" })),
    nucleiMock: vi.fn(async () => ({ status: "completed", findings: [] })),
    record: (name: string, value: unknown = undefined) => vi.fn(async () => (calls.push(name), value)),
  };
});

vi.mock("./scanners/aiTriage", () => ({ triageIfEnabled: vi.fn(async (_url: string, findings: unknown[]) => findings) }));
vi.mock("./scanners", () => ({
  runAllChecks: vi.fn(async () => (calls.push("runAllChecks"), { fingerprint: { status: "error", note: "stub" }, recon: { status: "checked", ip: null, shodan: null, subdomains: [] } })),
  summariseResults: vi.fn(() => ({ findings: [{ checkId: "headers.hsts", severity: "medium", title: "No HSTS", detail: "", remediation: "" }] })),
  scoreFromFindings: vi.fn(() => 88),
  generateAiSummary: vi.fn(async () => ({ summary: "summary", aiWritten: false })),
  enrichFindingsWithCvss: vi.fn(async () => {}),
  enrichFindingsWithThreatIntel: vi.fn(async () => {}),
}));
vi.mock("./assetInventory", () => ({ syncAssetInventory: record("syncAssetInventory") }));
vi.mock("./attackSurfaceMonitor", async (orig) => ({ ...(await orig<typeof import("./attackSurfaceMonitor")>()), sendAttackSurfaceAlerts: attackSurfaceMock }));
vi.mock("./lookalikeDomainMonitor", async (orig) => ({ ...(await orig<typeof import("./lookalikeDomainMonitor")>()), sendLookalikeDomainAlerts: lookalikeMock }));
vi.mock("./easmDiscovery", () => ({ runEasmDiscovery: record("runEasmDiscovery") }));
vi.mock("./findingLifecycle", async (orig) => ({ ...(await orig<typeof import("./findingLifecycle")>()), syncFindingLifecycle: record("syncFindingLifecycle", null) }));
vi.mock("./slaAlerts", () => ({ sendSlaAlerts: record("sendSlaAlerts") }));
vi.mock("./webhooks", () => ({ dispatchScanCompletedWebhooks: record("dispatchScanCompletedWebhooks") }));
vi.mock("./scanEvents", () => ({ queueNewFindings: record("queueNewFindings") }));
vi.mock("./scanAlerts", () => ({ sendCriticalAlertEmail: record("sendCriticalAlertEmail") }));
vi.mock("./scanCompletionEmail", () => ({ sendScanCompletionEmail: record("sendScanCompletionEmail") }));
vi.mock("./ticketAutoClose", () => ({ autoCloseFixedFindingTickets: record("autoCloseFixedFindingTickets") }));
vi.mock("./oncallAlerts", () => ({ triggerOncallAlerts: record("triggerOncallAlerts"), resolveOncallAlerts: record("resolveOncallAlerts") }));
vi.mock("./siemIntegration", () => ({ forwardToSiem: record("forwardToSiem") }));
vi.mock("./audit", () => ({ logAuditEvent: vi.fn(async (_db: unknown, e: { action: string }) => calls.push(`audit:${e.action}`)) }));
vi.mock("../worker/tools/whatwaf", () => ({ runWhatWaf: whatwafMock }));
vi.mock("../worker/tools/zap", () => ({ runZap: vi.fn(async () => ({ status: "completed", alerts: [], findings: [] })) }));
const { toolchainMock } = vi.hoisted(() => ({ toolchainMock: vi.fn(async (_o: { zapRan: boolean }): Promise<Record<string, string> | null> => null) }));
vi.mock("./toolchain", () => ({ readToolchain: toolchainMock }));
vi.mock("./customChecks", () => ({ runCustomChecksForOwner: customChecksMock, pausedCustomChecks: pausedChecksMock }));
vi.mock("../worker/tools/nuclei", () => ({ runNuclei: nucleiMock }));
vi.mock("./scanners/cloudPosture", () => ({ runCloudPostureChecks: posture.cloud }));
vi.mock("../worker/tools/prowlerIam", () => ({ runProwlerIam: posture.prowler }));
vi.mock("./scanners/m365Posture", () => ({ runM365PostureChecks: posture.m365 }));
vi.mock("./scanners/workspacePosture", () => ({ runWorkspacePostureChecks: posture.workspace }));
vi.mock("./scanners/proofOfExploit", async (orig) => {
  const actual = await orig<typeof import("./scanners/proofOfExploit")>();
  proofMock.mockImplementation(actual.enrichWithProofOfExploit);
  return { ...actual, enrichWithProofOfExploit: proofMock };
});
vi.mock("./scanReport", async (orig) => {
  const actual = await orig<typeof import("./scanReport")>();
  reportMock.mockImplementation(actual.buildScanReport);
  return { ...actual, buildScanReport: reportMock };
});
vi.mock("./slack", () => ({ sendSlackAlert: slackMock, slackAlertMessage: (p: { scanId: string }) => ({ slack: p.scanId }) }));
const { keepMock } = vi.hoisted(() => ({ keepMock: vi.fn() }));
vi.mock("./chatWaiting", () => ({ keepChatAlert: keepMock }));
const { trackedMock } = vi.hoisted(() => ({ trackedMock: vi.fn((_db: unknown, _owner: string, _channel: string, send: () => Promise<void>, _opts?: unknown) => send()) }));
vi.mock("./chatAlertHealth", () => ({ sendTracked: trackedMock }));
vi.mock("./msTeams", () => ({ sendTeamsAlert: teamsMock, teamsAlertMessage: (p: { scanId: string }) => ({ teams: p.scanId }) }));
vi.mock("./exploitability", async (orig) => {
  const actual = await orig<typeof import("./exploitability")>();
  return {
    ...actual,
    assessFindings: (...args: Parameters<typeof actual.assessFindings>) => {
      if (engineFault.throws) throw new Error("engine fault");
      return actual.assessFindings(...args);
    },
  };
});

import { executeScan, confirmExploitable } from "./scanExecution";
import { enrichFindingsWithCvss, generateAiSummary, runAllChecks, scoreFromFindings, summariseResults } from "./scanners";
import { HaltController, runWithHalt } from "./toolHalt";
import * as findingTriage from "./findingTriage";
import { autoCloseFixedFindingTickets } from "./ticketAutoClose";
import { canDetectFromResults } from "./findingLifecycle";
import { EXTENDED_TOOL_NAMES } from "./scanProfiles";
import { classifyScanFailure } from "./scanFailure";

/**
 * Accepts any query chain and answers { data: null, error: null }; records writes to scans and scan_results.
 * `rows` gives a table's maybeSingle answer; reading `failTable` throws; `errors` is what Supabase
 * really does with a failed read: it answers with the error.
 */
function fakeSupabase(opts: { rows?: Record<string, unknown>; failTable?: string; errors?: Record<string, string> } = {}) {
  const scanUpdates: Array<Record<string, unknown>> = [];
  const resultInserts: Array<{ results: Record<string, unknown> }> = [];
  const assessmentInserts: Array<Record<string, unknown>> = [];
  const client = {
    from: (table: string) => {
      if (table === opts.failTable) throw new Error(`relation "${table}" does not exist`);
      const b: Record<string, unknown> = {};
      const error = opts.errors?.[table] ? { message: opts.errors[table] } : null;
      for (const m of ["select", "eq", "neq", "lt", "gte", "in", "is", "order", "limit", "delete", "upsert", "ilike"]) b[m] = () => b;
      b.update = (values: Record<string, unknown>) => {
        if (table === "scans") scanUpdates.push(values);
        return b;
      };
      b.insert = (values: { results: Record<string, unknown> }) => {
        if (table === "scan_results") resultInserts.push(values);
        if (table === "exploitability_assessments") assessmentInserts.push(...(values as unknown as Array<Record<string, unknown>>));
        return b;
      };
      b.maybeSingle = () => Promise.resolve({ data: error ? null : (opts.rows?.[table] ?? null), error });
      b.single = b.maybeSingle;
      b.then = (resolve: (v: unknown) => unknown, reject?: (e: unknown) => unknown) => Promise.resolve({ data: null, error }).then(resolve, reject);
      return b;
    },
  };
  return { client: client as never, scanUpdates, resultInserts, assessmentInserts };
}

beforeEach(() => {
  calls.length = 0;
  attackSurfaceMock.mockReset();
  attackSurfaceMock.mockImplementation(async () => {
    calls.push("sendAttackSurfaceAlerts");
  });
  lookalikeMock.mockReset();
  lookalikeMock.mockImplementation(async () => {
    calls.push("sendLookalikeDomainAlerts");
  });
});

describe("a finished scan whose status can't be saved", () => {
  const failing = (times: number) => {
    const { client, scanUpdates } = fakeSupabase();
    const from = (client as unknown as { from: (t: string) => Record<string, unknown> }).from;
    let left = times;
    return {
      scanUpdates,
      client: {
        from: (table: string) => {
          const b = from(table);
          const update = b.update as (v: Record<string, unknown>) => unknown;
          b.update = (v: Record<string, unknown>) => {
            update(v);
            if (table !== "scans" || v.status !== "completed" || left-- <= 0) return b;
            return { eq: () => Promise.resolve({ data: null, error: { message: "db down" } }) };
          };
          return b;
        },
      } as never,
    };
  };

  it("is saved on a later try", async () => {
    const { client, scanUpdates } = failing(1);
    expect(await executeScan(client, "scan-1", "owner-1", "https://shop.example")).toMatchObject({ ok: true });
    expect(scanUpdates.filter((u) => u.status === "completed")).toHaveLength(2);
  });

  it("is tried again later rather than announced as finished", async () => {
    const result = await executeScan(failing(9).client, "scan-1", "owner-1", "https://shop.example", { leaveFailureToCaller: true });
    expect(result).toMatchObject({ ok: false });
    expect(classifyScanFailure((result as { error: string }).error)).toMatchObject({ temporary: true });
    expect(calls).not.toContain("sendScanCompletionEmail");
  });
});

describe("executeScan wiring", () => {
  it("completes, then records the inventory before the attack-surface alerts, which run last", async () => {
    const { client, scanUpdates } = fakeSupabase();
    const result = await executeScan(client, "scan-1", "owner-1", "https://shop.example");

    expect(result).toMatchObject({ ok: true, score: 88, summary: "summary" });
    expect(scanUpdates.some((u) => u.status === "completed")).toBe(true);
    // This scan's crt.sh data goes along: it is the evidence a hostname is new.
    expect(attackSurfaceMock).toHaveBeenCalledWith(client, "owner-1", "scan-1", "https://shop.example", { status: "checked", ip: null, shodan: null, subdomains: [] });
    const after = calls.slice(calls.indexOf("audit:scan.completed"));
    expect(after).toEqual([
      "audit:scan.completed",
      "syncAssetInventory",
      "runEasmDiscovery",
      "syncFindingLifecycle",
      "dispatchScanCompletedWebhooks",
      "queueNewFindings",
      "sendCriticalAlertEmail",
      "sendScanCompletionEmail",
      "autoCloseFixedFindingTickets",
      "triggerOncallAlerts",
      "resolveOncallAlerts",
      "forwardToSiem",
      "sendAttackSurfaceAlerts",
      "sendLookalikeDomainAlerts",
    ]);
  });

  describe("what the alerts are told was fixed", () => {
    const before = [
      { checkId: "headers.csp", severity: "medium", title: "No CSP", detail: "" },
      { checkId: "cookies.secure", severity: "low", title: "Cookie without Secure", detail: "" },
    ];
    const run = async () => {
      const actual = await vi.importActual<typeof import("./scanReport")>("./scanReport");
      vi.mocked(runAllChecks).mockResolvedValueOnce({ headers: { status: "error", note: "timed out" }, cookies: { status: "checked" } } as never);
      reportMock.mockClear();
      reportMock.mockImplementationOnce((scan, result, _previous, triage) => actual.buildScanReport(scan, result, before as never, triage));
      vi.mocked(autoCloseFixedFindingTickets).mockClear();
      const db = fakeSupabase();
      await executeScan(db.client, "scan-f", "owner-1", "https://shop.example");
      return { ...db, closing: vi.mocked(autoCloseFixedFindingTickets).mock.calls[0] };
    };

    it("leaves out what a check that failed this time couldn't look for", async () => {
      const { closing } = await run();
      expect(closing[2].fixed_findings?.map((f) => f.check_id)).toEqual(["cookies.secure"]);
    });

    it("comes from the results that were stored, so the alerts and the scan's page agree", async () => {
      const { resultInserts } = await run();
      expect(reportMock.mock.calls[0][1].results).toEqual(resultInserts[0].results);
    });

    it("lets the ticket closer ask what this scan could see", async () => {
      const { closing } = await run();
      const couldSee = closing[3];
      expect([couldSee({ checkId: "cookies.secure" }), couldSee({ checkId: "headers.csp" }), couldSee({ checkId: "nuclei.x" })]).toEqual([true, false, false]);
    });
  });

  describe("in a test with a speed limit", () => {
    const limited = () => new HaltController({ speed: { perSecond: 5, engagementId: "e1", hosts: ["shop.example"] } });
    const run = (rpc: ReturnType<typeof vi.fn>, controller = limited()) => {
      const db = fakeSupabase();
      vi.mocked(runAllChecks).mockImplementationOnce(async () => {
        controller.pace?.refuse("playwright", "nmap");
        return { fingerprint: { status: "error", note: "stub" } } as never;
      });
      return runWithHalt(controller, () => executeScan(Object.assign(db.client, { rpc }) as never, "scan-s", "owner-1", "https://shop.example", { leaveFailureToCaller: true })).then((result) => ({ result, ...db }));
    };

    it("stores the limit and what was left out, with the scan and with the test", async () => {
      const rpc = vi.fn(async () => ({ data: null, error: null }));
      const { result, resultInserts } = await run(rpc);
      expect(result.ok).toBe(true);
      expect(resultInserts[0].results.extended).toMatchObject({ speedLimit: { perSecond: 5, engagementId: "e1", notRun: ["nmap", "playwright"] } });
      expect(rpc).toHaveBeenCalledWith("note_speed_checks_not_run", { p_engagement_id: "e1", p_checks: ["nmap", "playwright"] });
    });

    it("fails the scan when what was left out can't be saved for the report", async () => {
      vi.useFakeTimers();
      const done = run(vi.fn(async () => ({ data: null, error: { message: "down" } })));
      await vi.runAllTimersAsync();
      const { result, resultInserts } = await done;
      vi.useRealTimers();
      expect([result.ok, resultInserts]).toEqual([false, []]);
    });

    it("stores nothing about speed in any other scan", async () => {
      const { resultInserts } = await run(vi.fn(async () => ({ data: null, error: null })), new HaltController());
      expect(JSON.stringify(resultInserts)).not.toContain("speedLimit");
    });
  });

  it("keeps the scan completed even if the attack-surface alerts throw", async () => {
    attackSurfaceMock.mockRejectedValue(new Error("boom"));
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const { client, scanUpdates } = fakeSupabase();

    const result = await executeScan(client, "scan-2", "owner-1", "https://shop.example");

    expect(result.ok).toBe(true);
    expect(scanUpdates.some((u) => u.status === "failed")).toBe(false);
    expect(calls).toContain("forwardToSiem");
    expect(errors).toHaveBeenCalledWith(expect.stringContaining("post-completion notifications failed for scan scan-2"), "boom");
    errors.mockRestore();
  });

  it("never reaches the alerts when the scan itself fails", async () => {
    const { runAllChecks } = await import("./scanners");
    vi.mocked(runAllChecks).mockRejectedValueOnce(new Error("checks crashed"));
    const { client, scanUpdates } = fakeSupabase();

    const result = await executeScan(client, "scan-3", "owner-1", "https://shop.example");

    expect(result).toEqual({ ok: false, error: "checks crashed" });
    expect(scanUpdates.some((u) => u.status === "failed")).toBe(true);
    expect(attackSurfaceMock).not.toHaveBeenCalled();
    expect(lookalikeMock).not.toHaveBeenCalled();
    expect(calls).not.toContain("syncAssetInventory");
  });

  it("makes no AI call when told to skip them, and stores the built-in summary", async () => {
    const { generateAiSummary } = await import("./scanners");
    const { triageIfEnabled } = await import("./scanners/aiTriage");
    vi.mocked(generateAiSummary).mockClear();
    vi.mocked(triageIfEnabled).mockClear();
    const run = (skipAi: boolean) => executeScan(fakeSupabase().client, "scan-5", "owner-1", "https://shop.example", { confirmExploits: true, skipAi });

    expect((await run(true)).ok).toBe(true);
    expect(generateAiSummary).not.toHaveBeenCalled();
    expect(triageIfEnabled).not.toHaveBeenCalled();

    expect((await run(false)).ok).toBe(true);
    expect(generateAiSummary).toHaveBeenCalledTimes(1);
    expect(triageIfEnabled).toHaveBeenCalledTimes(1);
  });

  it("makes no AI call once the account has used its month's calls", async () => {
    const { triageIfEnabled } = await import("./scanners/aiTriage");
    for (const name of ["AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_KEY", "AZURE_OPENAI_DEPLOYMENT"]) vi.stubEnv(name, "x");
    const run = async (used: number) => {
      vi.mocked(generateAiSummary).mockClear();
      vi.mocked(triageIfEnabled).mockClear();
      const { client, resultInserts } = fakeSupabase({ rows: { subscriptions: { plan: "basic", status: "active" } } });
      const rpc = vi.fn(async (name: string) => ({ data: name === "account_usage" ? [{ ai_calls: used }] : null, error: null }));
      expect((await executeScan(Object.assign(client, { rpc }) as never, "scan-7", "owner-1", "https://shop.example", { confirmExploits: true })).ok).toBe(true);
      expect(resultInserts).toHaveLength(1);
      return [vi.mocked(generateAiSummary).mock.calls.length, vi.mocked(triageIfEnabled).mock.calls.length];
    };
    expect(await run(199)).toEqual([1, 1]);
    expect(await run(200)).toEqual([0, 0]);
    vi.unstubAllEnvs();
  });

  it("marks a summary the AI wrote, and only that", async () => {
    const stored = async (aiWritten: boolean) => {
      vi.mocked(generateAiSummary).mockResolvedValueOnce({ summary: "s", aiWritten });
      const { client, resultInserts } = fakeSupabase();
      await executeScan(client, "scan-8", "owner-1", "https://shop.example");
      return resultInserts[0].results.summary_by_ai;
    };
    expect(await stored(true)).toBe(true);
    expect(await stored(false)).toBeUndefined();
  });

  it("counts AI calls for the scan's owner", async () => {
    const { client } = fakeSupabase();
    const rpc = vi.fn(async () => ({ data: null, error: null }));
    vi.mocked(generateAiSummary).mockImplementationOnce(async (_r, _f, onCall) => (onCall?.(), { summary: "summary", aiWritten: true }));
    expect((await executeScan(Object.assign(client, { rpc }) as never, "scan-6", "owner-1", "https://shop.example", {})).ok).toBe(true);
    expect(rpc.mock.calls.filter((c: unknown[]) => c[0] === "count_usage")).toEqual([["count_usage", { p_owner: "owner-1", p_kind: "ai_call" }]]);
  });

  it("leaves the scan's status alone on failure when the queue worker will settle it", async () => {
    const { runAllChecks } = await import("./scanners");
    vi.mocked(runAllChecks).mockRejectedValueOnce(new Error("fetch failed"));
    const { client, scanUpdates } = fakeSupabase();

    const result = await executeScan(client, "scan-4", "owner-1", "https://shop.example", { leaveFailureToCaller: true });

    expect(result).toEqual({ ok: false, error: "fetch failed" });
    expect(scanUpdates.some((u) => u.status === "failed")).toBe(false);
  });
});

describe("executeScan Threat Watch snapshot", () => {
  it("stores the snapshot with the result, off while Threat Watch is off, without touching the score", async () => {
    const { client, resultInserts } = fakeSupabase();
    const result = await executeScan(client, "scan-tw", "owner-1", "https://shop.example");
    expect(result).toMatchObject({ ok: true, score: 88 });
    expect(resultInserts[0].results.threat_watch).toMatchObject({ schema: 1, status: "off", items: [] });
  });

  it("tests the scan when Threat Watch is on (here the owner's plan doesn't include it)", async () => {
    const before = process.env.THREAT_WATCH_ENABLED;
    process.env.THREAT_WATCH_ENABLED = "true";
    try {
      const { client, resultInserts } = fakeSupabase();
      const result = await executeScan(client, "scan-tw2", "owner-1", "https://shop.example");
      expect(result).toMatchObject({ ok: true, score: 88 });
      expect(resultInserts[0].results.threat_watch).toMatchObject({ status: "not_on_plan" });
    } finally {
      if (before === undefined) delete process.env.THREAT_WATCH_ENABLED;
      else process.env.THREAT_WATCH_ENABLED = before;
    }
  });
});

describe("executeScan exploitability pass", () => {
  type Stored = { checkId?: string; severity: string; exploitabilityAssessment?: { band: string; nonIntrusive: boolean } };
  const EXPOSED = "exposure.exposed-file:/.env";
  const reported = () => [
    { checkId: EXPOSED, severity: "critical", title: "Exposed .env", detail: "", remediation: "", metadata: { proofOfExploit: { confirmed: true } } },
    { checkId: "headers.hsts", severity: "medium", title: "No HSTS", detail: "", remediation: "" },
  ];
  const findingsOf = (inserts: Array<{ results: Record<string, unknown> }>) => inserts[0].results.findings as Stored[];

  it("stores the summary on assessed findings and a row per assessment, with severity untouched", async () => {
    vi.mocked(summariseResults).mockReturnValueOnce({ findings: reported() } as never);
    const { client, resultInserts, assessmentInserts } = fakeSupabase();
    const result = await executeScan(client, "scan-x", "owner-1", "https://shop.example", { confirmExploits: false });

    expect(result).toMatchObject({ ok: true, score: 88 });
    const [exposed, hsts] = findingsOf(resultInserts);
    expect(exposed.severity).toBe("critical");
    expect(exposed.exploitabilityAssessment).toBeDefined();
    expect(hsts.exploitabilityAssessment).toBeUndefined();
    expect(assessmentInserts).toHaveLength(1);
    expect(assessmentInserts[0]).toMatchObject({ owner: "owner-1", scan_id: "scan-x", host: "shop.example", check_id: EXPOSED });
  });

  it("runs after the score, so the score never sees it", async () => {
    vi.mocked(summariseResults).mockReturnValueOnce({ findings: reported() } as never);
    const seen: boolean[] = [];
    vi.mocked(scoreFromFindings).mockImplementationOnce((findings) => {
      seen.push(...findings.map((f) => "exploitabilityAssessment" in f));
      return 88;
    });
    const { client, resultInserts } = fakeSupabase();
    await executeScan(client, "scan-x", "owner-1", "https://shop.example", { confirmExploits: false });

    expect(seen).toEqual([false, false]);
    expect(findingsOf(resultInserts)[0].exploitabilityAssessment).toBeDefined();
  });

  it("completes the scan with the same score and no assessments if the engine throws", async () => {
    vi.mocked(summariseResults).mockReturnValueOnce({ findings: reported() } as never);
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    engineFault.throws = true;
    try {
      const { client, scanUpdates, resultInserts, assessmentInserts } = fakeSupabase();
      const result = await executeScan(client, "scan-x", "owner-1", "https://shop.example", { confirmExploits: false });

      expect(result).toMatchObject({ ok: true, score: 88 });
      expect(scanUpdates.some((u) => u.status === "completed")).toBe(true);
      expect(findingsOf(resultInserts)[0].exploitabilityAssessment).toBeUndefined();
      expect(assessmentInserts).toEqual([]);
    } finally {
      engineFault.throws = false;
      errors.mockRestore();
    }
  });

  it("never stores `reproduced` under the exposure profile", async () => {
    vi.mocked(summariseResults).mockReturnValueOnce({ findings: reported() } as never);
    const { client, resultInserts, assessmentInserts } = fakeSupabase();
    const toolOverrides = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, false]));
    await executeScan(client, "scan-x", "owner-1", "https://shop.example", { profile: "exposure", toolOverrides });

    const [exposed] = findingsOf(resultInserts);
    expect(exposed.exploitabilityAssessment).toMatchObject({ band: "likely", nonIntrusive: true });
    expect(assessmentInserts[0]).toMatchObject({ band: "likely", non_intrusive: true });
  });

  it("gives an active false positive no assessment, but keeps it stored", async () => {
    vi.mocked(summariseResults).mockReturnValueOnce({ findings: reported() } as never);
    const index = findingTriage.buildTriageIndex(
      [{ id: "t1", owner: "owner-1", target_host: "shop.example", check_id: EXPOSED, state: "false_positive", reason: "a test fixture", expires_at: null, created_by: null, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z" }],
      new Date(),
    );
    const load = vi.spyOn(findingTriage, "loadTriageIndexForTarget").mockResolvedValueOnce({ host: "shop.example", index });
    try {
      const { client, resultInserts, assessmentInserts } = fakeSupabase();
      await executeScan(client, "scan-x", "owner-1", "https://shop.example", { confirmExploits: false });

      const [exposed] = findingsOf(resultInserts);
      expect(exposed.checkId).toBe(EXPOSED);
      expect(exposed.exploitabilityAssessment).toBeUndefined();
      expect(assessmentInserts).toEqual([]);
    } finally {
      load.mockRestore();
    }
  });
});

describe("executeScan extended findings: whatwaf", () => {
  /** A scheduled-style scan with whatwaf the only extended tool on; returns what was stored. */
  async function scanWithWhatWaf(result: unknown) {
    whatwafMock.mockReset();
    whatwafMock.mockResolvedValue(result);
    const { client, resultInserts } = fakeSupabase();
    const toolOverrides = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, n === "whatwaf"]));
    const scan = await executeScan(client, "scan-waf", "owner-1", "https://shop.example", { profile: "full", toolOverrides, confirmExploits: false });
    expect(scan.ok).toBe(true);
    expect(whatwafMock).toHaveBeenCalledWith("https://shop.example");
    const stored = resultInserts[0].results;
    const findings = (stored.findings as Array<{ checkId?: string; severity: string; detail: string }>).filter((f) => f.checkId?.startsWith("whatwaf."));
    return { stored, findings, canDetect: canDetectFromResults(stored) };
  }

  it("emits no finding for an errored run, and doesn't count it as covering last scan's whatwaf findings", async () => {
    const { stored, findings, canDetect } = await scanWithWhatWaf({ status: "error", note: "whatwaf output had no verdict line, so it says nothing about a WAF" });
    expect(findings).toEqual([]);
    expect((stored.extended as Record<string, { status: string }>).whatwaf.status).toBe("error");
    expect(canDetect({ checkId: "whatwaf.no-waf" })).toBe(false);
    expect(canDetect({ checkId: "whatwaf.waf-detected" })).toBe(false);
  });

  it("emits an info whatwaf.no-waf, which costs no points, quoting the evidence, only for a positive no-WAF report", async () => {
    const evidence = 'WhatWaf reported: "[SUCCESS] no protection identified on target".';
    const { findings, canDetect } = await scanWithWhatWaf({ status: "completed", waf: null, vendor: null, evidence });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ checkId: "whatwaf.no-waf", severity: "info", detail: expect.stringContaining(evidence) });
    expect(canDetect({ checkId: "whatwaf.waf-detected" })).toBe(true);
  });

  it("emits an info whatwaf.waf-detected with no confidence figure when a WAF is found", async () => {
    const { findings } = await scanWithWhatWaf({ status: "completed", waf: "Cloudflare", vendor: null, evidence: `WhatWaf reported: "[FIREWALL] detected website protection identified as 'Cloudflare'".` });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ checkId: "whatwaf.waf-detected", severity: "info" });
    expect(findings[0].detail).not.toMatch(/confidence/i);
  });
});

describe("executeScan: a target that only redirects", () => {
  it.each([[true, 1], [false, 0]])("is reported when ZAP ran (%s)", async (zapOn, expected) => {
    vi.mocked(runAllChecks).mockResolvedValueOnce({
      fingerprint: { status: "error", note: "stub" },
      recon: { status: "checked", ip: null, shodan: null, subdomains: [] },
      crawl: { status: "checked", startUrl: "https://shop.example/", truncated: false, pages: [{ url: "https://shop.example/", status: 200, contentType: null, title: null, depth: 0 }] },
    } as unknown as Awaited<ReturnType<typeof runAllChecks>>);
    const { client, resultInserts } = fakeSupabase();
    const toolOverrides = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, zapOn && n === "zap"]));
    await executeScan(client, "scan-redirect", "owner-1", "https://www.shop.example", { profile: "full", toolOverrides, confirmExploits: false });
    const stored = resultInserts[0].results.findings as Array<{ checkId?: string }>;
    expect(stored.filter((f) => f.checkId === "zap.redirect-only-target")).toHaveLength(expected);
  });
});

describe("executeScan: what the scan was run with", () => {
  const toolOverrides = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, n === "nuclei"]));
  const stored = async (profile: "full" | "safe") => {
    const { client, resultInserts } = fakeSupabase();
    expect((await executeScan(client, `chain-${profile}`, "owner-1", "https://shop.example", { profile, toolOverrides, confirmExploits: false })).ok).toBe(true);
    return resultInserts[0].results;
  };

  it("keeps the versions of the installed tools with the result", async () => {
    toolchainMock.mockResolvedValueOnce({ nuclei: "v3.11.1", "nuclei templates": "v10.5.4" });
    expect((await stored("full")).toolchain).toEqual({ nuclei: "v3.11.1", "nuclei templates": "v10.5.4" });
    expect(toolchainMock).toHaveBeenLastCalledWith({ zapRan: false });
  });

  it("stores nothing when none were recorded, and never asks on a scan that runs no tools", async () => {
    expect(await stored("full")).not.toHaveProperty("toolchain");
    toolchainMock.mockClear();
    expect(await stored("safe")).not.toHaveProperty("toolchain");
    expect(toolchainMock).not.toHaveBeenCalled();
  });

  it("keeps where a nuclei template matched with its finding", async () => {
    nucleiMock.mockResolvedValueOnce({
      status: "completed",
      findings: [{ severity: "high", title: "Env file", detail: "d", templateId: "generic-env", matchedAt: ["https://shop.example/.env"], matchers: ["env"] }],
    } as never);
    const findings = (await stored("full")).findings as Array<{ checkId?: string; metadata?: unknown }>;
    expect(findings.find((f) => f.checkId === "nuclei.finding:generic-env")?.metadata).toEqual({ matchedAt: ["https://shop.example/.env"], matchers: ["env"] });
  });
});

describe("executeScan: customer-defined checks", () => {
  /** A scheduled-style scan with nuclei the only extended tool the profile keeps. */
  async function scanWithNucleiOnly(profile: "full" | "exposure") {
    customChecksMock.mockClear();
    nucleiMock.mockClear();
    const { client } = fakeSupabase();
    const toolOverrides = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, n === "nuclei"]));
    const scan = await executeScan(client, `scan-${profile}`, "owner-1", "https://shop.example", { profile, toolOverrides, confirmExploits: false });
    expect(scan.ok).toBe(true);
    expect(nucleiMock).toHaveBeenCalled();
  }

  it("runs the account's own checks alongside nuclei on an active profile", async () => {
    await scanWithNucleiOnly("full");
    expect(customChecksMock).toHaveBeenCalledWith(expect.anything(), "owner-1", "https://shop.example");
  });

  it("never runs them under the exposure profile, which promises no test payloads", async () => {
    await scanWithNucleiOnly("exposure");
    expect(customChecksMock).not.toHaveBeenCalled();
    expect(nucleiMock).toHaveBeenCalledWith("https://shop.example", expect.any(Array), { nonIntrusive: true });
  });

  /** What the scan stores about the account's own checks. */
  async function storedRecord(profile: "full" | "exposure" | "safe", nuclei = true) {
    customChecksMock.mockClear();
    pausedChecksMock.mockClear();
    const { client, resultInserts } = fakeSupabase();
    const toolOverrides = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, n === "nuclei" ? nuclei : n === "deepTls"]));
    expect((await executeScan(client, `paused-${profile}`, "owner-1", "https://shop.example", { profile, toolOverrides, confirmExploits: false })).ok).toBe(true);
    return (resultInserts[0].results.extended as Record<string, unknown> | undefined)?.customNuclei;
  }

  it("records them as paused when only the active-testing switch kept them from running", async () => {
    activeTesting.on = false;
    try {
      expect(await storedRecord("full")).toEqual({ status: "paused" });
      expect(pausedChecksMock).toHaveBeenCalledWith(expect.anything(), "owner-1");
      expect(customChecksMock).not.toHaveBeenCalled();
    } finally {
      activeTesting.on = true;
    }
  });

  it("doesn't call them paused on a scan that would never run them, or while the switch is on", async () => {
    activeTesting.on = false;
    try {
      expect(await storedRecord("exposure")).toEqual({ status: "not_configured" });
      expect(await storedRecord("full", false)).toEqual({ status: "not_configured" });
      expect(await storedRecord("safe")).toBeUndefined();
    } finally {
      activeTesting.on = true;
    }
    await storedRecord("full");
    expect(pausedChecksMock).not.toHaveBeenCalled();
  });
});

describe("executeScan: posture checks keyed on the owner's connections", () => {
  const onlyPosture = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, ["cloudPosture", "prowler", "m365", "workspace"].includes(n)]));
  const finding = (checkId: string) => ({ checkId, severity: "high", title: checkId, detail: "", remediation: "" });

  beforeEach(() => {
    for (const m of Object.values(posture)) m.mockReset();
  });

  async function scan() {
    const { client, resultInserts } = fakeSupabase();
    const result = await executeScan(client, "scan-posture", "owner-1", "https://shop.example", { profile: "full", toolOverrides: onlyPosture, confirmExploits: false });
    expect(result.ok).toBe(true);
    const stored = resultInserts[0].results as { extended: Record<string, { status: string; note?: string }>; findings: Array<{ checkId: string }> };
    return { extended: stored.extended, ids: stored.findings.map((f) => f.checkId) };
  }

  it("adds each check's findings and keeps its result", async () => {
    posture.cloud.mockResolvedValue({ status: "checked", findings: [finding("cloud-posture.s3-public")] });
    // A partly failed run's evidenced findings still count.
    posture.prowler.mockResolvedValue({ status: "error", note: "one account unreadable", findings: [finding("prowler.iam-admin")], accounts: [] });
    posture.m365.mockResolvedValue({ status: "error", findings: [finding("m365.mfa-off")] });
    posture.workspace.mockResolvedValue({ status: "checked", findings: [finding("workspace.2sv-off")] });
    const { extended, ids } = await scan();
    expect(ids).toEqual(expect.arrayContaining(["cloud-posture.s3-public", "prowler.iam-admin", "m365.mfa-off", "workspace.2sv-off"]));
    expect(extended.cloudPosture.status).toBe("checked");
    expect(extended.prowler.status).toBe("error");
  });

  it("adds nothing from a check that isn't connected or has no findings", async () => {
    posture.cloud.mockResolvedValue({ status: "not_configured" });
    posture.prowler.mockResolvedValue({ status: "not_configured", findings: [], accounts: [] });
    posture.m365.mockResolvedValue({ status: "not_configured", findings: [] });
    posture.workspace.mockResolvedValue({ status: "not_configured", findings: [] });
    const { extended, ids } = await scan();
    expect(ids.filter((id) => /^(cloud-posture|prowler|m365|workspace)\./.test(id))).toEqual([]);
    expect(extended.m365.status).toBe("not_configured");
  });

  it("records a check that throws as an error, and the scan still completes", async () => {
    for (const m of Object.values(posture)) m.mockRejectedValue(new Error("down"));
    const { extended } = await scan();
    expect(extended.cloudPosture).toEqual({ status: "error", note: "Cloud posture check failed" });
    expect(extended.prowler).toMatchObject({ status: "error", note: "Prowler IAM check failed" });
    expect(extended.m365).toEqual({ status: "error", note: "Microsoft 365 posture check failed" });
    expect(extended.workspace).toEqual({ status: "error", note: "Google Workspace posture check failed" });
  });
});

describe("executeScan: authenticated-scan credential and the tool kill switch", () => {
  const noTools = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, false]));

  it("makes the signed-in checks an error, not a pass, when the saved sign-in can't be decrypted", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const { client, resultInserts } = fakeSupabase({ rows: { monitored_targets: { id: "t-1" }, target_auth_credentials: { auth_type: "cookie", cookie_value: "enc:v1:xxx" } } });
    const result = await executeScan(client, "scan-auth", "owner-1", "https://shop.example", { profile: "full", toolOverrides: { ...noTools, authCheck: true, apiSignedIn: true }, confirmExploits: false });
    expect(result.ok).toBe(true);
    const failed = { status: "error", note: expect.stringContaining("couldn't open the saved sign-in") };
    expect(resultInserts[0].results.extended).toMatchObject({ authCheck: failed, apiSignedIn: failed });
    expect(errors).toHaveBeenCalledWith(expect.stringContaining("Could not decrypt the saved sign-in"));
    errors.mockRestore();
  });

  it("still completes the scan when the kill-switch table is unreadable, with offensive tools off", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const { client } = fakeSupabase({ failTable: "tool_kill_switches" });
    const result = await executeScan(client, "scan-ks", "owner-1", "https://shop.example", { profile: "full", toolOverrides: noTools, confirmExploits: false });
    expect(result.ok).toBe(true);
    expect(errors).toHaveBeenCalledWith(expect.stringContaining("offensive-only tools switched off"));
    errors.mockRestore();
  });
});

describe("executeScan: a site's settings that can't be read", () => {
  const noTools = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, false]));
  const rows = { monitored_targets: { id: "t-1" } };
  const scan = (profile: "full" | "safe", table: string) => {
    const db = fakeSupabase({ rows, errors: { [table]: "fetch failed" } });
    return { ...db, result: executeScan(db.client, "scan-settings", "owner-1", "https://shop.example", { profile, toolOverrides: noTools, confirmExploits: false }) };
  };

  it.each(["repo_connections", "monitored_targets", "target_auth_credentials"])("stops before touching the site, as a failure worth retrying (%s)", async (table) => {
    vi.mocked(runAllChecks).mockClear();
    const { result, resultInserts } = scan("full", table);
    const outcome = await result;
    expect(outcome.ok).toBe(false);
    expect(classifyScanFailure((outcome as { error: string }).error)).toEqual({ temporary: true, code: "temporary" });
    expect(runAllChecks).not.toHaveBeenCalled();
    expect(resultInserts).toEqual([]);
  });

  it("doesn't matter to a safe scan, which uses none of them", async () => {
    expect((await scan("safe", "repo_connections").result).ok).toBe(true);
  });
});

describe("confirmExploitable", () => {
  const findings = [{ checkId: "headers.cors", severity: "medium" as const, title: "CORS", detail: "", remediation: "" }];

  it("is switched off everywhere by DISABLE_PROOF_OF_EXPLOIT=1", async () => {
    vi.stubEnv("DISABLE_PROOF_OF_EXPLOIT", "1");
    proofMock.mockClear();
    expect(await confirmExploitable("https://shop.example", findings)).toBe(findings);
    expect(proofMock).not.toHaveBeenCalled();
    vi.unstubAllEnvs();
  });

  it("leaves findings unconfirmed, never fails, when the re-check throws", async () => {
    proofMock.mockRejectedValueOnce(new Error("browser crashed"));
    expect(await confirmExploitable("https://shop.example", findings)).toBe(findings);
  });
});

describe("executeScan: the Slack and Teams change alert", () => {
  const noTools = Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, false]));
  const sub = { plan: "pro", status: "active", slack_webhook_url: "https://hooks.slack.example/x", ms_teams_webhook_url: "https://teams.example/y" };

  async function scanWith(opts: { newFindings: number | null; sub?: unknown; admin?: boolean }) {
    reportMock.mockImplementationOnce((scanRow: { id: string; target_url: string }) => ({ scan_id: scanRow.id, target_url: scanRow.target_url, score: 88, new_finding_count: opts.newFindings, fixed_finding_count: null }));
    const { client } = fakeSupabase({ rows: { subscriptions: opts.sub ?? null, users: opts.admin ? { is_admin: true } : null } });
    const result = await executeScan(client, "scan-alert", "owner-1", "https://shop.example", { profile: "safe", toolOverrides: noTools, confirmExploits: false });
    expect(result.ok).toBe(true);
  }

  beforeEach(() => {
    trackedMock.mockClear();
    keepMock.mockReset().mockResolvedValue(undefined);
    slackMock.mockClear();
    teamsMock.mockClear();
  });

  it("goes to both webhooks when an active Pro scan found something new", async () => {
    await scanWith({ newFindings: 2, sub });
    const payload = expect.objectContaining({ scanId: "scan-alert", newFindingsCount: 2, fixedFindingsCount: 0 });
    expect(slackMock).toHaveBeenCalledWith(sub.slack_webhook_url, payload);
    expect(teamsMock).toHaveBeenCalledWith(sub.ms_teams_webhook_url, payload);
    expect(trackedMock.mock.calls.map(([, owner, channel]) => [owner, channel])).toEqual([["owner-1", "slack"], ["owner-1", "teams"]]);
  });

  it("keeps what a channel refuses, to send again, and only that", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    slackMock.mockRejectedValueOnce(new Error("Slack responded 503"));
    await scanWith({ newFindings: 2, sub });
    expect(keepMock).toHaveBeenCalledExactlyOnceWith(expect.anything(), "owner-1", "slack", { slack: "scan-alert" });
    expect(trackedMock.mock.calls[0][4]).toEqual({ triedAgain: true });
    teamsMock.mockRejectedValueOnce(new Error("Teams responded 503"));
    await scanWith({ newFindings: 2, sub });
    expect(keepMock).toHaveBeenLastCalledWith(expect.anything(), "owner-1", "teams", { teams: "scan-alert" });
    errors.mockRestore();
  });

  it("isn't sent when nothing is new, without a plan, on a lapsed or Basic plan, or with no webhook", async () => {
    await scanWith({ newFindings: 0, sub });
    await scanWith({ newFindings: null, sub });
    await scanWith({ newFindings: 2, sub: null });
    await scanWith({ newFindings: 2, sub: { ...sub, status: "past_due" } });
    await scanWith({ newFindings: 2, sub: { ...sub, plan: "basic" } });
    await scanWith({ newFindings: 2, sub: { ...sub, slack_webhook_url: null, ms_teams_webhook_url: null } });
    expect(slackMock).not.toHaveBeenCalled();
    expect(teamsMock).not.toHaveBeenCalled();
  });

  it.each(["subscriptions", "users"])("says so when it can't be sent because the plan couldn't be read (%s)", async (table) => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    reportMock.mockImplementationOnce((scanRow: { id: string; target_url: string }) => ({ scan_id: scanRow.id, target_url: scanRow.target_url, score: 88, new_finding_count: 2, fixed_finding_count: null }));
    const { client } = fakeSupabase({ rows: { subscriptions: { ...sub, status: "cancelled" } }, errors: { [table]: "fetch failed" } });
    const result = await executeScan(client, "scan-alert", "owner-1", "https://shop.example", { profile: "safe", toolOverrides: noTools, confirmExploits: false });
    expect(result.ok).toBe(true);
    expect(slackMock).not.toHaveBeenCalled();
    expect(errors).toHaveBeenCalledWith(expect.stringContaining("change alert not sent"));
    errors.mockRestore();
  });

  it("reaches an admin without a paid plan, and a failed webhook doesn't fail the scan", async () => {
    slackMock.mockRejectedValueOnce(new Error("410 gone"));
    teamsMock.mockRejectedValueOnce(new Error("timeout"));
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    await scanWith({ newFindings: 1, sub: { ...sub, status: "cancelled", plan: null }, admin: true });
    expect(errors).toHaveBeenCalledWith("[scanExecution] slack change alert failed:", "410 gone");
    expect(errors).toHaveBeenCalledWith("[scanExecution] teams change alert failed:", "timeout");
    errors.mockRestore();
  });
});

describe("a cancelled scan", () => {
  it("does nothing more once the checks under way have finished", async () => {
    const { client, scanUpdates, resultInserts } = fakeSupabase();
    const controller = new HaltController();
    vi.mocked(generateAiSummary).mockClear();
    vi.mocked(enrichFindingsWithCvss).mockClear();
    proofMock.mockClear();
    nucleiMock.mockClear();
    vi.mocked(runAllChecks).mockImplementationOnce(async () => {
      controller.halt("the scan was cancelled");
      return { fingerprint: { status: "error", note: "stub" } } as never;
    });
    await runWithHalt(controller, () => executeScan(client, "s1", "o1", "https://x.test", { profile: "full", confirmExploits: true })).catch(() => undefined);
    expect(nucleiMock).not.toHaveBeenCalled();
    expect(enrichFindingsWithCvss).not.toHaveBeenCalled();
    expect(proofMock).not.toHaveBeenCalled();
    expect(generateAiSummary).not.toHaveBeenCalled();
    expect(resultInserts).toEqual([]);
    expect(scanUpdates.some((u) => u.status === "completed")).toBe(false);
  });
});
