// @vitest-environment node
// In a test with a speed limit a tool that can't keep to it is left out, and that
// never passes for a clean result (CLAUDE.md rule 7). Runs every real wrapper.
import { describe, expect, it } from "vitest";
import { runArjun } from "@/worker/tools/arjun";
import { runBadsecrets } from "@/worker/tools/badsecrets";
import { runCairn } from "@/worker/tools/cairn";
import { runCmsMap } from "@/worker/tools/cmsmap";
import { runCommix } from "@/worker/tools/commix";
import { runContentDiscovery } from "@/worker/tools/contentDiscovery";
import { runCredentialSpray } from "@/worker/tools/credentialSpray";
import { runCustomNuclei } from "@/worker/tools/customNuclei";
import { runGospider } from "@/worker/tools/gospider";
import { runKatana } from "@/worker/tools/katana";
import { runKiterunner } from "@/worker/tools/kiterunner";
import { runNetworkExposure } from "@/worker/tools/networkExposure";
import { runNmap } from "@/worker/tools/nmap";
import { runNuclei } from "@/worker/tools/nuclei";
import { runPhoton } from "@/worker/tools/photon";
import { runSqlmap } from "@/worker/tools/sqlmap";
import { runStrix } from "@/worker/tools/strix";
import { runWhatWaf } from "@/worker/tools/whatwaf";
import { runWpScanCli } from "@/worker/tools/wpscan";
import { checkName } from "./checkGaps";
import { runDeepTls } from "./scanners/deepTls";
import { HaltController, runWithHalt } from "./toolHalt";
import { PROGRAMS, speedPlan } from "./toolSpeed";

const SITE = "https://127.0.0.1:1/";
const TEMPLATE = { id: "t1", name: "Mine", yaml: "id: mine\ninfo:\n  name: Mine\n  severity: low\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n    matchers:\n      - type: status\n        status: [200]\n", template_id: "mine" } as never;
const WRAPPERS: Record<string, (url: string) => Promise<{ status: string }>> = {
  arjun: runArjun,
  badsecrets: runBadsecrets,
  cairn: runCairn,
  cmsmap: (u) => runCmsMap(u, "WordPress"),
  commix: runCommix,
  contentDiscovery: runContentDiscovery,
  credentialSpray: runCredentialSpray,
  customNuclei: (u) => runCustomNuclei(u, [TEMPLATE]),
  deepTls: runDeepTls,
  gospider: runGospider,
  katana: (u) => runKatana(u),
  kiterunner: runKiterunner,
  networkExposure: (u) => runNetworkExposure(u),
  nmap: runNmap,
  nuclei: (u) => runNuclei(u),
  photon: runPhoton,
  sqlmap: runSqlmap,
  strix: runStrix,
  whatwaf: runWhatWaf,
  wpscan: runWpScanCli,
};

describe("a tool left out to keep to a speed limit", () => {
  it.each(Object.entries(WRAPPERS))("%s never reads as finished", async (name, run) => {
    const controller = new HaltController({ speed: { perSecond: 50, engagementId: "e1", hosts: ["127.0.0.1"] } });
    const result = await runWithHalt(controller, () => run(SITE)).catch(() => ({ status: "error" }));
    expect(["error", "not_configured", "not_applicable", "skipped"]).toContain(result.status);
    expect([result.status, ...controller.pace!.notRun]).toSatisfy((v: string[]) => v.includes(name) || v[0] === "not_configured" || v[0] === "not_applicable");
  });

  it("has a name in plain words for every check it can leave out", () => {
    for (const p of Object.values(PROGRAMS)) for (const c of p.checks) expect(checkName(c), c).not.toBe("Another check");
  });
});

describe("speedPlan", () => {
  it("leaves out a program that is unknown, or not measured", () => {
    expect(speedPlan("brand-new", ["-u", SITE], 5)).toEqual({ run: "no", checks: ["other"] });
    expect(speedPlan("/opt/tools/SQLMAP.exe", ["-u", SITE], 5)).toEqual({ run: "no", checks: ["sqlmap"] });
  });
  it("lets one run that sends the tested systems nothing, or is only asked its version", () => {
    expect(speedPlan("gitleaks", ["detect"], 5)).toEqual({ run: "as_is" });
    expect(speedPlan("katana", ["-version"], 5)).toEqual({ run: "as_is" });
    expect(speedPlan("katana", ["-version", "-u", SITE], 5).run).toBe("no");
  });
  it("sets each program's own option, and never raises one that is already slower", () => {
    const hold = (name: string, args: string[], n: number) => PROGRAMS[name].hold!(args, n);
    // It goes over by one when told the limit itself.
    expect([2, 5, 10, 50].map((n) => hold("dalfox", ["scan"], n).at(-1))).toEqual(["1", "4", "9", "45"]);
    const measured = { dalfox: { ...PROGRAMS.dalfox, measured: true } };
    expect(speedPlan("dalfox", ["scan"], 1, measured)).toEqual({ run: "no", checks: ["dalfox"] });
    expect(speedPlan("dalfox", ["scan"], 5, measured)).toEqual({ run: "alone", args: ["scan", "--rate-limit", "4"] });
    expect(speedPlan("dalfox", ["scan"], 5).run).toBe("no");
    expect(hold("katana", ["-rl", "10", "-u", "x"], 5)).toEqual(["-rl", "5", "-u", "x"]);
    expect(hold("katana", ["-rl", "10"], 20)).toEqual(["-rl", "10"]);
    expect(hold("sqlmap", ["-u", "x"], 4)).toEqual(["-u", "x", "--delay", "0.250"]);
  });
});
