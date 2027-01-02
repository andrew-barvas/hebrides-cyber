import { expect, it } from "vitest";
import { GAP_WORDS, checkGaps, speedLimitResult, toolsUnderALimit } from "./checkGaps";
import { EXTENDED_TOOL_NAMES } from "./scanProfiles";

const names = (r: Record<string, unknown> | null) => checkGaps(r).map((g) => [g.name, g.status]);

it("lists base and deep checks that failed or only partly ran, in plain words", () => {
  expect(names({ tls: { status: "checked" }, dns: { status: "error" }, ports: { status: "partial" }, extended: { deepTls: { status: "error" }, networkExposure: { status: "completed", incompleteChecks: ["x"] }, nmap: { status: "completed" } } })).toEqual([
    ["DNS and email protection", "error"],
    ["Open ports", "partial"],
    ["Detailed encryption check", "error"],
    ["Services open to the internet", "partial"],
  ]);
});

it("doesn't list a deep check the scan left out, or one that needs something nobody connected", () => {
  expect(names({ apiSpec: { status: "not_configured" }, hibp: { status: "not_configured" }, extended: { nuclei: { status: "not_configured" }, cmsmap: { status: "not_applicable" }, deepTls: { status: "skipped" } } })).toEqual([["Data breaches", "not_configured"]]);
});

it("says once when the saved sign-in was refused", () => {
  expect(names({ extended: { authCheck: { status: "checked", crawl: { status: "error", note: "n" } } } })).toEqual([["Signed-in pages", "error"]]);
  expect(names({ extended: { authCheck: { status: "error", note: "n" } } })).toEqual([["Signed-in pages", "error"]]);
});

it("names the customer's own checks and Threat Watch, and never shows a stored key", () => {
  expect(names({ threat_watch: { status: "error" }, brandNew: { status: "error" }, extended: { customNuclei: { status: "error" }, newTool: { status: "partial" } } })).toEqual([
    ["Threat Watch matching", "error"],
    ["Another check", "error"],
    ["Your own checks", "error"],
    ["Another check", "partial"],
  ]);
});

it("copes with nothing stored, and never shows a tool's name", () => {
  expect(checkGaps(null)).toEqual([]);
  expect(checkGaps({ extended: null, n: null, s: "x" })).toEqual([]);
  for (const t of EXTENDED_TOOL_NAMES.filter((t) => t !== "authCheck")) expect(checkGaps({ extended: { [t]: { status: "error" } } })[0].name).not.toBe(t);
});

it("says the customer's own checks are paused, but nothing when they have none", () => {
  expect(names({ extended: { customNuclei: { status: "paused" } } })).toEqual([["Your own checks", "paused"]]);
  expect(GAP_WORDS.paused).toMatch(/paused.*active testing/);
  expect(names({ extended: { customNuclei: { status: "not_configured" } } })).toEqual([]);
});

it("names the attack tools that run at a given limit, and those that don't", () => {
  const hold = (a: readonly string[]) => [...a];
  const programs = { dalfox: { checks: ["dalfox"], hold, measured: "1", slowest: 2 }, sqlmap: { checks: ["sqlmap"], hold, measured: "1" }, nmap: { checks: ["nmap"] }, nuclei: { checks: ["nuclei"], hold } };
  const at = (n: number | null) => toolsUnderALimit(n, programs);
  expect(at(2).run).toEqual(["Cross-site scripting check", "Database injection check"]);
  expect(at(1).run).toEqual(["Database injection check"]);
  // Nothing chosen yet: what could run at some limit.
  expect(at(null).run).toEqual(at(2).run);
  expect(at(1).not).toEqual(expect.arrayContaining(["Cross-site scripting check", "Network services", "Browser checks", "Web application scan"]));
  expect(at(2).not).not.toContain("Cross-site scripting check");
});

it("doesn't say a check ran under the speed limit when it failed or was cut short", () => {
  const pace = { perSecond: 5, engagementId: "e1", notRun: new Set(["zap", "nmap"]), ran: new Set(["sqlmap", "nuclei", "dalfox"]), unfinished: new Set(["sqlmap"]) };
  expect(speedLimitResult(pace, { dalfox: { status: "completed" }, sqlmap: { status: "completed" }, nuclei: { status: "error" } })).toEqual({ perSecond: 5, engagementId: "e1", notRun: ["nmap", "zap"], unfinished: ["sqlmap"], ran: ["dalfox"] });
});

it("lists a check the speed limit cut short as completed only in part, whatever it says itself", () => {
  const speedLimit = { perSecond: 2, engagementId: "e1", notRun: [], unfinished: ["sqlmap"], ran: ["dalfox"] };
  expect(names({ extended: { speedLimit, sqlmap: { status: "completed" }, dalfox: { status: "completed" } } })).toEqual([["Database injection check", "partial"]]);
});

it("lists a check left out to keep to an agreed speed limit once, and as not run", () => {
  const speedLimit = { perSecond: 5, engagementId: "e1", notRun: ["nmap", "playwright", "authCheck", "newTool"] };
  expect(names({ playwright: { status: "error" }, extended: { speedLimit, nmap: { status: "not_configured" }, deepTls: { status: "error" }, authCheck: { status: "error", note: "n" } } })).toEqual([
    ["Network services", "speed_limit"],
    ["Browser checks", "speed_limit"],
    ["Signed-in checks", "speed_limit"],
    ["Another check", "speed_limit"],
    ["Detailed encryption check", "error"],
  ]);
  expect(GAP_WORDS.speed_limit).toBe("was not run, to keep to the agreed speed limit");
});
