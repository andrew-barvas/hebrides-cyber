import { describe, expect, it } from "vitest";
import { DEFAULT_ROUTING, machineChannels, peopleChannels, planChannels, resolveRouting, routeFor, verdictRank } from "./alertRouting";

const all = { email: true, slack: true, teams: true, webhooks: true, siem: true };

describe("alert routing (§8.2, §14)", () => {
  it("ranks verdicts and picks the route", () => {
    expect(verdictRank("exposed")).toBe(2);
    expect(verdictRank("possibly_exposed")).toBe(1);
    expect(verdictRank("not_seen")).toBeNull();
    expect(verdictRank("error")).toBeNull();
    expect(routeFor(2, { severity: "critical", kev: false })).toBe("urgent");
    expect(routeFor(2, { severity: "high", kev: true })).toBe("urgent");
    expect(routeFor(2, { severity: "high", kev: false })).toBe("exposed");
    expect(routeFor(1, { severity: "critical", kev: true })).toBe("possibly");
  });

  it("applies overrides over the defaults, and ignores a bad row", () => {
    expect(resolveRouting(null)).toEqual(DEFAULT_ROUTING);
    expect(resolveRouting({ possibly: { email: false } }).possibly).toEqual({ ...DEFAULT_ROUTING.possibly, email: false });
    expect(resolveRouting({ possibly: { email: "no" } })).toEqual(DEFAULT_ROUTING);
    expect(resolveRouting("garbage")).toEqual(DEFAULT_ROUTING);
  });

  it("never sends a channel the plan doesn't include", () => {
    const basic = planChannels({ paid: true, pro: false, agency: false });
    const pro = planChannels({ paid: true, pro: true, agency: false });
    const agency = planChannels({ paid: true, pro: true, agency: true });
    expect(peopleChannels("urgent", DEFAULT_ROUTING, basic, all)).toEqual(["email"]);
    expect(peopleChannels("urgent", DEFAULT_ROUTING, pro, all)).toEqual(["email", "slack", "teams"]);
    expect(peopleChannels("urgent", DEFAULT_ROUTING, pro, { ...all, slack: false })).toEqual(["email", "teams"]);
    expect(machineChannels("urgent", DEFAULT_ROUTING, basic)).toEqual({ webhooks: false, siem: false });
    expect(machineChannels("urgent", DEFAULT_ROUTING, pro)).toEqual({ webhooks: true, siem: false });
    expect(machineChannels("urgent", DEFAULT_ROUTING, agency)).toEqual({ webhooks: true, siem: true });
    expect(machineChannels("exposed", DEFAULT_ROUTING, agency)).toEqual({ webhooks: true, siem: false });
    expect(machineChannels("possibly", DEFAULT_ROUTING, agency)).toEqual({ webhooks: false, siem: false });
  });
});
