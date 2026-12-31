import { describe, expect, it } from "vitest";
import { CE_QUESTIONS } from "../ceSelfAssessment";
import { CE_DEVICE_QUESTIONS, deviceConflict, deviceLines, deviceSupport, summariseCeDevices, type CeDeviceRow } from "./ceEvidence";

const NOW = new Date("2026-12-31T12:00:00Z");
const item = (id: string, state: string) => ({ id, state, detail: null });
const device = (name: string, items: Array<{ id: string; state: string }> = [], over: Partial<CeDeviceRow> = {}): CeDeviceRow => ({
  name,
  last_seen_at: "2026-12-31T08:00:00Z",
  token_expires_at: "2027-06-01T00:00:00Z",
  patch_status: "passes",
  posture: { items, administrators: 1, started_at: null, restart_needed: null, disks: [], open_ports: null },
  last_match: { osEol: { state: "supported" } },
  ...over,
});
const text = (rows: CeDeviceRow[], key: string) => deviceLines(summariseCeDevices(rows, NOW)!, key).map((l) => l.text);

describe("what devices say about Cyber Essentials answers", () => {
  it("only speaks to questions that exist", () => {
    expect(CE_DEVICE_QUESTIONS.filter((k) => !CE_QUESTIONS.some((q) => q.key === k))).toEqual([]);
  });

  it("is null with no devices", () => expect(summariseCeDevices([], NOW)).toBeNull());

  it("counts on, off and not known, and names what is off", () => {
    const rows = [device("A", [item("firewall", "ok")]), device("B", [item("firewall", "problem")]), device("C", [item("firewall", "unknown")]), device("D")];
    expect(text(rows, "firewalls.host")).toEqual(["Firewall: on (1 device), off (1 device: B), not known (2 devices)"]);
  });

  it("treats a silent device, a lapsed token and an old agent as not known, never as fine", () => {
    const good = [item("firewall", "ok")];
    const rows = [
      device("silent", good, { last_seen_at: "2026-12-01T00:00:00Z" }),
      device("new", good, { last_seen_at: null }),
      device("lapsed", good, { token_expires_at: "2026-12-30T00:00:00Z" }),
      device("old agent", [], { posture: null }),
    ];
    const e = summariseCeDevices(rows, NOW)!;
    expect(e).toMatchObject({ total: 4, reporting: 1 });
    expect(deviceLines(e, "firewalls.host")).toEqual([{ state: "unknown", text: "Firewall: not known (4 devices)" }]);
    expect(deviceSupport(e, ["firewalls.host"])).toBeNull();
  });

  it("doesn't count an old problem from a silent device as today's", () => {
    const e = summariseCeDevices([device("A", [item("antivirus", "problem")], { last_seen_at: "2026-12-01T00:00:00Z", patch_status: "fails" })], NOW)!;
    expect(deviceConflict(e, "malware.protection")).toBeNull();
    expect(deviceConflict(e, "updates.patch-window")).toBeNull();
  });

  it("leaves out devices a setting doesn't apply to", () => {
    const rows = [device("server", [item("screen_lock", "not_applicable")]), device("laptop", [item("screen_lock", "ok")])];
    expect(text(rows, "secure-config.device-lock")).toEqual(["Screen locks by itself: yes (1 device)"]);
    expect(text([rows[0]], "secure-config.device-lock")).toEqual([]);
  });

  it("contradicts an answer only with a setting the question asks for", () => {
    const e = summariseCeDevices([device("A", [item("firewall", "problem"), item("screen_lock", "problem"), item("auto_updates", "problem"), item("risky_services", "problem")]), device("B", [item("firewall", "ok")])], NOW)!;
    expect(deviceConflict(e, "firewalls.host")).toBe("the firewall is off on 1 of your 2 devices");
    for (const key of ["secure-config.device-lock", "updates.patch-window", "secure-config.software-removed", "user-access.mfa"]) expect(deviceConflict(e, key)).toBeNull();
    // Still shown beside the answer.
    expect(deviceLines(e, "secure-config.device-lock")[0]).toMatchObject({ state: "problem" });
  });

  it("reads the 14-day rule and the operating system's support", () => {
    const rows = [device("A", [], { patch_status: "fails", last_match: { osEol: { state: "unsupported" } } }), device("B", [], { patch_status: "at_risk", last_match: null }), device("C", [], { patch_status: "unknown" })];
    expect(text(rows, "updates.patch-window")[0]).toBe("High-risk updates more than 14 days old: none waiting (1 device), some waiting (1 device: A), not known (1 device)");
    expect(text(rows, "updates.supported")).toEqual(["Operating system: supported (1 device), no longer supported (1 device: A), not known (1 device)"]);
  });

  it("gives the number of administrators, and says nothing when none could be read", () => {
    const admins = (n: number | null) => device("A", [], { posture: { items: [], administrators: n } });
    expect(text([admins(1), admins(4), admins(null)], "user-access.admin-separation")).toEqual(["Administrator accounts: 1 to 4 on each device (2 devices), not known (1 device)"]);
    expect(text([admins(2)], "user-access.admin-separation")).toEqual(["Administrator accounts: 2 on each device (1 device)"]);
    expect(text([admins(null)], "user-access.admin-separation")).toEqual(["Administrator accounts: not known (1 device)"]);
  });

  it("names five devices at most, and none in a document that leaves the account", () => {
    const e = summariseCeDevices(Array.from({ length: 7 }, (_, i) => device(`PC-${i}`, [item("firewall", "problem")])), NOW)!;
    expect(deviceLines(e, "firewalls.host")[0].text).toBe("Firewall: off (7 devices: PC-0, PC-1, PC-2, PC-3, PC-4 and 2 more)");
    expect(deviceLines(e, "firewalls.host", { names: false })[0].text).toBe("Firewall: off (7 devices)");
  });

  it("supports an answer only when every part it asks about was read as good somewhere and bad nowhere", () => {
    const both = [item("antivirus", "ok"), item("antivirus_current", "ok")];
    const keys = ["malware.protection", "malware.updates"];
    expect(deviceSupport(summariseCeDevices([device("A", both), device("B")], NOW)!, keys)).toEqual({ devices: 1, total: 2 });
    expect(deviceSupport(summariseCeDevices([device("A", [item("antivirus", "ok")])], NOW)!, keys)).toBeNull();
    expect(deviceSupport(summariseCeDevices([device("A", both), device("B", [item("antivirus", "problem")])], NOW)!, keys)).toBeNull();
  });
});
