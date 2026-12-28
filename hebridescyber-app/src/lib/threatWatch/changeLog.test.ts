// The dated change log on a public advisory: what changed, in fixed sentences.
import { describe, expect, it } from "vitest";
import { buildSnapshot, threatDraftSchema } from "./catalogue";
import { changeLog, type LoggedVersion } from "./changeLog";
import { STARTER_THREATS } from "./starters";

const BASE = STARTER_THREATS[0].draft;
const at = (version: number, publishedAt: string, over: Record<string, unknown> = {}): LoggedVersion => ({
  publishedAt,
  snapshot: buildSnapshot(threatDraftSchema.parse({ ...BASE, ...over }), { version, publishedAt, changeNote: "internal: tuned the IIS rule" }),
});
const cve = (over: Record<string, unknown> = {}) => ({ cveId: "CVE-2026-142748", kevDateAdded: null, publicExploitSeenAt: null, ...over });
const lines = (log: ReturnType<typeof changeLog>) => log.map((e) => [e.date, ...e.changes]);

describe("changeLog", () => {
  it("starts with the first version, and says which assets we could check", () => {
    expect(lines(changeLog([at(1, "2026-12-10T09:00:00Z")], [], null))).toEqual([["2026-12-10", "First published, with our automatic check for websites and internet-facing services and devices."]]);
    expect(lines(changeLog([at(1, "2026-12-10T09:00:00Z", { rules: [] })], [], null))).toEqual([["2026-12-10", "First published."]]);
  });

  it("names what each later version changed, newest first", () => {
    const log = changeLog(
      [
        at(1, "2026-12-10T09:00:00Z", { rules: [], cves: ["CVE-2026-142748"], severity: "high", mitigationText: null }),
        at(2, "2026-12-11T09:00:00Z", { cves: ["CVE-2026-142748"], severity: "high", mitigationText: null }),
        at(3, "2026-12-12T09:00:00Z", { cves: ["CVE-2026-142748", "CVE-2026-145705"], severity: "critical", mitigationText: "Block it.", fixText: "Install the new update.", affectedText: "More versions." }),
      ],
      [],
      null
    );
    expect(lines(log)).toEqual([
      ["2026-12-12", "Severity changed from high to critical.", "Added CVE-2026-145705.", "Updated who's affected.", "Updated how to fix it.", "Added what to do if you can't patch yet."],
      ["2026-12-11", "Our automatic check went live for websites and internet-facing services and devices."],
      ["2026-12-10", "First published."],
    ]);
  });

  it("never repeats the curator's note or the matching rules, and leaves out a version that changed neither words nor checks", () => {
    const log = changeLog([at(1, "2026-12-10T09:00:00Z"), at(2, "2026-12-11T09:00:00Z")], [], null);
    expect(lines(log)).toHaveLength(1);
    const tuned = changeLog([at(1, "2026-12-10T09:00:00Z"), at(2, "2026-12-11T09:00:00Z", { rules: BASE.rules!.map((r) => ({ ...r, confidence: "low" })) })], [], null);
    expect(tuned[0].changes).toEqual(["Improved our automatic check."]);
    expect(JSON.stringify(tuned)).not.toMatch(/internal|kb_missing|applies_if/);
  });

  it("puts in the days CISA listed it, exploit code was first seen, and we stopped tracking it", () => {
    const log = changeLog([at(1, "2026-12-10T09:00:00Z", { rules: [] })], [cve({ kevDateAdded: "2026-12-12", publicExploitSeenAt: "2026-12-10T18:00:00Z" })], "2026-12-20T09:00:00Z");
    expect(lines(log)).toEqual([
      ["2026-12-20", "We stopped tracking it."],
      ["2026-12-12", "CISA listed CVE-2026-142748 as used in real attacks."],
      ["2026-12-10", "First published.", "We first saw public exploit code for CVE-2026-142748."],
    ]);
  });
});
