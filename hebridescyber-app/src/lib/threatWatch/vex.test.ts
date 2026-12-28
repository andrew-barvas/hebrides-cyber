import { readFileSync } from "node:fs";
import path from "node:path";
import Ajv from "ajv";
import { beforeEach, describe, expect, it } from "vitest";
import { memoryDb, type MemoryDb } from "./testDb";
import { buildThreatVex, loadThreatVex, vexAnalysis, type VexExposure, type VexThreat } from "./vex";
import { SELF_APPROVED_VEX_NOTE } from "./riskAcceptance";

// The official CycloneDX 1.5 schema, vendored unchanged (tests/fixtures/cyclonedx-1.5/README.md).
const dir = path.resolve(__dirname, "../../../tests/fixtures/cyclonedx-1.5");
const load = (f: string) => JSON.parse(readFileSync(path.join(dir, f), "utf8"));
const ajv = new Ajv({ allErrors: true, schemaId: "auto", format: "full" });
// Draft-07 formats ajv 6 doesn't know: checked loosely (no spaces), not skipped.
ajv.addFormat("iri-reference", /^\S+$/);
ajv.addFormat("idn-email", /^[^\s@]+@[^\s@]+$/);
ajv.addSchema(load("spdx.schema.json"), "spdx.schema.json");
ajv.addSchema(load("jsf-0.82.schema.json"), "jsf-0.82.schema.json");
const validate = ajv.compile(load("bom-1.5.schema.json"));

const THREAT: VexThreat = { slug: "big-bug", name: "Big bug", severity: "critical", summary: "A flaw in a web server.", cves: ["CVE-2026-2222", "CVE-2026-1111"] };
const asset = (n: number, kind: VexExposure["asset"]["kind"] = "web_host"): VexExposure["asset"] => ({ id: `a${n}`, kind, key: `s${n}.example.test`, label: `s${n}.example.test` });
const exp = (n: number, over: Partial<VexExposure> = {}): VexExposure => ({
  id: `e${n}`,
  status: "open",
  verdict: "exposed",
  vexJustification: null,
  vexDetail: null,
  acceptedUntil: null,
  lastChangedAt: "2026-12-15T10:00:00.000Z",
  asset: asset(n),
  ...over,
});
const ALL: VexExposure[] = [
  exp(1),
  exp(2, { status: "not_affected", verdict: "exposed", vexJustification: "vulnerable_code_not_in_execute_path", vexDetail: "The module is never loaded." }),
  exp(3, { status: "verified_fixed", verdict: "not_seen" }),
  exp(4, { verdict: "possibly_exposed" }),
  exp(5, { status: "risk_accepted", acceptedUntil: "2027-01-10T12:00:00.000Z" }),
  exp(6, { status: null, verdict: "error", asset: asset(6, "device") }),
  exp(7, { status: null, verdict: "not_seen", asset: asset(7, "kit_item") }),
  exp(8, { status: "patched_unverified" }),
  exp(9, { status: "no_longer_seen", verdict: "not_seen" }),
  exp(10, { status: "open", verdict: "error" }),
];
const build = (exposures = ALL, threat = THREAT) => buildThreatVex({ threat, exposures, generatedAt: "2026-12-17T09:00:00.000Z", serial: "3e671687-395b-41f5-a30f-a58921a69b79", siteUrl: "https://www.example.test" });
const stateOf = (bom: ReturnType<typeof build>, exposureId: string) => bom.vulnerabilities.find((v) => v["bom-ref"].endsWith(`-${exposureId}`))?.analysis;

describe("buildThreatVex", () => {
  it("is a valid CycloneDX 1.5 document", () => {
    const bom = build();
    const ok = validate(bom);
    expect(validate.errors ?? []).toEqual([]);
    expect(ok).toBe(true);
    expect(validate(build([]))).toBe(true);
    expect(validate(build(ALL, { ...THREAT, cves: [] }))).toBe(true);
    // And it does reject what isn't: OpenVEX's words aren't CycloneDX's.
    const wrong = structuredClone(bom);
    wrong.vulnerabilities.find((v) => v.analysis.state === "not_affected")!.analysis.justification = "vulnerable_code_not_in_execute_path";
    expect(validate(wrong)).toBe(false);
  });

  it("gives each asset its own answer, per CVE", () => {
    const bom = build();
    // e7 was checked and never affected: nothing to say about it.
    expect(bom.components.map((c) => c["bom-ref"]).sort()).toEqual(["a1", "a10", "a2", "a3", "a4", "a5", "a6", "a8", "a9"].map((a) => `asset-${a}`).sort());
    expect(bom.vulnerabilities).toHaveLength(2 * 9);
    expect(new Set(bom.vulnerabilities.map((v) => v["bom-ref"])).size).toBe(18);
    expect(bom.vulnerabilities.filter((v) => v.id === "CVE-2026-1111").every((v) => v.affects.length === 1)).toBe(true);
    expect(bom.components.find((c) => c["bom-ref"] === "asset-a6")!.type).toBe("device");
  });

  it("only an approved statement is not_affected, with CycloneDX's justification and ours beside it", () => {
    const bom = build();
    expect(stateOf(bom, "e2")).toMatchObject({ state: "not_affected", justification: "code_not_reachable", detail: "The module is never loaded." });
    const v = bom.vulnerabilities.find((x) => x["bom-ref"].endsWith("-e2"))!;
    expect(v.properties).toContainEqual({ name: "hebridescyber:justification", value: "vulnerable_code_not_in_execute_path" });
    const notAffected = bom.vulnerabilities.filter((x) => x.analysis.state === "not_affected").map((x) => x["bom-ref"].split("-").at(-1));
    expect(new Set(notAffected)).toEqual(new Set(["e2"]));
  });

  it("only a confirmed fix is resolved; accepted risk and claimed patches aren't", () => {
    const bom = build();
    expect(stateOf(bom, "e3")!.state).toBe("resolved");
    expect(stateOf(bom, "e1")!.state).toBe("exploitable");
    expect(stateOf(bom, "e5")).toMatchObject({ state: "exploitable", response: ["will_not_fix"] });
    expect(stateOf(bom, "e5")!.detail).toContain("2027-01-10");
    for (const e of ["e4", "e6", "e8", "e9", "e10"]) expect(stateOf(bom, e)!.state).toBe("in_triage");
    const resolved = bom.vulnerabilities.filter((x) => x.analysis.state === "resolved").map((x) => x["bom-ref"].split("-").at(-1));
    expect(new Set(resolved)).toEqual(new Set(["e3"]));
  });

  it("a couldn't-check is never clean, whatever the status", () => {
    // A self-approved statement's note travels in the detail, since CycloneDX has no approver field.
    const selfApproved = `Not installed. ${SELF_APPROVED_VEX_NOTE}`;
    expect(vexAnalysis({ status: "not_affected", verdict: "exposed", vexJustification: "component_not_present", vexDetail: selfApproved, acceptedUntil: null })).toMatchObject({ state: "not_affected", detail: selfApproved });
    expect(vexAnalysis({ status: "open", verdict: "error", vexJustification: null, vexDetail: null, acceptedUntil: null })!.state).toBe("in_triage");
    expect(vexAnalysis({ status: null, verdict: "error", vexJustification: null, vexDetail: null, acceptedUntil: null })!.state).toBe("in_triage");
    expect(vexAnalysis({ status: null, verdict: "not_seen", vexJustification: null, vexDetail: null, acceptedUntil: null })).toBeNull();
    // A statement without its reason can't be one.
    expect(vexAnalysis({ status: "not_affected", verdict: "exposed", vexJustification: null, vexDetail: null, acceptedUntil: null })!.state).toBe("in_triage");
  });

  it("a threat with no CVE is named by our id for it", () => {
    const bom = build([exp(1)], { ...THREAT, cves: [] });
    expect(bom.vulnerabilities.map((v) => v.id)).toEqual(["HC-THREAT-big-bug"]);
    expect(bom.vulnerabilities[0].source.url).toBe("https://www.example.test/dashboard/threats/big-bug");
  });
});

describe("loadThreatVex", () => {
  let db: MemoryDb;
  beforeEach(() => {
    db = memoryDb({
      threats: [
        { id: "t1", slug: "big-bug", name: "Big bug", severity: "critical", summary: "A flaw.", status: "published" },
        { id: "t2", slug: "draft-bug", name: "Draft", severity: "high", summary: "", status: "draft" },
      ],
      threat_cves: [{ threat_id: "t1", cve_id: "CVE-2026-1111" }],
      threat_assets: [
        { id: "a1", owner: "o1", kind: "web_host", asset_key: "s1.example.test", label: "s1.example.test" },
        { id: "a2", owner: "o2", kind: "web_host", asset_key: "other.example.test", label: "other.example.test" },
      ],
      threat_exposures: [
        { id: "e1", owner: "o1", threat_id: "t1", asset_id: "a1", status: "not_affected", verdict: "exposed", vex_justification: "component_not_present", vex_detail: "Not installed.", accepted_until: null, last_changed_at: "2026-12-15T00:00:00.000Z" },
        { id: "e2", owner: "o2", threat_id: "t1", asset_id: "a2", status: "open", verdict: "exposed", vex_justification: null, vex_detail: null, accepted_until: null, last_changed_at: "2026-12-15T00:00:00.000Z" },
      ],
    });
  });

  it("reads only the caller's account, for a published threat", async () => {
    const r = await loadThreatVex(db.client, "o1", "big-bug");
    expect(r.ok && r.exposures.map((e) => e.id)).toEqual(["e1"]);
    expect(r.ok && r.threat.cves).toEqual(["CVE-2026-1111"]);
    expect(await loadThreatVex(db.client, "o1", "draft-bug")).toMatchObject({ ok: false, status: 404 });
    expect(await loadThreatVex(db.client, "o1", "nope")).toMatchObject({ ok: false, status: 404 });
  });

  it("a failed read is an error, never an empty document", async () => {
    db.fail({ table: "threat_exposures", op: "select", message: "boom", once: true });
    expect(await loadThreatVex(db.client, "o1", "big-bug")).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "threat_assets", op: "select", message: "boom", once: true });
    expect(await loadThreatVex(db.client, "o1", "big-bug")).toMatchObject({ ok: false, status: 500 });
    db.tables.threat_assets = [];
    expect(await loadThreatVex(db.client, "o1", "big-bug")).toMatchObject({ ok: false, status: 500 });
  });
});
