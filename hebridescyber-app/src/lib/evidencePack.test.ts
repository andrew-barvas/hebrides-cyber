import { describe, expect, it } from "vitest";
import { summariseCeDevices, type CeDeviceRow } from "./deviceAgent/ceEvidence";
import type { FindingRow } from "./findingsView";
import { ceReadinessFromRows, insuranceAnswers, renderEvidencePackHtml, type EvidenceInputs } from "./evidencePack";

const row = (checkId: string, over: Partial<FindingRow> = {}): FindingRow =>
  ({ key: `a.example ${checkId}`, host: "a.example", checkId, checkBase: checkId.split(":")[0], category: checkId.split(".")[0], severity: "high", title: checkId, detail: null, knownExploited: false, triage: null, ...over }) as unknown as FindingRow;

const base: EvidenceInputs = { rows: [], scannedSites: [{ host: "a.example", lastScanAt: "2026-11-19T00:00:00Z" }], m365Checked: null, workspaceChecked: null, answers: [] };
const byId = (input: EvidenceInputs) => Object.fromEntries(insuranceAnswers(input).map((a) => [a.id, a]));

const pc = (name: string, items: Record<string, string>, over: Partial<CeDeviceRow> = {}): CeDeviceRow => ({ name, last_seen_at: "2026-11-26T08:00:00Z", token_expires_at: "2027-06-01T00:00:00Z", patch_status: "passes", posture: { items: Object.entries(items).map(([id, state]) => ({ id, state, detail: null })) }, last_match: { osEol: { state: "supported" } }, ...over });
const on = { antivirus: "ok", antivirus_current: "ok" };
const reports = (...rows: CeDeviceRow[]) => summariseCeDevices(rows, new Date("2026-11-27T00:00:00Z"));

describe("what devices add to the pack", () => {
  const yes = (questionKey: string) => ({ questionKey, answer: "yes" as const });

  it("shows a gap when a device contradicts a declared Yes, as a count and not a name", () => {
    const devices = reports(pc("ANNA-LAPTOP", { ...on, antivirus: "problem" }, { patch_status: "fails" }), pc("B", on));
    const input = { ...base, answers: [yes("malware.protection"), yes("updates.patch-window")], devices };
    const a = byId(input);
    expect(a.endpoint_protection).toEqual(expect.objectContaining({ source: "gap", answer: "No: not on every device", detail: ["Malware protection isn't running on 1 of your 2 devices (device agent)."] }));
    expect(a.patching).toMatchObject({ source: "gap", answer: "Partly: some devices are behind" });
    const ce = ceReadinessFromRows([], input.answers, null, devices);
    const html = renderEvidencePackHtml({ company: null, generatedAt: "2026-11-27T00:00:00Z", sites: [], ce, insurance: insuranceAnswers(input), fixFirst: [], devices: true });
    expect(html).toContain("(but malware protection isn&#39;t running on 1 of your 2 devices)");
    expect(html).toContain("reports from devices with our agent");
    expect(html).not.toContain("ANNA-LAPTOP");
  });

  it("evidences protection only on the devices it could check", () => {
    const a = byId({ ...base, devices: reports(pc("A", on), pc("B", {})) }).endpoint_protection;
    expect(a).toMatchObject({ source: "evidenced", answer: "Yes, on the 1 device we could check" });
    expect(a.detail.join(" ")).toContain("not known (1 device)");
    expect(byId({ ...base, devices: reports(pc("B", {})) }).endpoint_protection.source).toBe("not_evidenced");
    expect(byId({ ...base, answers: [yes("malware.protection")], devices: reports(pc("A", on)) }).endpoint_protection.source).toBe("declared");
  });

  it("keeps a late device in view beside other gaps, and when Threat Watch couldn't be read", () => {
    const devices = reports(pc("A", on, { patch_status: "fails" }));
    for (const over of [{ rows: [row("eol.unsupported")] }, { threats: "unread" as const }]) {
      const a = byId({ ...base, ...over, devices }).patching;
      expect(a.source).toBe("gap");
      expect(a.detail.join(" ")).toContain("more than 14 days late on 1 of your 1 device");
    }
  });
});

describe("insuranceAnswers", () => {
  it("evidences what a clean scan shows, and never claims what it can't see", () => {
    const a = byId(base);
    expect(a.email_spoofing.source).toBe("evidenced");
    expect(a.remote_access.source).toBe("evidenced");
    expect(a.encryption.source).toBe("evidenced");
    expect(a.patching.source).toBe("evidenced");
    expect(a.mfa_email.source).toBe("not_evidenced");
    expect(a.backups.source).toBe("not_evidenced");
    expect(a.breached_credentials).toBeUndefined();
  });

  it("with no scan at all, nothing is evidenced", () => {
    const a = byId({ ...base, scannedSites: [] });
    expect(Object.values(a).every((x) => x.source !== "evidenced")).toBe(true);
  });

  it("reports gaps from open findings, naming them", () => {
    const a = byId({
      ...base,
      rows: [row("dns.dmarc-missing"), row("network-exposure.open-port:3389"), row("eol.unsupported", { knownExploited: true, title: "PHP 7.4" }), row("tls.cert-expired"), row("hibp.domain-breach:Canva"), row("m365.mfaNotEnforcedAllUsers")],
      m365Checked: "2026-11-18T00:00:00Z",
    });
    expect(a.email_spoofing).toMatchObject({ source: "gap" });
    expect(a.remote_access.detail[0]).toContain("network-exposure.open-port:3389");
    expect(a.patching.answer).toBe("No: actively exploited vulnerabilities are unpatched");
    expect(a.patching.detail[0]).toBe("PHP 7.4 (a.example)");
    expect(a.encryption.source).toBe("gap");
    expect(a.breached_credentials.source).toBe("gap");
    expect(a.mfa_email.source).toBe("gap");
  });

  it("evidences MFA only from a checked tenant, otherwise uses the self-assessment", () => {
    expect(byId({ ...base, workspaceChecked: "2026-11-18T09:00:00Z" }).mfa_email).toMatchObject({ source: "evidenced", answer: "Yes" });
    expect(byId({ ...base, answers: [{ questionKey: "user-access.mfa", answer: "partial" }] }).mfa_email).toMatchObject({ source: "declared", answer: "Partly (self-declared)" });
    expect(byId({ ...base, answers: [{ questionKey: "malware.protection", answer: "yes" }] }).endpoint_protection).toMatchObject({ source: "declared", answer: "Yes (self-declared)" });
  });

  it("answers for both halves of the 14-day rule, and says when one isn't answered", () => {
    const say = (os: string | null, apps: string | null) =>
      byId({ ...base, answers: [...(os ? [{ questionKey: "updates.patch-window", answer: os as "yes" }] : []), ...(apps ? [{ questionKey: "updates.patch-window-apps", answer: apps as "yes" }] : [])] }).patching;
    expect(say("yes", "yes")).toMatchObject({ source: "declared", answer: "Yes (self-declared)" });
    expect(say("yes", "no").answer).toBe("No (self-declared)");
    expect(say("partial", "yes").answer).toBe("Partly (self-declared)");
    expect(say("yes", null)).toMatchObject({ answer: "Yes, for operating systems, routers and firewalls (self-declared)" });
    expect(say("yes", null).detail.join(" ")).toContain("doesn't say whether applications are too");
    expect(say(null, "yes").answer).toBe("Yes, for applications (self-declared)");
  });

  it("goes by the list of cloud services over a declared Yes to MFA", () => {
    const input = { ...base, answers: [{ questionKey: "user-access.mfa", answer: "yes" as const }], cloud: [{ name: "Xero", mfa: "admins" as const }] };
    expect(byId(input).mfa_email).toMatchObject({ source: "gap", answer: "No: not on every service", detail: ["MFA isn't on for everyone who uses the one cloud service listed (your list of cloud services)."] });
    expect(ceReadinessFromRows([], input.answers, null, null, input.cloud).automaticFails).toHaveLength(1);
  });

  it("never says yes to patching when the Threat Watch record couldn't be read", () => {
    const declared = [{ questionKey: "updates.patch-window", answer: "yes" as const }];
    const a = byId({ ...base, answers: declared, threats: "unread" }).patching;
    expect(a.source).toBe("not_evidenced");
    expect(a.detail[0]).toContain("couldn't read your Threat Watch record");
    const control = ceReadinessFromRows([], declared, "unread").controls.find((c) => c.control === "Security update management")!;
    expect(control.status).not.toBe("pass");
    expect(control.gaps.join(" ")).toContain("couldn't read your Threat Watch record");
  });

  it("an open port that isn't remote access isn't counted", () => {
    expect(byId({ ...base, rows: [row("network-exposure.open-port:8080")] }).remote_access.source).toBe("evidenced");
  });
});

describe("renderEvidencePackHtml", () => {
  it("escapes everything and labels each answer's source", () => {
    const html = renderEvidencePackHtml({
      company: "Acme <Ltd>",
      generatedAt: "2026-11-20T10:00:00Z",
      sites: base.scannedSites,
      ce: ceReadinessFromRows([row("dns.spf-missing")], [{ questionKey: "firewalls.host", answer: "yes" }]),
      insurance: insuranceAnswers({ ...base, rows: [row("dns.spf-missing", { title: "No SPF <record>" })] }),
      fixFirst: [],
    });
    expect(html).toContain("Acme &lt;Ltd&gt;");
    expect(html).toContain("No SPF &lt;record&gt; (a.example)");
    expect(html).not.toContain("<record>");
    expect(html).toContain("Gap found");
    expect(html).toContain("Your records");
    expect(html).toContain("not a certification");
    expect(html).toContain("Yes (self-declared)");
  });
});
