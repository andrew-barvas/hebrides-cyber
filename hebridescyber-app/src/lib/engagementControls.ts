// The control references shown beside a confirmed finding in the engagement
// report. A scan's finding uses the scanner's own mapping (compliance.ts). One
// found by hand, or brought in from another tool, uses the test area it was filed
// under, through the table below. They point a reader to the part of a framework a
// finding belongs with: they aren't an assessment against it, and every place that
// shows them says so (RELATED_CONTROLS_NOTE).
import type { SupabaseClient } from "@supabase/supabase-js";
import type { CoverageAreaId } from "./engagementCoverage";
import { MAX_ENTRIES, type Loaded } from "./engagementProgress";
import { COMPLIANCE_FRAMEWORK_LABELS, getComplianceRefs, type ComplianceFramework, type ComplianceRef } from "./scanners/compliance";

export type ControlRef = { framework: ComplianceFramework; framework_name: string; control: string };

const ref = (framework: ComplianceFramework) => (control: string): ComplianceRef => ({ framework, control });
const [ce, owasp, cis, iso, pci] = [ref("cyber-essentials"), ref("owasp-top-10"), ref("cis-controls-v8"), ref("iso-27001"), ref("pci-dss")];

const CE_CONFIG = ce("Secure configuration");
const CE_ACCESS = ce("User access control");
const ACCESS = owasp("A01:2025 – Broken Access Control");
const CRYPTO = owasp("A04:2025 – Cryptographic Failures");
const INJECTION = owasp("A05:2025 – Injection");
const MISCONFIGURED = owasp("A02:2025 – Security Misconfiguration");
const SIGN_IN = owasp("A07:2025 – Authentication Failures");
const CIS_DATA = cis("CIS Control 3 – Data Protection");
const CIS_CONFIG = cis("CIS Control 4 – Secure Configuration of Enterprise Assets and Software");
const CIS_ACCOUNTS = cis("CIS Control 5 – Account Management");
const CIS_ACCESS = cis("CIS Control 6 – Access Control Management");
const CIS_LOGS = cis("CIS Control 8 – Audit Log Management");
const CIS_SOFTWARE = cis("CIS Control 16 – Application Software Security");
const ISO_ASSETS = iso("A.5.9 – Inventory of information and other associated assets");
const ISO_ACCESS = iso("A.5.15 – Access control");
const ISO_SIGN_IN = iso("A.8.5 – Secure authentication");
const ISO_CONFIG = iso("A.8.9 – Configuration management");
const ISO_CODING = iso("A.8.28 – Secure coding");
const ISO_LOGGING = iso("A.8.15 – Logging");
const ISO_CRYPTO = iso("A.8.24 – Use of cryptography");
const PCI_CONFIG = pci("Requirement 2 – Apply Secure Configurations to All System Components");
const PCI_SOFTWARE = pci("Requirement 6 – Develop and Maintain Secure Systems and Software");
const PCI_SIGN_IN = pci("Requirement 8 – Identify Users and Authenticate Access to System Components");

/**
 * Reviewed line by line: a control is listed only when any finding in that area
 * would belong with it. An area is broad, so this says less than the scanner's
 * mapping of a single check. Empty means no control we hold is an honest match.
 */
export const AREA_CONTROLS: Readonly<Record<CoverageAreaId, readonly ComplianceRef[]>> = {
  INFO: [CE_CONFIG, MISCONFIGURED, ISO_CONFIG],
  CONF: [CE_CONFIG, MISCONFIGURED, CIS_CONFIG, ISO_CONFIG, PCI_CONFIG],
  IDNT: [CE_ACCESS, SIGN_IN, CIS_ACCOUNTS, ISO_ACCESS],
  ATHN: [CE_ACCESS, SIGN_IN, CIS_ACCESS, ISO_SIGN_IN, PCI_SIGN_IN],
  ATHZ: [ACCESS, CIS_SOFTWARE, ISO_ACCESS],
  SESS: [SIGN_IN, CIS_SOFTWARE],
  INPV: [INJECTION, CIS_SOFTWARE, ISO_CODING, PCI_SOFTWARE],
  ERRH: [CE_CONFIG, MISCONFIGURED, ISO_CONFIG],
  CRYP: [CRYPTO, CIS_DATA, ISO_CRYPTO],
  BUSL: [CIS_SOFTWARE],
  CLNT: [CIS_SOFTWARE, PCI_SOFTWARE],
  APIT: [CIS_SOFTWARE],

  AOBJ: [ACCESS, CIS_SOFTWARE, ISO_ACCESS],
  AAUT: [SIGN_IN, CIS_SOFTWARE, ISO_SIGN_IN, PCI_SIGN_IN],
  APRP: [ACCESS, CIS_DATA, CIS_SOFTWARE],
  // Too much use, and a process abused by automating it: nothing we hold covers either.
  ARES: [],
  AFUN: [ACCESS, CIS_SOFTWARE, ISO_ACCESS],
  AFLO: [],
  ASSR: [CIS_SOFTWARE],
  ACFG: [CE_CONFIG, MISCONFIGURED, CIS_CONFIG, ISO_CONFIG, PCI_CONFIG],
  AINV: [ISO_ASSETS],
  AUPS: [CIS_SOFTWARE],

  CIAM: [CE_ACCESS, CIS_ACCOUNTS, CIS_ACCESS, ISO_ACCESS],
  CSTO: [CE_CONFIG, CIS_DATA],
  CNET: [ce("Firewalls and internet gateways"), cis("CIS Control 12 – Network Infrastructure Management"), iso("A.8.20 – Networks security")],
  CLOG: [CIS_LOGS, ISO_LOGGING],
  CMON: [CIS_LOGS, ISO_LOGGING],
  CCMP: [CE_CONFIG, CIS_CONFIG, ISO_CONFIG],
  CDAT: [CIS_DATA],
  CKEY: [CIS_DATA, ISO_ACCESS],
};

type Item = { check_id?: string | null; outcome?: string };
/** `manual:` and `import:` ids are ours (engagement-progress.ts); any other is the scanner's. */
const fromPerson = (i: Item) => /^(?:manual|import):/.test(i.check_id ?? "");

/** Empty unless it is confirmed, and when nothing fits. */
export function controlsFor(item: Item, area: string | null | undefined): ControlRef[] {
  if (item.outcome !== "confirmed") return [];
  const refs = fromPerson(item) ? ((AREA_CONTROLS as Record<string, readonly ComplianceRef[]>)[area ?? ""] ?? []) : getComplianceRefs(item.check_id ?? undefined);
  return refs.map((r) => ({ framework: r.framework, framework_name: COMPLIANCE_FRAMEWORK_LABELS[r.framework], control: r.control }));
}

/** Adds `control_refs` to a report's items. The area is on the finding, not on the report's copy of it. */
export async function withControls<T extends Item & { host: string }>(admin: SupabaseClient, engagementId: string, items: readonly T[]): Promise<Loaded<Array<T & { control_refs: ControlRef[] }>>> {
  const areas = new Map<string, string | null>();
  if (items.some((i) => i.outcome === "confirmed" && fromPerson(i))) {
    const { data, error } = await admin.from("engagement_findings").select("host, check_id, area").eq("engagement_id", engagementId).limit(MAX_ENTRIES);
    if (error) return { ok: false, error };
    for (const f of (data ?? []) as Array<{ host: string; check_id: string; area: string | null }>) areas.set(`${f.host} ${f.check_id}`, f.area);
  }
  return { ok: true, data: items.map((i) => ({ ...i, control_refs: controlsFor(i, areas.get(`${i.host} ${i.check_id}`)) })) };
}
