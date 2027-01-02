// Cyber Essentials self-assessment: the human half of readiness.
//
// cyberEssentialsReadiness.ts's assessCeReadiness(findings) derives per-control
// evidence from a scan — but a scan sees only what faces the internet. The CE
// certification is a self-assessment questionnaire that also asks about things
// no external scan can observe: host firewalls, device configuration, who has
// admin rights, endpoint anti-malware, patch cadence. CE_QUESTIONS catalogues
// exactly those questions (one framing per the /cyber-essentials marketing
// page's "what only you can answer" column), and combineReadiness() merges the
// customer's answers with the scan evidence into one per-control status.
//
// Pure throughout (model: scanCadence.ts's isScanDue, assessCeReadiness) — fed
// the scan report and the saved answers, returns the combined report. No I/O,
// so every branch is unit-testable without Supabase.
import { cloudGap, type CloudService } from "./ceCloudServices";
import { deviceConflict, type DeviceCeEvidence } from "./deviceAgent/ceEvidence";
import type { CeControl, CeControlAssessment, CeReadinessReport } from "./cyberEssentialsReadiness";

export const CE_CONTROLS: readonly CeControl[] = [
  "Firewalls and internet gateways",
  "Secure configuration",
  "User access control",
  "Malware protection",
  "Security update management",
];

/** An allowed answer. "na" = not applicable to this account (counts as satisfied). */
export type CeAnswerValue = "yes" | "no" | "partial" | "na";
export const CE_ANSWER_VALUES: readonly CeAnswerValue[] = ["yes", "no", "partial", "na"];

export type CeQuestion = {
  /** Stable key stored in ce_self_assessment.question_key — never renumber. */
  key: string;
  control: CeControl;
  /** The question as the customer reads it. */
  prompt: string;
  /** Short hint on what "yes" means, shown under the question. */
  help: string;
  /**
   * Fails the whole assessment by itself, whatever else is in place (question set
   * of April 2026). "Partly" isn't enough: these must hold in every case.
   */
  failsAlone?: true;
};

/** One saved answer, as stored in ce_self_assessment and sent by the API. */
export type CeAnswer = {
  questionKey: string;
  answer: CeAnswerValue;
  note?: string | null;
};

// The questions only the customer can answer, grouped by control. Keys are
// stable (`<control-slug>.<n>`); the prompts mirror the five controls' own
// requirements as the NCSC self-assessment frames them. Deliberately short —
// this is a readiness aid, not the official questionnaire.
export const CE_QUESTIONS: readonly CeQuestion[] = [
  {
    key: "firewalls.boundary",
    control: "Firewalls and internet gateways",
    prompt: "Is there a correctly configured firewall at the boundary of every network in scope (office and, for home workers, their router or a software firewall)?",
    help: "A boundary firewall or internet gateway controls traffic in and out of each network your in-scope devices connect through.",
  },
  {
    key: "firewalls.host",
    control: "Firewalls and internet gateways",
    prompt: "Is a host-based firewall enabled on every in-scope device (laptops, desktops, servers)?",
    help: "Devices used away from the office can't rely on the boundary firewall, so each needs its own enabled.",
  },
  {
    key: "firewalls.default-password",
    control: "Firewalls and internet gateways",
    prompt: "Has the default administrative password on every firewall and router been changed to a strong, unique one?",
    help: "Default device passwords are published and are among the first things an attacker tries.",
  },
  {
    key: "secure-config.default-accounts",
    control: "Secure configuration",
    prompt: "Have default and unnecessary user accounts been removed or disabled, and all default passwords changed, on every device and service?",
    help: "Unused accounts and shipped defaults are a common way in and must be removed or secured.",
  },
  {
    key: "secure-config.software-removed",
    control: "Secure configuration",
    prompt: "Has unused software, and have unnecessary services and auto-run/auto-play features, been removed or disabled from in-scope devices?",
    help: "Every extra service is more attack surface; CE requires devices to run only what they need.",
  },
  {
    key: "secure-config.device-lock",
    control: "Secure configuration",
    prompt: "Is a device-unlock credential (PIN, password or biometric) required on every device, with brute-force protection such as a lockout or wipe?",
    help: "A lost or stolen device must not give up its data to a few password guesses.",
  },
  {
    key: "user-access.unique-accounts",
    control: "User access control",
    prompt: "Does every user have their own named account, created only through an approved process, with shared accounts avoided?",
    help: "Accounts must be traceable to a person and provisioned deliberately, not shared.",
  },
  {
    key: "user-access.admin-separation",
    control: "User access control",
    prompt: "Are administrative privileges granted only to those who need them, used from separate admin accounts, and reviewed and removed when no longer required?",
    help: "Day-to-day work should not use an admin account, and leavers' access must be revoked promptly.",
  },
  {
    key: "user-access.mfa",
    control: "User access control",
    failsAlone: true,
    prompt: "Is multi-factor authentication (MFA) on for everyone who uses your cloud services, on every service that offers it?",
    help: "Every cloud service that holds or handles your data counts, and none can be left out of scope. It must be on even where it costs extra.",
  },
  {
    key: "user-access.mfa-admins",
    control: "User access control",
    failsAlone: true,
    prompt: "Is MFA on for every administrator of your cloud services, on every service that offers it?",
    help: "An administrator's account can change or remove everyone else's, so it is asked about separately.",
  },
  {
    key: "malware.protection",
    control: "Malware protection",
    prompt: "Is anti-malware software, or application allow-listing, active on every in-scope device?",
    help: "At least one malware-protection mechanism must be in place and kept up to date on each device.",
  },
  {
    key: "malware.updates",
    control: "Malware protection",
    prompt: "Is that malware protection kept up to date automatically (signatures or allow-lists), and set to scan files on access?",
    help: "Out-of-date protection catches nothing new; CE expects it to update and scan automatically.",
  },
  {
    key: "updates.supported",
    control: "Security update management",
    prompt: "Is all software on in-scope devices licensed, supported by its vendor, and removed once it is no longer supported?",
    help: "Unsupported software stops getting security fixes and must be removed or upgraded.",
  },
  {
    key: "updates.patch-window",
    control: "Security update management",
    failsAlone: true,
    prompt: "Are critical and high-risk security updates for operating systems, and for router and firewall firmware, always installed within 14 days of release?",
    help: "It has to be every time, on everything in scope. Turn on automatic updates wherever you can. Updates with no stated severity count too.",
  },
  {
    key: "updates.patch-window-apps",
    control: "Security update management",
    failsAlone: true,
    prompt: "Are critical and high-risk security updates for applications, and their extensions, always installed within 14 days of release?",
    help: "Browsers, office software, browser extensions and plug-ins are all included. Turn on automatic updates wherever you can.",
  },
];

export type CeAnswerStatus = "satisfied" | "gap" | "partial" | "unanswered";

export type CeQuestionResult = CeQuestion & {
  answer: CeAnswerValue | null;
  note: string | null;
  /** What a device reports that a "Yes" or "Not applicable" here can't stand beside. */
  conflict: string | null;
  /** What the list of cloud services shows to be off. It decides the question. */
  cloudGap: string | null;
  status: CeAnswerStatus;
};

export type CombinedControl = {
  control: CeControl;
  /** The scan-derived status for this control (null if the control wasn't assessed). */
  scanStatus: CeControlAssessment["status"] | null;
  /** The questionnaire answers for this control. */
  questions: CeQuestionResult[];
  /** Combined status: the worse of the scan evidence and the answers. */
  status: "pass" | "partial" | "fail" | "not-assessed";
  /** Scan gaps plus any unanswered/failed questions, as plain prose. */
  gaps: string[];
};

export type CombinedCeReport = {
  overall_status: "ready" | "partial" | "not-ready";
  /** 0–100: share of controls at "pass". */
  score: number;
  /** How many questions the customer has answered, out of the catalogue. */
  answered: number;
  total_questions: number;
  controls: CombinedControl[];
  recommendation: string;
  /** The questions that, as things stand, would fail the whole assessment by themselves. */
  automaticFails: string[];
};

function answerStatus(answer: CeAnswerValue | null): CeAnswerStatus {
  if (answer === null) return "unanswered";
  if (answer === "yes" || answer === "na") return "satisfied";
  if (answer === "partial") return "partial";
  return "gap"; // "no"
}

/** Severity rank among the states that carry information. */
const STATUS_RANK: Record<"pass" | "partial" | "fail", number> = { pass: 0, partial: 1, fail: 2 };

/**
 * The worse of two control states. "not-assessed" is neutral — no information,
 * so it defers to the other side (and only survives when both sides are it).
 */
function worse(a: CombinedControl["status"], b: CombinedControl["status"]): CombinedControl["status"] {
  if (a === "not-assessed") return b;
  if (b === "not-assessed") return a;
  return STATUS_RANK[a] >= STATUS_RANK[b] ? a : b;
}

/**
 * Merges scan-derived evidence (assessCeReadiness) with the customer's saved
 * answers into one per-control readiness view. Pure.
 *
 * Per control, the questionnaire contributes its own status: any "no" is a
 * fail, any "partial" or unanswered question is a partial, all satisfied is a
 * pass. The combined control status is the worse of that and the scan status,
 * so a clean scan can't paper over an admitted gap and vice versa.
 *
 * A device's report never answers a question. One that contradicts a "Yes" or
 * "Not applicable" makes that answer partial until it's fixed or changed.
 *
 * The list of cloud services is the customer's own word about each one, so what
 * it shows to be off is a gap whatever the matching answer says. `names: false`
 * keeps the services' names out of a report that leaves the account.
 */
export function combineReadiness(scanReport: CeReadinessReport | null, answers: CeAnswer[], devices: DeviceCeEvidence | null = null, cloud: readonly CloudService[] | null = null, { names = true }: { names?: boolean } = {}): CombinedCeReport {
  const byKey = new Map<string, CeAnswer>();
  for (const a of answers) {
    // Ignore answers whose key isn't in the catalogue (a renamed/removed question).
    if (CE_QUESTIONS.some((q) => q.key === a.questionKey)) byKey.set(a.questionKey, a);
  }

  const scanByControl = new Map<CeControl, CeControlAssessment>();
  for (const c of scanReport?.controls ?? []) scanByControl.set(c.control, c);

  const controls: CombinedControl[] = CE_CONTROLS.map((control) => {
    const questions: CeQuestionResult[] = CE_QUESTIONS.filter((q) => q.control === control).map((q) => {
      const saved = byKey.get(q.key);
      const answer = saved?.answer ?? null;
      const said = answerStatus(answer);
      const conflict = said === "satisfied" ? deviceConflict(devices, q.key) : null;
      const off = cloudGap(cloud, q.key, { names });
      const status = off || (q.failsAlone && said === "partial") ? "gap" : conflict ? "partial" : said;
      return { ...q, answer, note: saved?.note ?? null, conflict, cloudGap: off, status };
    });

    // Questionnaire status for this control.
    let questionnaireStatus: CombinedControl["status"];
    if (questions.some((q) => q.status === "gap")) questionnaireStatus = "fail";
    else if (questions.some((q) => q.status === "partial" || q.status === "unanswered")) questionnaireStatus = "partial";
    else questionnaireStatus = "pass";

    const scan = scanByControl.get(control);
    const scanStatus = scan?.status ?? null;
    // "not-assessed" from the scan is neutral — the questionnaire still speaks.
    const scanContribution: CombinedControl["status"] =
      scanStatus === "pass" ? "pass" : scanStatus === "fail" ? "fail" : scanStatus === "partial" ? "partial" : "not-assessed";

    const status = worse(questionnaireStatus, scanContribution);

    const gaps: string[] = [];
    for (const g of scan?.gaps ?? []) gaps.push(`Scan: ${g}`);
    for (const q of questions) {
      if (q.cloudGap) gaps.push(`${q.cloudGap}: ${q.prompt}`);
      else if (q.status === "gap" && q.answer === "partial") gaps.push(`Only partly in place: ${q.prompt}`);
      else if (q.status === "gap") gaps.push(`You answered "No": ${q.prompt}`);
      else if (q.conflict) gaps.push(`You answered "${q.answer === "na" ? "Not applicable" : "Yes"}", but ${q.conflict}: ${q.prompt}`);
      else if (q.status === "partial") gaps.push(`Partially in place: ${q.prompt}`);
      else if (q.status === "unanswered") gaps.push(`Not yet answered: ${q.prompt}`);
    }

    return { control, scanStatus, questions, status, gaps };
  });

  const passCount = controls.filter((c) => c.status === "pass").length;
  const failCount = controls.filter((c) => c.status === "fail").length;
  const score = Math.round((passCount / controls.length) * 100);
  const answered = CE_QUESTIONS.filter((q) => byKey.has(q.key)).length;

  const overall_status: CombinedCeReport["overall_status"] =
    failCount > 0 ? "not-ready" : passCount === controls.length ? "ready" : "partial";

  const automaticFails = controls.flatMap((c) => c.questions).filter((q) => q.failsAlone && q.status === "gap").map((q) => q.prompt);

  let recommendation: string;
  if (automaticFails.length) {
    const more = failCount > 1 ? " Then resolve the other gaps below." : "";
    recommendation = `${automaticFails.length} answer${automaticFails.length === 1 ? "" : "s"} would fail the whole assessment by ${automaticFails.length === 1 ? "itself" : "themselves"}, whatever else is in place. Put ${automaticFails.length === 1 ? "that" : "those"} right first.${more}`;
  } else if (overall_status === "ready") {
    recommendation =
      "Both your scan evidence and your self-assessment answers indicate readiness for Cyber Essentials. Confirm the answers reflect every in-scope device, then submit the formal self-assessment to your certification body.";
  } else if (overall_status === "not-ready") {
    recommendation = `${failCount} control${failCount === 1 ? "" : "s"} would likely fail certification. Resolve the gaps below — a "No" answer or a critical scan finding is a certification blocker.`;
  } else if (answered < CE_QUESTIONS.length) {
    recommendation = `Answer the remaining ${CE_QUESTIONS.length - answered} question${CE_QUESTIONS.length - answered === 1 ? "" : "s"} and close the gaps below to reach full readiness.`;
  } else {
    recommendation = `${CE_CONTROLS.length - passCount} control${CE_CONTROLS.length - passCount === 1 ? " needs" : "s need"} attention before you apply. Close the gaps below, then re-scan and re-check.`;
  }

  return { overall_status, score, answered, total_questions: CE_QUESTIONS.length, controls, recommendation, automaticFails };
}
