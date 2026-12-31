// The testing letter (migration 112): one page a customer can show an insurer
// or a client to prove a test took place, with a code anyone can check at
// /verify/<code>.
//
// It says what was tested, when and how it ended. It never says a system is
// secure, and it says when something has been left out. The wording needs a
// solicitor's sign-off, so letters can't be issued until the owner sets
// EXPLOIT_LETTERS_ENABLED=true; letters already issued can always be checked.
import { randomBytes } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { COVERAGE_AREAS } from "./engagementCoverage";
import { escapeHtml, REPORT_MUTED, REPORT_TEXT } from "./executiveReport";
import type { Loaded } from "./engagementProgress";
import type { EngagementState } from "./exploitability/types";
import { SEVERITIES } from "./findingsView";

export const MAX_LETTERS = 20;
/** After this long the check page points out the letter's age. */
export const LETTER_OLD_DAYS = 365;
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export type LetterCount = { severity: string; found: number; fixed: number };
export type LetterDetails = {
  customer: string;
  reference: string;
  tested_from: string;
  tested_to: string;
  /** Null when the customer chose to leave the names out. */
  systems: string[] | null;
  system_count: number;
  areas_tested: string[];
  areas_not_applicable: string[];
  /** Confirmed findings. Null when the customer chose to leave them out. */
  findings: LetterCount[] | null;
  /** Possible findings the test didn't confirm; null with `findings`. */
  unconfirmed: number | null;
  last_retest_at: string | null;
};
export type Letter = { id: string; code: string; details: LetterDetails; issued_at: string; withdrawn_at: string | null };

export const lettersEnabled = (env: Record<string, string | undefined> = process.env): boolean => env.EXPLOIT_LETTERS_ENABLED === "true";

/** 100 random bits in four groups that are easy to read out: no I, L, O or U. */
export function newLetterCode(bytes: Uint8Array = randomBytes(20)): string {
  return [...bytes].map((b) => ALPHABET[b % 32]).join("").replace(/(.{5})(?=.)/g, "$1-");
}

/** The stored form of a code as typed, or null when it can't be one. */
export function readLetterCode(typed: string): string | null {
  const plain = typed.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  return new RegExp(`^[${ALPHABET}]{20}$`).test(plain) ? plain.replace(/(.{5})(?=.)/g, "$1-") : null;
}

export function letterUrl(code: string, siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk"): string {
  return `${siteUrl.replace(/\/$/, "")}/verify/${code}`;
}

/** Why a letter can't be issued for this engagement, or null when it can. */
export function letterProblem(e: { state: EngagementState; customer_name: string | null; window_start: string | null; window_end: string | null }): string | null {
  if (e.state === "aborted") return "Testing was stopped before it finished, so there is no letter for this engagement.";
  if (e.state !== "reported" && e.state !== "closed") return "A letter can be issued once testing has finished.";
  if (!e.customer_name?.trim() || !e.window_start || !e.window_end) return "The engagement needs your company's name and its testing dates first. Contact us to add them.";
  return null;
}

/** The days testing could have taken place: inside the agreed window, and never after it really finished. */
export function testedDates(e: { window_start: string; window_end: string; testing_started_at: string | null; testing_finished_at: string | null }, now = new Date()): { from: string; to: string } {
  const time = (iso: string) => Date.parse(iso);
  const finished = e.testing_finished_at ?? now.toISOString();
  const to = time(finished) < time(e.window_end) ? finished : e.window_end;
  const started = e.testing_started_at && time(e.testing_started_at) > time(e.window_start) ? e.testing_started_at : e.window_start;
  return { from: time(started) < time(to) ? started : to, to };
}

/** Pure. The facts a letter states, from the published report. */
export function buildLetter(input: {
  engagement: { reference: string; customer_name: string };
  tested: { from: string; to: string };
  systems: string[];
  coverage: Array<{ area: string; status: string }>;
  items: Array<{ severity: string; outcome: string; retest_status: string; retested_at: string | null }>;
  showSystems: boolean;
  showFindings: boolean;
}): LetterDetails {
  const { engagement, items } = input;
  const areas = (status: string) => COVERAGE_AREAS.filter((a) => input.coverage.some((c) => c.area === a.id && c.status === status)).map((a) => a.name);
  const confirmed = items.filter((i) => i.outcome === "confirmed");
  // A retest that couldn't look at anything isn't one to put a date to.
  const retests = items.filter((i) => i.retest_status !== "could_not_retest").map((i) => i.retested_at).filter((t): t is string => t !== null).sort((a, b) => Date.parse(a) - Date.parse(b));
  return {
    customer: engagement.customer_name.trim(),
    reference: engagement.reference,
    tested_from: input.tested.from,
    tested_to: input.tested.to,
    systems: input.showSystems ? [...input.systems].sort() : null,
    system_count: input.systems.length,
    areas_tested: areas("done"),
    areas_not_applicable: areas("not_applicable"),
    findings: input.showFindings
      ? SEVERITIES.map((severity) => {
          const of = confirmed.filter((i) => i.severity === severity);
          return { severity, found: of.length, fixed: of.filter((i) => i.retest_status === "fixed").length };
        }).filter((c) => c.found > 0)
      : null,
    unconfirmed: input.showFindings ? items.filter((i) => i.outcome === "not_confirmed" || i.outcome === "not_tested").length : null,
    last_retest_at: input.showFindings ? (retests.at(-1) ?? null) : null,
  };
}

const COLUMNS = "id, code, details, issued_at, withdrawn_at";

export async function loadLetters(admin: SupabaseClient, engagementId: string): Promise<Loaded<Letter[]>> {
  const { data, error } = await admin.from("engagement_letters").select(COLUMNS).eq("engagement_id", engagementId).order("issued_at", { ascending: false });
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as Letter[] };
}

export async function issueLetter(admin: SupabaseClient, row: { engagementId: string; owner: string; callerId: string; details: LetterDetails }): Promise<Loaded<Letter>> {
  const { data, error } = await admin
    .from("engagement_letters")
    .insert({ engagement_id: row.engagementId, owner: row.owner, issued_by: row.callerId, code: newLetterCode(), details: row.details, issued_at: new Date().toISOString(), withdrawn_at: null })
    .select(COLUMNS)
    .single();
  return error ? { ok: false, error } : { ok: true, data: data as Letter };
}

/** False when there is no such letter on this engagement, or it is already withdrawn. */
export async function withdrawLetter(admin: SupabaseClient, engagementId: string, letterId: string, by: string): Promise<Loaded<boolean>> {
  const { data, error } = await admin
    .from("engagement_letters")
    .update({ withdrawn_at: new Date().toISOString(), withdrawn_by: by })
    .eq("id", letterId)
    .eq("engagement_id", engagementId)
    .is("withdrawn_at", null)
    .select("id")
    .maybeSingle();
  return error ? { ok: false, error } : { ok: true, data: Boolean(data) };
}

export type LetterCheck =
  | { status: "unknown" }
  | { status: "withdrawn"; withdrawnAt: string }
  | { status: "issued"; code: string; issuedAt: string; details: LetterDetails; old: boolean; newerIssuedAt: string | null };

/** What the public check page may show. A withdrawn letter gives only the date it was withdrawn. */
export async function checkLetter(admin: SupabaseClient, typed: string, now = new Date()): Promise<Loaded<LetterCheck>> {
  const code = readLetterCode(typed);
  if (!code) return { ok: true, data: { status: "unknown" } };
  const { data, error } = await admin.from("engagement_letters").select("engagement_id, code, details, issued_at, withdrawn_at").eq("code", code).maybeSingle();
  if (error) return { ok: false, error };
  if (!data) return { ok: true, data: { status: "unknown" } };
  const letter = data as Letter & { engagement_id: string };
  if (letter.withdrawn_at) return { ok: true, data: { status: "withdrawn", withdrawnAt: letter.withdrawn_at } };
  const newer = await admin.from("engagement_letters").select("issued_at").eq("engagement_id", letter.engagement_id).is("withdrawn_at", null).gt("issued_at", letter.issued_at).order("issued_at", { ascending: false }).limit(1);
  if (newer.error) return { ok: false, error: newer.error };
  return {
    ok: true,
    data: {
      status: "issued",
      code: letter.code,
      issuedAt: letter.issued_at,
      details: letter.details,
      old: now.getTime() - Date.parse(letter.details.tested_to) > LETTER_OLD_DAYS * 86_400_000,
      newerIssuedAt: ((newer.data ?? []) as Array<{ issued_at: string }>)[0]?.issued_at ?? null,
    },
  };
}

/** Said on the letter and on the check page, so neither can be read as more than it is. */
export const LETTER_LIMITS =
  "This isn't a certificate or an audit, and it doesn't say that the systems are secure. It describes what was tested and what was found on those dates only. Systems change, and no test finds every problem.";

const longDay = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** The letter's statements, in order. The PDF and the check page print the same ones. */
export function letterStatements(d: LetterDetails): Array<{ label: string; text: string }> {
  const systems = `${d.system_count} system${d.system_count === 1 ? "" : "s"}`;
  const counts = (d.findings ?? []).map((c) => `${c.found} ${c.severity} (${c.fixed} since shown to be fixed)`).join(", ");
  const others = d.unconfirmed ? ` ${d.unconfirmed} other possible problem${d.unconfirmed === 1 ? " was" : "s were"} reported but not confirmed.` : "";
  return [
    { label: "Tested for", text: d.customer },
    { label: "Dates", text: `${longDay(d.tested_from)} to ${longDay(d.tested_to)}` },
    { label: "Reference", text: d.reference },
    { label: "Systems", text: d.systems ? d.systems.join(", ") : `${systems}. The customer chose not to name ${d.system_count === 1 ? "it" : "them"} here.` },
    { label: "Areas tested", text: d.areas_tested.join(", ") || "None" },
    ...(d.areas_not_applicable.length ? [{ label: "Areas that didn't apply", text: d.areas_not_applicable.join(", ") }] : []),
    {
      label: "Confirmed problems",
      text: d.findings === null ? "The customer chose not to include the results here. This letter doesn't say how many problems were found." : `${counts || "None"}.${others}`,
    },
    ...(d.last_retest_at ? [{ label: "Last tested again", text: longDay(d.last_retest_at) }] : []),
  ];
}

export function renderLetterHtml(letter: Pick<Letter, "code" | "details" | "issued_at">): string {
  const e = escapeHtml;
  const url = letterUrl(letter.code);
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>Security testing letter ${e(letter.details.reference)}</title>
<style>
  body { font-family: Arial, Helvetica, sans-serif; color: ${REPORT_TEXT}; font-size: 12px; line-height: 1.5; }
  h1 { font-size: 22px; margin: 0 0 12px; color: #0b3d5b; }
  .brand { font-size: 12px; font-weight: bold; color: ${REPORT_MUTED}; margin-bottom: 6px; }
  .muted { color: ${REPORT_MUTED}; }
  table { width: 100%; margin: 14px 0; } th, td { text-align: left; padding: 6px; border-bottom: 1px solid #e4e9ee; vertical-align: top; }
  th { width: 150px; color: ${REPORT_MUTED}; }
  .check { border: 1px solid #0b3d5b; padding: 10px; margin-top: 16px; }
</style></head>
<body>
  <div class="brand">Hebrides Cyber</div>
  <h1>Security testing letter</h1>
  <p class="muted">Issued ${e(longDay(letter.issued_at))}</p>
  <p>Hebrides Cyber carried out authorised security testing for ${e(letter.details.customer)}, under rules of engagement they signed, and gave them a full report.</p>
  <table><tbody>${letterStatements(letter.details)
    .map((s) => `<tr><th>${e(s.label)}</th><td>${e(s.text)}</td></tr>`)
    .join("")}</tbody></table>
  <p><b>What this letter doesn't say.</b> ${e(LETTER_LIMITS)}</p>
  <div class="check"><b>Check this letter is genuine:</b> <a href="${e(url)}">${e(url)}</a><br />If the page doesn't show the same details, or says the letter was withdrawn, don't rely on it.</div>
</body></html>`;
}
