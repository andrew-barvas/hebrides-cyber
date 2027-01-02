// Which parts of a whole penetration test have really been tried on the live
// site, for the owner's practice test. The automatic rehearsal
// (tests/db/engagementRehearsal.db.test.ts) shows each part can work; this shows
// that it did.
//
// Only tests on an admin's own account count, so a customer's are never read. It
// reads records and changes nothing. A step seen means it happened, not that it
// went well, and nothing here says Exploit is ready.
import type { SupabaseClient } from "@supabase/supabase-js";
import { activeTestingEnabled } from "./activeTesting";
import type { LaunchCheck } from "./exploitReadiness";
import { graceDate } from "./paymentGrace";

/** The parts of a query used here. The client's own type is too deep to check when the table isn't fixed. */
type Query = {
  eq(column: string, value: string | boolean): Query;
  is(column: string, value: null): Query;
  not(column: string, operator: "is", value: null): Query;
  in(column: string, values: string[]): Query;
  order(column: string, options: { ascending: boolean }): Query;
  limit(count: number): PromiseLike<{ data: Array<Record<string, string>> | null; error: { message: string } | null }>;
};
type Step = {
  id: string;
  label: string;
  table: string;
  /** When it happened. */
  at: string;
  /** The column holding the test's id. */
  key?: "id" | "resource_id";
  where?: (q: Query) => Query;
  /** How to try it. */
  how: string;
  /** What only a person can look at afterwards. */
  look?: string;
};

const STEPS: readonly Step[] = [
  { id: "signed", label: "The contract and rules were signed", table: "engagements", key: "id", at: "roe_signed_at", where: (q) => q.not("contract_signed_at", "is", null), how: "Set up a test of a system you own, and record both signatures." },
  { id: "left_out", label: "A system was left out on purpose", table: "engagement_scope_hosts", at: "added_at", where: (q) => q.eq("included", false).is("removed_at", null).is("taken_out_at", null), how: "Add a second system as excluded.", look: "Check that the customer's page lists it as out of scope." },
  { id: "permission", label: "The customer gave permission for a system", table: "offensive_scan_authorizations", at: "authorized_at", how: "Sign for it on the customer's page." },
  { id: "approved", label: "Somebody approved the test before it began", table: "engagements", key: "id", at: "approved_at", how: "Move the test to Authorised. With two-person approval on, that takes a second admin." },
  { id: "started", label: "Testing started", table: "engagements", key: "id", at: "testing_started_at", how: "Move the test on once its window opens." },
  { id: "log", label: "The test log was shared", table: "engagement_activity", at: "shared_at", how: "Add what you ran to the test log, then share it." },
  { id: "password", label: "A test password was handed over, then erased", table: "engagement_secrets", at: "erased_at", where: (q) => q.eq("kind", "for_testing"), how: "Hand one over on the customer's page. It goes when the test ends. Use one made for this." },
  { id: "finding", label: "A finding was confirmed", table: "engagement_findings", at: "confirmed_at", how: "Write one up with evidence, then confirm it.", look: "Check that the customer's page shows it." },
  { id: "screenshot", label: "A screenshot was added", table: "engagement_screenshots", at: "created_at", how: "Add a real one to a finding (OT-131).", look: "Open it on the customer's page." },
  { id: "paused", label: "Testing was paused and started again", table: "audit_logs", key: "resource_id", at: "created_at", where: (q) => q.eq("action", "engagement.restarted"), how: "Pause from the customer's page while testing runs, then start again." },
  { id: "stopped", label: "The stop button was pressed part-way", table: "engagements", key: "id", at: "aborted_at", where: (q) => q.not("testing_started_at", "is", null), how: "A stopped test can't carry on, so use a second practice test for this." },
  { id: "emails", label: "The customer was told as it happened", table: "engagement_alerts", at: "created_at", how: "These go by themselves when testing starts, stops or is paused, and when a report is published.", look: "Check that the emails arrived." },
  { id: "report", label: "A report was published, and the customer said they had read it", table: "engagement_reports", at: "acknowledged_at", how: "Publish the report, then mark it as read on the customer's page.", look: "Open the PDF yourself." },
  { id: "retest", label: "A fix was tested again", table: "engagement_retests", at: "tested_at", where: (q) => q.eq("status", "done"), how: "Ask for a retest on the customer's page, then record the result." },
  { id: "letter", label: "A test letter was made", table: "engagement_letters", at: "issued_at", how: "Letters are off until the launch check says otherwise. Make one after the report.", look: "Check its code from a browser that isn't signed in." },
  { id: "deleted", label: "The evidence was deleted on its date", table: "engagements", key: "id", at: "evidence_deleted_at", how: "Set the shortest time under Handling, 30 days, and close the test. Then look again after that." },
];

export async function practiceTest(admin: SupabaseClient): Promise<LaunchCheck[]> {
  const unknown = (s: Step): LaunchCheck => ({ id: s.id, label: s.label, status: "unknown", detail: "Couldn't check just now." });
  const fail = (what: string, message: string) => console.error(`[practice-test] could not read ${what}:`, message);
  // No record is kept here of a tool being stopped, so this is never ticked.
  const tools: LaunchCheck = {
    id: "tool_stop",
    label: "One of our own tools was stopped while it ran",
    status: "info",
    detail: activeTestingEnabled() ? "This page can't see it. Start one against your own system, press stop, and time it yourself." : "Can't be tried while active testing is off, which it is on purpose. So far only the automatic tests have shown it.",
  };

  const admins = await admin.from("users").select("id").eq("is_admin", true);
  const tests = admins.error ? admins : await admin.from("engagements").select("id, reference").in("owner", (admins.data ?? []).map((u) => u.id as string));
  if (tests.error) {
    fail("the practice tests", tests.error.message);
    return [...STEPS.map(unknown), tools];
  }
  const named = new Map(((tests.data ?? []) as Array<{ id: string; reference?: string }>).map((t) => [t.id, t.reference ?? "a test"]));
  const ids = [...named.keys()];

  const seen = async (s: Step): Promise<LaunchCheck> => {
    const key = s.key ?? "engagement_id";
    const notYet: LaunchCheck = { id: s.id, label: s.label, status: "todo", detail: `Not seen yet. ${s.how}` };
    if (ids.length === 0) return notYet;
    const all = admin.from(s.table).select(`${key}, ${s.at}`) as unknown as Query;
    const { data, error } = await (s.where?.(all) ?? all).in(key, ids).not(s.at, "is", null).order(s.at, { ascending: false }).limit(1);
    if (error) {
      fail(s.id, error.message);
      return unknown(s);
    }
    const last = data?.[0];
    return last ? { id: s.id, label: s.label, status: "done", detail: `Last on ${graceDate(last[s.at])}, in ${named.get(last[key])}.${s.look ? ` ${s.look}` : ""}` } : notYet;
  };
  return [...(await Promise.all(STEPS.map(seen))), tools];
}
