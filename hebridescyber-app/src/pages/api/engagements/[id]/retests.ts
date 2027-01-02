// /api/engagements/<id>/retests — asking for fixed findings to be checked again
// (migration 112).
//   GET  → { terms, retests, items, until, work_read }: what is left, every retest
//          so far, the findings that can be chosen, and the end date being agreed
//          to. Each finding says whether the work list has it marked as fixed, and
//          whether a scan has seen it since a retest passed. `work_read` is false
//          when that couldn't be read
//   POST { action: "request", itemIds, name, role, agree: true, note? }
//   POST { action: "cancel", retestId } while it is still waiting
// The engagement's owner only, session only (an admin can read). Asking is also
// permission to test those systems again for 30 days, so the exact words are
// built here, never taken from the browser, and stored with who agreed to them.
// Records only: nothing here starts a test.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { notifyTeam } from "@/lib/engagementNotify";
import { resolveCustomerReport } from "@/lib/engagementReportAccess";
import { canRetestItem, retestPermission, retestTerms, retestUntil } from "@/lib/engagementRetestRules";
import { closeRetest, loadRetests, requestRetest, unprovedHosts } from "@/lib/engagementRetests";
import { loadEngagement } from "@/lib/engagements";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";
import { currentTestState, loadTestFindings } from "@/lib/workList";

const ROUTE = "engagements/[id]/retests";
const LOAD_FAILED = { publicMessage: "Could not load the retests" };

const bodySchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("request"),
    itemIds: z.array(z.string().uuid()).min(1).max(200),
    name: z.string().trim().min(1).max(200),
    role: z.string().trim().min(1).max(200),
    agree: z.literal(true),
    note: z.string().trim().max(2000).default(""),
  }),
  z.object({ action: z.literal("cancel"), retestId: z.string().uuid() }),
]);

type Item = { id: string; host: string; severity: string; title: string; outcome: string; retest_status: string };
type Standing = { markedFixed: boolean; returned: boolean };

/** Where the work list has each finding in this report, or null when that couldn't be read. */
async function standings(engagement: { id: string; owner: string }): Promise<Map<string, Standing> | null> {
  try {
    const found = await loadTestFindings(supabaseAdmin, engagement.owner);
    return new Map(found.filter((f) => f.engagementId === engagement.id).map((f) => [f.id, { markedFixed: currentTestState(f, false).state === "fixed_unchecked", returned: f.returned !== null }]));
  } catch (err) {
    console.error(`[${ROUTE}] the work list could not be read:`, (err as Error).message);
    return null;
  }
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveCustomerReport(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { report, engagement } = access;

  const [retests, terms, items, scope, work] = await Promise.all([
    loadRetests(supabaseAdmin, engagement.id),
    supabaseAdmin.from("engagements").select("retests_included, retest_days").eq("id", engagement.id).maybeSingle(),
    supabaseAdmin.from("engagement_report_items").select("id, host, severity, title, outcome, retest_status").eq("report_id", report.id).eq("included", true).order("priority", { ascending: true }),
    supabaseAdmin.from("engagement_scope_hosts").select("host").eq("engagement_id", engagement.id).eq("included", true).is("removed_at", null),
    standings(engagement),
  ]);
  if (!retests.ok) return respondInternalError(res, ROUTE, retests.error, LOAD_FAILED);
  const failed = terms.error ?? items.error ?? scope.error;
  if (failed || !terms.data) return respondInternalError(res, ROUTE, failed ?? { message: "no engagement row" }, LOAD_FAILED);

  const now = new Date();
  const { retests_included, retest_days } = terms.data as { retests_included: number; retest_days: number };
  const allowed = retestTerms({ state: engagement.state, included: retests_included, days: retest_days, publishedAt: report.published_at, statuses: retests.data.map((r) => r.status), now });
  // Only systems still in the engagement's scope: a retest can't widen it.
  const inScope = new Set(((scope.data ?? []) as Array<{ host: string }>).map((h) => h.host));
  const choices = ((items.data ?? []) as Item[]).filter((i) => canRetestItem(i, work?.get(i.id)?.returned) && inScope.has(i.host));

  if (req.method === "GET") {
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ terms: allowed, retests: retests.data, items: choices.map(({ id, host, severity, title }) => ({ id, host, severity, title, marked_fixed: work?.get(id)?.markedFixed ?? false, returned: work?.get(id)?.returned ?? false })), work_read: work !== null, until: retestUntil(now).toISOString() });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (!access.isOwner) return res.status(403).json({ error: "Only the customer can ask for a retest or cancel one." });

  if (body.action === "cancel") {
    const closed = await closeRetest(supabaseAdmin, engagement.id, body.retestId, "cancelled", access.callerId);
    if (!closed.ok) return respondInternalError(res, ROUTE, closed.error, { publicMessage: "Could not cancel the retest" });
    if (!closed.data) return res.status(409).json({ error: "That retest isn't waiting any more. Reload to see where it is." });
    await logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: engagement.owner, action: "engagement_retest.cancelled", resourceType: "engagement", resourceId: engagement.id, metadata: { retest_id: body.retestId } });
    await notifyTeam(engagement.reference, "The customer cancelled a retest. Don't test again");
    return res.status(200).json({ ok: true });
  }

  if (holdsSecret(body.note)) return res.status(400).json({ error: HOLDS_SECRET });
  if (allowed.problem) return res.status(409).json({ error: allowed.problem });
  const chosen = choices.filter((i) => body.itemIds.includes(i.id));
  // One that came back can only be told apart from one still fixed by reading the work list.
  const mayBeBack = (i: Item) => body.itemIds.includes(i.id) && i.retest_status === "fixed" && canRetestItem(i, true) && inScope.has(i.host);
  if (work === null && ((items.data ?? []) as Item[]).some(mayBeBack)) return res.status(503).json({ error: "We couldn't check which findings can be tested again. Nothing was sent. Try again in a minute." });
  if (chosen.length !== new Set(body.itemIds).size) return res.status(400).json({ error: "One of those findings can't be tested again. Reload and choose from the list." });

  const until = retestUntil(now);
  const hosts = [...new Set(chosen.map((i) => i.host))].sort();
  // Proof runs out, and a domain can change hands, so it is checked again here.
  const unproved = await unprovedHosts(supabaseAdmin, engagement.owner, hosts);
  if (unproved.length > 0) return res.status(409).json({ error: `Prove you still control ${unproved.join(", ")} first. You can do that on the Assets page.` });
  const permission = retestPermission(hosts, until);
  // The stored words must be the whole of what was agreed, never a cut-off list.
  if (permission.length > 2000) return res.status(400).json({ error: "That covers too many systems for one request. Choose findings on fewer systems." });
  const saved = await requestRetest(supabaseAdmin, {
    engagementId: engagement.id,
    owner: engagement.owner,
    callerId: access.callerId,
    itemIds: chosen.map((i) => i.id),
    note: body.note,
    name: body.name,
    role: body.role,
    permission,
    until: until.toISOString(),
    now: now.toISOString(),
  });
  if (!saved.ok) {
    if ("conflict" in saved) return res.status(409).json({ error: "A retest is already waiting. You can ask for another once it is done." });
    return respondInternalError(res, ROUTE, saved.error, { publicMessage: "Could not record your request" });
  }
  // A stop that landed since the check above cancelled only what it could see.
  const still = await loadEngagement(supabaseAdmin, engagement.id);
  if (still.status !== "ok" || still.data.state === "aborted") {
    await closeRetest(supabaseAdmin, engagement.id, saved.data, "cancelled", access.callerId);
    return res.status(409).json({ error: "This engagement was stopped, so testing again needs a new engagement." });
  }
  await logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: engagement.owner, action: "engagement_retest.requested", resourceType: "engagement", resourceId: engagement.id, metadata: { retest_id: saved.data, findings: chosen.length, authorised_until: until.toISOString() } });
  await notifyTeam(engagement.reference, `The customer asked for ${chosen.length} finding${chosen.length === 1 ? "" : "s"} to be tested again`);
  return res.status(201).json({ id: saved.data });
}
