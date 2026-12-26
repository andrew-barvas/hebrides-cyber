// /api/engagements/<id>/letters — the testing letter a customer can show others
// (migration 112, src/lib/engagementLetters.ts).
//   GET  → { enabled, problem, letters }
//   GET  ?pdf=<letter id> → that letter as a PDF, unless it was withdrawn
//   POST { action: "issue", showSystems, showFindings } → owner only
//   POST { action: "withdraw", letterId } → owner or an admin; can't be undone
// A logged-in session only, and only once the report is published. New letters
// need EXPLOIT_LETTERS_ENABLED; reading and withdrawing old ones never does.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { MAX_LETTERS, buildLetter, issueLetter, letterProblem, letterUrl, lettersEnabled, loadLetters, renderLetterHtml, testedDates, withdrawLetter } from "@/lib/engagementLetters";
import { loadCoverage } from "@/lib/engagementProgress";
import { resolveCustomerReport } from "@/lib/engagementReportAccess";
import { renderHtmlPdf } from "@/lib/htmlPdf";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/letters";

const bodySchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("issue"), showSystems: z.boolean(), showFindings: z.boolean() }),
  z.object({ action: z.literal("withdraw"), letterId: z.string().uuid() }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveCustomerReport(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { report, engagement } = access;

  const letters = await loadLetters(supabaseAdmin, engagement.id);
  if (!letters.ok) return respondInternalError(res, ROUTE, letters.error, { publicMessage: "Could not load the letters" });

  if (req.method === "GET") {
    res.setHeader("Cache-Control", "private, no-store");
    if (req.query.pdf === undefined) {
      return res.status(200).json({ enabled: lettersEnabled(), problem: letterProblem(engagement), letters: letters.data.map((l) => ({ ...l, url: letterUrl(l.code) })) });
    }
    const letter = letters.data.find((l) => l.id === req.query.pdf);
    if (!letter) return res.status(404).json({ error: "Letter not found" });
    if (letter.withdrawn_at) return res.status(410).json({ error: "This letter was withdrawn." });
    try {
      const pdf = await renderHtmlPdf(renderLetterHtml(letter));
      res.setHeader("Content-Type", "application/pdf");
      res.setHeader("Content-Disposition", `attachment; filename="security-testing-letter-${letter.code.toLowerCase()}.pdf"`);
      return res.status(200).send(pdf);
    } catch (err) {
      return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not produce the PDF. Try again in a minute." });
    }
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  if (body.action === "withdraw") {
    const done = await withdrawLetter(supabaseAdmin, engagement.id, body.letterId, access.callerId);
    if (!done.ok) return respondInternalError(res, ROUTE, done.error, { publicMessage: "Could not withdraw the letter" });
    if (!done.data) return res.status(409).json({ error: "That letter is already withdrawn." });
    await logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: engagement.owner, action: "engagement_letter.withdrawn", resourceType: "engagement", resourceId: engagement.id, metadata: { letter_id: body.letterId } });
    return res.status(200).json({ ok: true });
  }

  if (!access.isOwner) return res.status(403).json({ error: "Only the customer can issue their letter." });
  if (!lettersEnabled()) return res.status(503).json({ error: "Testing letters aren't available yet." });
  const problem = letterProblem(engagement);
  if (problem) return res.status(409).json({ error: problem });
  if (letters.data.length >= MAX_LETTERS) return res.status(409).json({ error: `This engagement already has ${MAX_LETTERS} letters. Contact us if you need another.` });

  const [coverage, times, scope, items] = await Promise.all([
    loadCoverage(supabaseAdmin, engagement.id),
    supabaseAdmin.from("engagements").select("testing_started_at, testing_finished_at").eq("id", engagement.id).maybeSingle(),
    supabaseAdmin.from("engagement_scope_hosts").select("host").eq("engagement_id", engagement.id).eq("included", true).is("removed_at", null),
    supabaseAdmin.from("engagement_report_items").select("severity, outcome, retest_status, retested_at").eq("report_id", report.id).eq("included", true),
  ]);
  const failed = coverage.ok ? (times.error ?? scope.error ?? items.error) : coverage.error;
  if (failed || !coverage.ok || !times.data) return respondInternalError(res, ROUTE, failed ?? { message: "no engagement row" }, { publicMessage: "Could not prepare the letter" });

  const saved = await issueLetter(supabaseAdmin, {
    engagementId: engagement.id,
    owner: engagement.owner,
    callerId: access.callerId,
    details: buildLetter({
      engagement: { reference: engagement.reference, customer_name: engagement.customer_name! },
      tested: testedDates({ window_start: engagement.window_start!, window_end: engagement.window_end!, ...(times.data as { testing_started_at: string | null; testing_finished_at: string | null }) }),
      systems: ((scope.data ?? []) as Array<{ host: string }>).map((h) => h.host),
      coverage: coverage.data,
      items: (items.data ?? []) as Array<{ severity: string; outcome: string; retest_status: string; retested_at: string | null }>,
      showSystems: body.showSystems,
      showFindings: body.showFindings,
    }),
  });
  if (!saved.ok) return respondInternalError(res, ROUTE, saved.error, { publicMessage: "Could not issue the letter" });
  await logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: engagement.owner, action: "engagement_letter.issued", resourceType: "engagement", resourceId: engagement.id, metadata: { letter_id: saved.data.id, systems_shown: body.showSystems, findings_shown: body.showFindings } });
  return res.status(201).json({ letter: { ...saved.data, url: letterUrl(saved.data.code) } });
}
