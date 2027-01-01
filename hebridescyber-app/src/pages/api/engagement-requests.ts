// /api/engagement-requests — a customer asks us to run an Exploit engagement.
//   GET  → { enabled, requests } the caller's own, each with our newest quote or null
//   GET  ?pdf=<quote id> → that quote as a PDF, unless we took it back
//   POST { action: "send", organisation, systems, goal, timing? }
//   POST { action: "cancel", requestId } while it is still open
//   POST { action: "accept_quote", quoteId, name } books the test. → { engagementId, notAdded: [host] }
//   POST { action: "decline_quote", quoteId, reason? } the request stays open
// Session only. Behind EXPLOIT_REQUESTS_ENABLED, off by default. A request can't
// start or authorise anything, and nor can accepting a quote: it makes a `booked`
// engagement, which still needs every later step.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { MAX_REQUESTS_A_DAY, MAX_SYSTEMS, listRequests, moveRequest, readSystems, requestsEnabled } from "@/lib/engagementRequests";
import { bookRequest } from "@/lib/engagementBooking";
import { notifyOwner, notifyTeam } from "@/lib/engagementNotify";
import { answerQuote, forCustomer, latestQuotes, ownQuote, renderQuoteHtml, reopenQuote, withdrawQuote } from "@/lib/engagementQuotes";
import { renderHtmlPdf } from "@/lib/htmlPdf";
import { recordNotice } from "@/lib/notices";
import { holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagement-requests";
const bodySchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("send"),
    organisation: z.string().trim().min(1).max(200),
    systems: z.array(z.string().trim().min(1).max(253)).min(1).max(MAX_SYSTEMS),
    goal: z.string().trim().min(1).max(2000),
    timing: z.string().trim().max(500).default(""),
  }),
  z.object({ action: z.literal("cancel"), requestId: z.string().uuid() }),
  z.object({ action: z.literal("accept_quote"), quoteId: z.string().uuid(), name: z.string().trim().min(1).max(200) }),
  z.object({ action: z.literal("decline_quote"), quoteId: z.string().uuid(), reason: z.string().trim().max(1000).default("") }),
]);
const ANSWERED = "That quote has run out, or has already been answered or replaced. Reload the page to see where it stands.";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "A test can only be asked for from a logged-in session, not with an API key." });
  const owner = caller.ownerId;
  const enabled = requestsEnabled();
  res.setHeader("Cache-Control", "private, no-store");
  // Nothing to read while it's off, so a deploy ahead of its migration still answers.
  if (!enabled) return req.method === "GET" ? res.status(200).json({ enabled, requests: [] }) : res.status(404).json({ error: "Requests aren't open yet." });

  const mine = await listRequests(supabaseAdmin, { owner });
  if (!mine.ok) return respondInternalError(res, ROUTE, mine.error, { publicMessage: "Could not load your requests" });
  if (req.method === "GET") {
    if (req.query.pdf !== undefined) {
      const id = z.string().uuid().safeParse(req.query.pdf);
      const quote = id.success ? await ownQuote(supabaseAdmin, owner, id.data) : { ok: true as const, data: null };
      if (!quote.ok) return respondInternalError(res, ROUTE, quote.error, { publicMessage: "Could not load the quote" });
      const request = mine.data.find((r) => r.id === quote.data?.request_id);
      if (!quote.data || !request) return res.status(404).json({ error: "Quote not found" });
      if (quote.data.status === "withdrawn") return res.status(410).json({ error: "We've taken this quote back." });
      try {
        const pdf = await renderHtmlPdf(renderQuoteHtml(forCustomer(quote.data), request.organisation));
        res.setHeader("Content-Type", "application/pdf");
        res.setHeader("Content-Disposition", 'attachment; filename="security-testing-quote.pdf"');
        return res.status(200).send(pdf);
      } catch (err) {
        return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not produce the PDF. Try again in a minute." });
      }
    }
    const quotes = await latestQuotes(supabaseAdmin, mine.data.map((r) => r.id));
    if (!quotes.ok) return respondInternalError(res, ROUTE, quotes.error, { publicMessage: "Could not load your quotes" });
    const shown = (id: string) => {
      const q = quotes.data.get(id);
      return q && q.status !== "withdrawn" ? forCustomer(q) : null;
    };
    return res.status(200).json({ enabled, requests: mine.data.map(({ owner: _owner, ...r }) => ({ ...r, quote: shown(r.id) })) });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (body.action === "cancel") {
    const moved = await moveRequest(supabaseAdmin, body.requestId, "open", { status: "cancelled", answered_at: new Date().toISOString() }, owner);
    if (!moved.ok) return respondInternalError(res, ROUTE, moved.error, { publicMessage: "Could not cancel it" });
    if (!moved.data) return res.status(409).json({ error: "That request has already been answered or cancelled." });
    await logAuditEvent(supabaseAdmin, { actorId: owner, ownerId: owner, action: "engagement_request.cancelled", resourceType: "engagement_request", resourceId: body.requestId, metadata: {} });
    // One left behind can't be accepted anyway: only an open request can be booked.
    const back = await withdrawQuote(supabaseAdmin, body.requestId);
    if (!back.ok) console.error("[engagement-requests] could not withdraw the quote:", back.error.message);
    return res.status(200).json({ ok: true });
  }

  const auditQuote = (id: string, action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: owner, ownerId: owner, action, resourceType: "engagement_quote", resourceId: id, metadata });
  if (body.action === "decline_quote") {
    if (holdsSecret(body.reason)) return res.status(400).json({ error: "That looks like it has a password, key or token in it. Take it out: we don't need one to answer you." });
    const no = await answerQuote(supabaseAdmin, { owner, id: body.quoteId, by: owner }, { status: "declined", decline_reason: body.reason });
    if (!no.ok) return respondInternalError(res, ROUTE, no.error, { publicMessage: "Could not save your answer" });
    if (!no.data) return res.status(409).json({ error: ANSWERED });
    await auditQuote(no.data.id, "engagement_quote.declined", {});
    await notifyTeam(no.data.reference, "A customer has turned down a quote");
    return res.status(200).json({ ok: true });
  }

  if (body.action === "accept_quote") {
    if (holdsSecret(body.name)) return res.status(400).json({ error: "Type your own name." });
    const yes = await answerQuote(supabaseAdmin, { owner, id: body.quoteId, by: owner }, { status: "accepted", accepted_name: body.name });
    if (!yes.ok) return respondInternalError(res, ROUTE, yes.error, { publicMessage: "Could not accept the quote" });
    if (!yes.data) return res.status(409).json({ error: ANSWERED });
    const quote = yes.data;
    const booked = await bookRequest(supabaseAdmin, { requestId: quote.request_id, owner, actorId: owner, createdBy: quote.sent_by, reference: quote.reference, scanProfile: quote.scan_profile, systems: quote.systems });
    if (booked.status !== "booked") {
      const undone = await reopenQuote(supabaseAdmin, quote.id);
      if (booked.status === "gone") return res.status(409).json({ error: "That request has already been answered or cancelled." });
      console.error("[engagement-requests] an accepted quote could not be booked:", booked.status === "error" ? booked.message : "the reference is in use");
      const clean = undone && booked.reopened;
      await notifyTeam(quote.reference, clean ? "A customer tried to accept a quote, and we couldn't book it" : "A customer accepted a quote, and we couldn't book it or undo it. Check it by hand");
      return res.status(500).json({ error: `We couldn't book it${clean ? ", so nothing has been agreed" : ""}. We've told our team, and they'll be in touch.` });
    }
    await auditQuote(quote.id, "engagement_quote.accepted", { engagement_id: booked.engagementId, price_pence: quote.price_pence, vat: quote.vat });
    await notifyTeam(quote.reference, "A customer has accepted a quote");
    await recordNotice(supabaseAdmin, { owner, kind: "engagement", title: "Your test is booked", path: "/dashboard/engagements" });
    await notifyOwner(supabaseAdmin, owner, "Your test is booked", "You've accepted our quote for a test. Nothing is tested yet: the next steps are on your testing page. If you didn't accept it, tell us straight away.", "/dashboard/engagements");
    return res.status(201).json({ engagementId: booked.engagementId, notAdded: booked.notAdded });
  }

  if (holdsSecret(body.organisation, body.goal, body.timing)) return res.status(400).json({ error: "That looks like it has a password, key or token in it. Take it out: we don't need one to answer you." });
  const read = readSystems(body.systems);
  if (!read.ok) return res.status(400).json({ error: read.error });
  const { systems } = read;
  const dayAgo = Date.now() - 86_400_000;
  if (mine.data.some((r) => r.status === "open")) return res.status(409).json({ error: "You already have a request waiting for our answer." });
  if (mine.data.filter((r) => Date.parse(r.created_at) > dayAgo).length >= MAX_REQUESTS_A_DAY) return res.status(429).json({ error: "That's enough requests for today. Try again tomorrow, or email us." });

  const { data, error } = await supabaseAdmin.from("engagement_requests").insert({ owner, status: "open", organisation: body.organisation, systems, goal: body.goal, timing: body.timing, answer: "", engagement_id: null }).select("id").single();
  if (error?.code === "23505") return res.status(409).json({ error: "You already have a request waiting for our answer." });
  if (error || !data) return respondInternalError(res, ROUTE, error, { publicMessage: "Could not send your request" });
  const { id } = data as { id: string };
  await logAuditEvent(supabaseAdmin, { actorId: owner, ownerId: owner, action: "engagement_request.sent", resourceType: "engagement_request", resourceId: id, metadata: { systems: systems.length } });
  await notifyTeam("request", "A customer has asked for a test");
  return res.status(201).json({ id });
}
