// /api/admin/engagement-requests — customers' requests for an Exploit engagement.
//   GET  → { requests, accepted } open ones, oldest first, with the account's email and
//          newest quote, and the quotes accepted in the last 90 days
//   POST { requestId, action: "book", reference, scanProfile }
//        makes a `booked` engagement and adds the systems whose domain the customer
//        has already proved. → { engagementId, notAdded: [host] }
//   POST { requestId, action: "decline", reason } the customer sees the reason
//   POST { requestId, action: "quote", reference, scanProfile, systems, includes, days,
//          pricePence, vat, validUntil } the customer can accept it, which books the test
//   POST { requestId, action: "withdraw_quote" } before they answer
// Admins only. Booking starts nothing: every later step has its own checks.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { notifyOwner } from "@/lib/engagementNotify";
import { bookRequest } from "@/lib/engagementBooking";
import { VAT_KINDS, validUntilProblem } from "@/lib/engagementQuoteRules";
import { acceptedQuotes, latestQuotes, sendQuote, withdrawQuote } from "@/lib/engagementQuotes";
import { MAX_SYSTEMS, listRequests, moveRequest, openRequest, readSystems, requestsEnabled } from "@/lib/engagementRequests";
import { customerEmails } from "@/lib/lookoutCustomer";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";
import { recordNotice } from "@/lib/notices";

const requestId = z.string().uuid();
const reference = z.string().trim().min(1).max(200);
const scanProfile = z.enum(["safe", "exposure", "offensive"]).default("exposure");
const bodySchema = z.discriminatedUnion("action", [
  z.object({ requestId, action: z.literal("book"), reference, scanProfile }),
  z.object({ requestId, action: z.literal("decline"), reason: z.string().trim().min(1).max(1000) }),
  z.object({
    requestId,
    action: z.literal("quote"),
    reference,
    scanProfile,
    systems: z.array(z.string().trim().min(1).max(253)).min(1).max(MAX_SYSTEMS),
    includes: z.string().trim().min(1).max(2000),
    days: z.number().min(0.5).max(100).multipleOf(0.5),
    pricePence: z.number().int().min(100).max(100_000_000),
    vat: z.enum(VAT_KINDS),
    validUntil: z.string(),
  }),
  z.object({ requestId, action: z.literal("withdraw_quote") }),
]);
const GONE = "That request has already been answered or cancelled. Reload the list.";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  res.setHeader("Cache-Control", "private, no-store");

  if (req.method === "GET") {
    const open = await listRequests(supabaseAdmin, { status: "open" });
    if (!open.ok) return res.status(500).json({ error: open.error.message });
    const [quotes, accepted] = await Promise.all([latestQuotes(supabaseAdmin, open.data.map((r) => r.id)), acceptedQuotes(supabaseAdmin, new Date(Date.now() - 90 * 86_400_000).toISOString())]);
    if (!quotes.ok) return res.status(500).json({ error: quotes.error.message });
    if (!accepted.ok) return res.status(500).json({ error: accepted.error.message });
    const emails = await customerEmails(supabaseAdmin, [...new Set([...open.data, ...accepted.data].map((r) => r.owner))]);
    const withEmail = <T extends { owner: string }>(r: T) => ({ ...r, owner_email: emails.get(r.owner) ?? null });
    return res.status(200).json({ requests: open.data.map((r) => ({ ...withEmail(r), quote: quotes.data.get(r.id) ?? null })), accepted: accepted.data.map(withEmail) });
  }
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const now = new Date().toISOString();
  const answered = { answered_at: now, answered_by: adminId };
  const audit = (ownerId: string, action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId, action, resourceType: "engagement_request", resourceId: body.requestId, metadata });

  // One left behind can't be accepted anyway: only an open request can be booked.
  const takeBack = async () => {
    const back = await withdrawQuote(supabaseAdmin, body.requestId);
    if (!back.ok) console.error("[engagement-requests] could not withdraw the quote:", back.error.message);
  };

  if (body.action === "decline") {
    if (holdsSecret(body.reason)) return res.status(400).json({ error: HOLDS_SECRET });
    const moved = await moveRequest(supabaseAdmin, body.requestId, "open", { ...answered, status: "declined", answer: body.reason });
    if (!moved.ok) return res.status(500).json({ error: moved.error.message });
    if (!moved.data) return res.status(409).json({ error: GONE });
    await audit(moved.data.owner, "engagement_request.declined", {});
    await takeBack();
    await recordNotice(supabaseAdmin, { owner: moved.data.owner, kind: "engagement", title: "We've answered your request for a test", path: "/dashboard/engagements" });
    await notifyOwner(supabaseAdmin, moved.data.owner, "Your testing request", "We've answered your request for a test. Our answer is on your testing page.", "/dashboard/engagements");
    return res.status(200).json({ ok: true });
  }

  if (body.action === "quote") {
    if (!requestsEnabled()) return res.status(409).json({ error: "Requests for a test are switched off, so the customer couldn't see a quote." });
    if (holdsSecret(body.includes)) return res.status(400).json({ error: HOLDS_SECRET });
    const day = validUntilProblem(body.validUntil);
    if (day) return res.status(400).json({ error: day });
    const read = readSystems(body.systems);
    if (!read.ok) return res.status(400).json({ error: read.error });
    const request = await openRequest(supabaseAdmin, body.requestId);
    if (!request.ok) return res.status(500).json({ error: request.error.message });
    if (!request.data) return res.status(409).json({ error: GONE });
    const { owner } = request.data;
    // Found now, not when the customer accepts.
    const used = await supabaseAdmin.from("engagements").select("id").eq("owner", owner).eq("reference", body.reference).limit(1);
    if (used.error) return res.status(500).json({ error: used.error.message });
    if (used.data?.length) return res.status(409).json({ error: "This account already has an engagement with that reference." });
    const sent = await sendQuote(
      supabaseAdmin,
      request.data,
      { reference: body.reference, scan_profile: body.scanProfile, systems: read.systems, includes: body.includes, days: body.days, price_pence: body.pricePence, vat: body.vat, valid_until: body.validUntil },
      adminId,
    );
    if (!sent.ok) return res.status(500).json({ error: sent.error.message });
    if (sent.data === "answered") return res.status(409).json({ error: "The customer has just answered the last quote. Reload the list." });
    if (sent.data === "too_many") return res.status(409).json({ error: "That's the most quotes one request can have. Decline it, and ask them to send a new one." });
    await audit(owner, "engagement_quote.sent", { quote_id: sent.data.id, reference: body.reference, price_pence: body.pricePence, vat: body.vat, valid_until: body.validUntil });
    await recordNotice(supabaseAdmin, { owner, kind: "engagement", title: "We've sent you a quote for a test", path: "/dashboard/engagements" });
    await notifyOwner(supabaseAdmin, owner, "Your quote for a test", `We've sent you a quote for the test you asked about. It's on your testing page, where you can accept it until the end of ${body.validUntil}.`, "/dashboard/engagements", "Read the quote");
    return res.status(201).json({ quoteId: sent.data.id });
  }

  if (body.action === "withdraw_quote") {
    const request = await openRequest(supabaseAdmin, body.requestId);
    if (!request.ok) return res.status(500).json({ error: request.error.message });
    const back = request.data ? await withdrawQuote(supabaseAdmin, body.requestId) : { ok: true as const, data: 0 };
    if (!back.ok) return res.status(500).json({ error: back.error.message });
    if (!request.data || back.data === 0) return res.status(409).json({ error: "There is no quote waiting for an answer. Reload the list." });
    await audit(request.data.owner, "engagement_quote.withdrawn", {});
    return res.status(200).json({ ok: true });
  }

  const booked = await bookRequest(supabaseAdmin, { requestId: body.requestId, actorId: adminId, createdBy: adminId, reference: body.reference, scanProfile: body.scanProfile });
  if (booked.status === "gone") return res.status(409).json({ error: GONE });
  if (booked.status !== "booked") {
    const stuck = booked.reopened ? "" : " The request couldn't be reopened either, so book it by hand.";
    return booked.status === "reference_used" ? res.status(409).json({ error: `This account already has an engagement with that reference.${stuck}` }) : res.status(500).json({ error: `${booked.message}${stuck}` });
  }
  await takeBack();
  const { owner } = booked.request;
  await recordNotice(supabaseAdmin, { owner, kind: "engagement", title: "We've accepted your request for a test", path: "/dashboard/engagements" });
  await notifyOwner(supabaseAdmin, owner, "Your testing request", "We've accepted your request for a test. Nothing is tested yet: the next steps are on your testing page.", "/dashboard/engagements");
  return res.status(201).json({ engagementId: booked.engagementId, notAdded: booked.notAdded });
}
