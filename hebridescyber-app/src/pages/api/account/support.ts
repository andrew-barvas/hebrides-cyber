// POST /api/account/support: a signed-in customer asks for help from the
// dashboard (CO-05). Saved as an ordinary contact_enquiries row, so it is in the
// admin Contacts tab with the rest, and emailed to us. The address is always the
// account's own: the reply goes there, so it is never taken from the request.
import { randomUUID } from "node:crypto";
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { escapeHtml, sendEmail } from "@/lib/email";
import { PLAN_LABELS, isSubscriptionPlan, subscriptionGrants } from "@/lib/planAccess";
import { checkRateLimit } from "@/lib/rateLimit";
import { supportReference } from "@/lib/support";
import { parseBody } from "@/lib/validate";

const ROUTE = "account/support";

const bodySchema = z.object({
  message: z.string().trim().min(10, "Please tell us a little more (10+ characters).").max(5000, "Please keep it under 5,000 characters."),
  url: z.string().trim().url("Please enter a full web address, or leave it blank.").max(2000).optional().or(z.literal("")),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Support requests can only be sent when signed in, not with an API key." });

  const limit = await checkRateLimit(caller.ownerId, "support");
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many messages sent. Please try again later." });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  const [{ data: profile, error: profileError }, { data: sub, error: subError }] = await Promise.all([
    supabaseAdmin.from("users").select("email, company_name").eq("id", caller.ownerId).maybeSingle(),
    supabaseAdmin.from("subscriptions").select("plan, status").eq("owner", caller.ownerId).maybeSingle(),
  ]);
  if (profileError) return respondInternalError(res, ROUTE, profileError);
  if (!profile?.email) return res.status(404).json({ error: "Account profile not found" });

  const id = randomUUID();
  const reference = supportReference(id);
  const { error: insertError } = await supabaseAdmin.from("contact_enquiries").insert({
    id,
    name: profile.company_name ?? profile.email,
    email: profile.email,
    url: body.url || null,
    message: `Support request from the dashboard.\n\n${body.message}`,
    company: profile.company_name ?? null,
  });
  if (insertError) return respondInternalError(res, ROUTE, insertError, { publicMessage: "Your message couldn't be saved. Please try again." });

  // Agency and above are sold priority support. A failed read says so rather than looking like no plan.
  const priority = !subError && subscriptionGrants(sub, "agency");
  const plan = subError ? "couldn't be read" : isSubscriptionPlan(sub?.plan) ? `${PLAN_LABELS[sub.plan]} (${sub.status})` : "none on this login";
  const result = await sendEmail({
    to: process.env.CONTACT_EMAIL || "admin@hebridescyber.co.uk",
    subject: `${priority ? "Priority support" : "Support"} request ${reference}`,
    html: [
      `<p><strong>Reference:</strong> ${reference}</p>`,
      `<p><strong>Reply to:</strong> ${escapeHtml(profile.email)}</p>`,
      profile.company_name ? `<p><strong>Company:</strong> ${escapeHtml(profile.company_name)}</p>` : "",
      `<p><strong>Plan:</strong> ${escapeHtml(plan)}</p>`,
      body.url ? `<p><strong>Website:</strong> ${escapeHtml(body.url)}</p>` : "",
      `<p><strong>Message:</strong></p><p>${escapeHtml(body.message).replace(/\n/g, "<br>")}</p>`,
    ].join(""),
  });
  // The message is saved and in the admin panel either way.
  if (!result.ok && result.error !== "RESEND_API_KEY not configured") console.error(`[${ROUTE}] email to us failed:`, result.error);

  return res.status(200).json({ ok: true, reference });
}
