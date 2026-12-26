import type { NextApiRequest, NextApiResponse } from "next";
import { getStripe } from "@/lib/stripeClient";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { respondInternalError } from "@/lib/apiError";
import { sessionMeetsTwoFactor } from "@/lib/sessionAssurance";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).end();
  }

  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Missing Authorization Bearer token" });
  }

  let customerId: string;
  try {
    // supabaseAdmin's client is constructed lazily on first access — a
    // missing SUPABASE_URL/SERVICE_ROLE_KEY throws here rather than at
    // import, so it's caught below instead of an unhandled 500.
    const token = authHeader.slice("Bearer ".length);
    const { data: userData, error: authError } = await supabaseAdmin.auth.getUser(token);
    if (authError || !userData.user || !sessionMeetsTwoFactor(userData.user, token)) {
      return res.status(401).json({ error: "Invalid session" });
    }

    // Look up the Stripe customer ID from the subscriptions table.
    const { data: sub, error: subError } = await supabaseAdmin
      .from("subscriptions")
      .select("stripe_customer_id")
      .eq("owner", userData.user.id)
      .maybeSingle();
    if (subError) return respondInternalError(res, "stripe/customer-portal", subError, { publicMessage: "We couldn't open billing. Please try again, or contact us if it keeps happening." });

    if (!sub?.stripe_customer_id) {
      return res.status(404).json({ error: "No active subscription found. Subscribe first from the pricing page." });
    }
    customerId = sub.stripe_customer_id;
  } catch {
    return res.status(401).json({ error: "Invalid session" });
  }

  const siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

  try {
    const portalSession = await getStripe().billingPortal.sessions.create({
      customer: customerId,
      return_url: `${siteUrl}/dashboard`,
    });
    return res.status(200).json({ url: portalSession.url });
  } catch (err) {
    return respondInternalError(res, "stripe/customer-portal", err as Error, { status: 502, publicMessage: "We couldn't open billing. Please try again, or contact us if it keeps happening." });
  }
}
