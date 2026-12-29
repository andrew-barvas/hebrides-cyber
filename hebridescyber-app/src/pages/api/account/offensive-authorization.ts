// POST/DELETE /api/account/offensive-authorization — records or revokes the
// per-target authorization that unlocks the Tier A `offensive` scan profile
// (brute-force / real-attack tools) for a host the caller controls.
//
// This is the informed-consent gate. An offensive scan will not run without a
// current row here (run-queued-scan-jobs.ts checks it beside domain-ownership),
// so recording one is a deliberate, audited act: the caller must be on Tier A,
// own the monitored target, and explicitly acknowledge that the platform will
// send real attack traffic at the host. Session only — never an API key —
// because it authorises something with real-world impact.
import { refusalText } from "@/lib/assetRegister/ownershipStore";
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { isDomainVerifiedByOwner } from "@/lib/ownership";
import { planGate } from "@/lib/planAccess";
import { parseBody } from "@/lib/validate";
import { AUTHORIZATION_LINK_REFUSED, checkAuthorizationLink, linkedAuthorizationExpiry, sendEngagementFailure } from "@/lib/engagements";
import { authHostFromUrl, authorizationExpiryProblem, recordOffensiveAuthorization, revokeOffensiveAuthorization } from "@/lib/offensiveAuthorization";

const postBodySchema = z.object({
  targetUrl: z.string().url("targetUrl must be a valid URL"),
  // Must be literally true — an unchecked box cannot authorise an attack.
  acknowledge: z.literal(true, { message: "You must acknowledge that real attack traffic will be sent to this target." }),
  // The wording the engagement page showed. Never stored as sent: it has to match
  // the wording we build for the terms as they are now (engagementConsent.ts).
  scope: z.string().min(1).max(2000).optional(),
  // Required ISO expiry, in the future and at most MAX_AUTHORIZATION_DAYS
  // away (audit M5): consent to attack traffic is never open-ended.
  expiresAt: z.string().datetime({ offset: true, message: "expiresAt must be an ISO date-time" }),
  // The engagement this was signed for. Omitted, it is refused on a host an open
  // or stopped engagement names, and by default the worker won't test on it (offensiveGate.ts).
  engagementId: z.string().uuid().optional(),
});

const deleteBodySchema = z.object({
  targetUrl: z.string().url("targetUrl must be a valid URL"),
});

const DEFAULT_SCOPE =
  "Authorised offensive scanning (content/credential/exploit testing) of this owned, verified target.";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST" && req.method !== "DELETE") {
    res.setHeader("Allow", "POST, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Offensive-scan authorization can only be managed from a logged-in session, not with an API key." });
  }

  // Parse once per method, so the target-ownership check can use the URL.
  const body = req.method === "POST" ? parseBody(postBodySchema, req.body, res) : parseBody(deleteBodySchema, req.body, res);
  if (!body) return; // parseBody already wrote the 400
  const targetUrl = body.targetUrl;

  // Must own a monitored target for this URL — same per-target ownership check
  // every other account route makes before a write.
  const { data: target, error: targetErr } = await supabaseAdmin
    .from("monitored_targets")
    .select("id, owner")
    .eq("owner", caller.ownerId)
    .eq("target_url", targetUrl)
    .maybeSingle();
  if (targetErr) return res.status(500).json({ error: "Could not look up the target — try again." });
  if (!target) return res.status(404).json({ error: "You don't have a monitored target with that URL." });

  if (req.method === "DELETE") {
    const result = await revokeOffensiveAuthorization(supabaseAdmin, { owner: caller.ownerId, actorId: caller.ownerId, targetUrl });
    if (!result.ok) {
      if (result.reason === "unavailable") return res.status(503).json({ error: "Offensive scanning isn't available yet." });
      return res.status(result.reason === "invalid_url" ? 400 : 500).json({ error: "Could not revoke the authorization." });
    }
    return res.status(200).json({ ok: true, revoked: true });
  }

  // POST: Tier A required.
  const gate = await planGate(supabaseAdmin, caller.ownerId, "tier_a");
  if (gate === "error") return res.status(500).json({ error: "Could not check your plan — try again." });
  if (gate === "denied") return res.status(403).json({ error: "Offensive scanning is a Tier A feature." });

  // The caller must have proven they control the domain themselves. No
  // admin shortcut (isDomainVerifiedByOwner): this consents to attack traffic.
  const verified = await isDomainVerifiedByOwner(supabaseAdmin, caller.ownerId, targetUrl).catch(() => null);
  if (verified === null) return res.status(500).json({ error: "Could not check domain verification — try again." });
  if (!verified) return res.status(409).json({ error: await refusalText(supabaseAdmin, caller.ownerId, targetUrl, "Verify you control this domain before authorising offensive scanning."), reason: "domain_not_verified" });

  const post = body as z.infer<typeof postBodySchema>;

  let expiresAt: string | null = post.expiresAt;
  let consent: Pick<Parameters<typeof recordOffensiveAuthorization>[1], "scope" | "agreed"> = { scope: DEFAULT_SCOPE };
  if (post.engagementId) {
    const host = authHostFromUrl(targetUrl);
    if (!host) return res.status(400).json({ error: "Could not record the authorization." });
    const link = await checkAuthorizationLink(supabaseAdmin, caller.ownerId, post.engagementId, host, post.scope);
    if (link.status !== "ok") return sendEngagementFailure(res, "account/offensive-authorization", link);
    if (!link.data.ok) {
      return res.status(409).json({
        error: AUTHORIZATION_LINK_REFUSED[link.data.reason],
        reason: link.data.reason,
      });
    }
    consent = { scope: link.data.scope, agreed: link.data.agreed };
    expiresAt = linkedAuthorizationExpiry(post.expiresAt, link.data.engagementExpiresAt);
  }

  const result = await recordOffensiveAuthorization(supabaseAdmin, {
    owner: caller.ownerId,
    authorizedBy: caller.ownerId,
    targetUrl,
    ...consent,
    expiresAt,
    engagementId: post.engagementId,
  });
  if (!result.ok) {
    if (result.reason === "invalid_expiry") {
      return res.status(400).json({ error: `expiresAt: ${authorizationExpiryProblem(expiresAt, new Date()) ?? "invalid"}` });
    }
    if (result.reason === "engagement_open") return res.status(409).json({ error: "This host belongs to an engagement, so its authorisation has to be signed for that engagement.", reason: result.reason });
    if (result.reason === "engagement_stopped") return res.status(409).json({ error: "Testing of this host was stopped. Testing it again needs a new engagement.", reason: result.reason });
    if (result.reason === "unavailable") return res.status(503).json({ error: "Offensive scanning isn't available yet." });
    return res.status(result.reason === "invalid_url" ? 400 : 500).json({ error: "Could not record the authorization." });
  }
  return res.status(200).json({ ok: true, host: result.host, expiresAt: result.expiresAt });
}
