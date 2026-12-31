// POST/DELETE /api/account/target-auth — saves or removes the authenticated-
// scanning credential for one monitored target (see
// sql/migrations/014_target_auth_credentials.sql and
// src/lib/scanners/authenticatedCheck.ts).
//
// Unlike connect-repo.ts/ticket-integration.ts, this does NOT make a live
// call to validate the credential before saving. Those integrations have a
// generic "am I authenticated" endpoint (GitHub's /repos/{owner}/{repo},
// Jira's /myself, Linear's { viewer }); an arbitrary customer site has no
// such generic signal — a 200 response proves nothing about whether the
// cookie/credential actually reached an authenticated state versus a login
// page that also happens to return 200. Being honest about that limitation
// is better than a validation check that would give false confidence.
//
// OAuth2 details are the exception: the token service does say yes or no, so
// they are only saved once it has given us a token. That token is thrown away.
//
// Access tokens and OAuth2 details need a verified domain, like a recorded
// login: they open more than a page, and we contact the token service.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { planGate } from "@/lib/planAccess";
import { parseBody } from "@/lib/validate";
import { refusalText } from "@/lib/assetRegister/ownershipStore";
import { isDomainVerified } from "@/lib/ownership";
import { checkRateLimit } from "@/lib/rateLimit";
import { headerNameProblem, isHeaderSafe, NO_SIGN_IN, requestToken, tokenExpiry } from "@/lib/scanners/siteLogin";
import { ENCRYPTION_NOT_CONFIGURED_MESSAGE, isCredentialEncryptionConfigured, sealSecrets } from "@/lib/credentialEncryption";
import { respondInternalError } from "@/lib/apiError";


const deleteBodySchema = z.object({
  monitoredTargetId: z.string().min(1, "monitoredTargetId is required"),
});

const postBodySchema = z.discriminatedUnion("authType", [
  z.object({
    monitoredTargetId: z.string().min(1, "monitoredTargetId is required"),
    authType: z.literal("cookie"),
    cookieValue: z.string().min(1, "cookieValue is required"),
  }),
  z.object({
    monitoredTargetId: z.string().min(1, "monitoredTargetId is required"),
    authType: z.literal("basic"),
    username: z.string().min(1, "username is required"),
    password: z.string().min(1, "password is required"),
  }),
  z.object({
    monitoredTargetId: z.string().min(1, "monitoredTargetId is required"),
    authType: z.literal("bearer"),
    token: z.string().transform((t) => t.trim().replace(/^Bearer\s+/i, "")).pipe(z.string().min(1, "Enter the token or key.").max(8192, "That token is too long.").refine(isHeaderSafe, "A token can't have spaces or line breaks in it.")),
    headerName: z.string().trim().max(64).optional(),
  }),
  z.object({
    monitoredTargetId: z.string().min(1, "monitoredTargetId is required"),
    authType: z.literal("oauth2"),
    tokenUrl: z.string().trim().max(2048).refine((u) => URL.canParse(u) && new URL(u).protocol === "https:" && !new URL(u).username, "The token address has to start with https://."),
    clientId: z.string().trim().min(1, "Enter the client ID.").max(1024),
    clientSecret: z.string().min(1, "Enter the client secret.").max(4096),
    scope: z.string().trim().max(1024).optional(),
    audience: z.string().trim().max(1024).optional(),
    clientAuth: z.enum(["basic", "body"]).default("basic"),
  }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST" && req.method !== "DELETE") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Authenticated-scan credentials can only be managed from a logged-in session, not with an API key." });
  }

  // DELETE only needs monitoredTargetId; POST uses the full discriminated union.
  if (req.method === "DELETE") {
    const parsed = parseBody(deleteBodySchema, req.body, res);
    if (!parsed) return;
    const { monitoredTargetId } = parsed;
    return handleTargetAuth(req, res, caller, monitoredTargetId);
  }

  const parsed = parseBody(postBodySchema, req.body, res);
  if (!parsed) return;
  const { monitoredTargetId } = parsed;
  return handleTargetAuth(req, res, caller, monitoredTargetId, parsed);
}

async function handleTargetAuth(
  req: NextApiRequest,
  res: NextApiResponse,
  caller: { ownerId: string; via: string },
  monitoredTargetId: string,
  body?: z.infer<typeof postBodySchema>,
) {

  // Confirm the caller actually owns this monitored target before touching
  // any credential row for it — the same ownership check every other
  // per-target route in this app does before a write.
  const { data: target, error: targetError } = await supabaseAdmin
    .from("monitored_targets")
    .select("id, owner, target_url")
    .eq("id", monitoredTargetId)
    .maybeSingle();
  if (targetError) return respondInternalError(res, "account/target-auth", targetError);
  if (!target) return res.status(404).json({ error: "Monitored target not found" });
  if (target.owner !== caller.ownerId) return res.status(403).json({ error: "Forbidden" });

  // E-02 (docs/ENHANCEMENTS.md): authenticated scanning is advertised as
  // "Optional (Agency)" on /what-we-check but was enforced nowhere. Only
  // gating the write (POST) — DELETE stays available regardless of plan, so
  // an account that's since downgraded can still remove a credential it can
  // no longer add.
  if (req.method === "POST") {
    const gate = await planGate(supabaseAdmin, caller.ownerId, "agency");
    if (gate === "error") return res.status(500).json({ error: "Could not check your plan — try again." });
    if (gate === "denied") {
      return res.status(403).json({ error: "Authenticated scanning is an Agency-plan feature." });
    }
  }

  if (req.method === "DELETE") {
    const { error } = await supabaseAdmin.from("target_auth_credentials").delete().eq("monitored_target_id", monitoredTargetId);
    if (error) return respondInternalError(res, "account/target-auth", error);
    return res.status(200).json({ ok: true });
  }

  if (!body) return res.status(400).json({ error: "authType is required" });

  // Cookies and passwords are stored encrypted; never fall back to plaintext.
  if (!isCredentialEncryptionConfigured()) return res.status(503).json({ error: ENCRYPTION_NOT_CONFIGURED_MESSAGE });

  let columns: Partial<Record<keyof typeof NO_SIGN_IN, string | null>>;
  if (body.authType === "cookie") columns = { cookie_value: body.cookieValue };
  else if (body.authType === "basic") columns = { basic_username: body.username, basic_password: body.password };
  else {
    const site = target.target_url as string;
    if (!site.toLowerCase().startsWith("https://")) return res.status(400).json({ error: "This site's address has to start with https:// before we can send it a token." });
    if (!(await isDomainVerified(supabaseAdmin, caller.ownerId, site))) {
      return res.status(403).json({ error: await refusalText(supabaseAdmin, caller.ownerId, site, "Verify ownership of this domain before saving a token for it.") });
    }

    if (body.authType === "bearer") {
      // Naming the usual header means the usual thing: "Authorization: Bearer".
      const header = body.headerName && body.headerName.toLowerCase() !== "authorization" ? body.headerName : null;
      const problem = header && headerNameProblem(header);
      if (problem) return res.status(400).json({ error: problem });
      const ends = tokenExpiry(body.token);
      if (ends && ends <= new Date()) return res.status(400).json({ error: "That token has already run out. Save a new one." });
      columns = { token_value: body.token, header_name: header, token_expires_at: ends?.toISOString() ?? null };
    } else {
      const limit = await checkRateLimit(caller.ownerId, "site-sign-in", { max: 20, windowSeconds: 60 * 60 });
      if (!limit.allowed) {
        res.setHeader("Retry-After", String(limit.retryAfterSeconds));
        return res.status(429).json({ error: "Too many tries. Wait a while and try again." });
      }
      const client = { type: "oauth2" as const, tokenUrl: body.tokenUrl, clientId: body.clientId, clientSecret: body.clientSecret, scope: body.scope || null, audience: body.audience || null, clientAuth: body.clientAuth };
      const got = await requestToken(client);
      if (!got.ok) return res.status(422).json({ error: `Nothing was saved. ${got.problem}` });
      columns = { oauth_token_url: client.tokenUrl, oauth_client_id: client.clientId, oauth_client_secret: client.clientSecret, oauth_scope: client.scope, oauth_audience: client.audience, oauth_client_auth: client.clientAuth };
    }
  }

  const row = { ...NO_SIGN_IN, ...columns, owner: caller.ownerId, monitored_target_id: monitoredTargetId, auth_type: body.authType };
  const { error } = await supabaseAdmin.from("target_auth_credentials").upsert(sealSecrets(row, ["cookie_value", "basic_password", "token_value", "oauth_client_secret"]), { onConflict: "monitored_target_id" });
  if (error) return respondInternalError(res, "account/target-auth", error);
  return res.status(200).json({ ok: true });
}
