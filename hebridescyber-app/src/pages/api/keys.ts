// API key management — GET (list), POST (create, optionally with scopes),
// PATCH (set a key's IP allowlist, scopes or end date), DELETE (revoke).
//
// Scopes (migration 094, docs/THREAT-WATCH.md §7.1): a key made without
// `scopes` gets DEFAULT_KEY_SCOPES; the rest are opt-in, and engagements:read
// is offered only to an account with an engagement (engagementOptions.ts).
//
// Deliberately session-only: authenticating here with an API key is rejected.
// A key that can mint further keys turns one leaked CI secret into permanent
// account access that outlives revoking the original — and a key that could
// edit its own allowlist could simply remove it.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { KEY_LIFETIMES, keyEndState, keyEndsAt } from "@/lib/apiKeyExpiry";
import { mintApiKey } from "@/lib/apiKeys";
import { API_SCOPES, DEFAULT_KEY_SCOPES, normaliseScopes, offeredScopes, readScopes } from "@/lib/apiScopes";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { choicesOffered, engagementOptions, notOneOf } from "@/lib/engagementOptions";
import { validateAllowlist } from "@/lib/ipAllowlist";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";

const scopesSchema = z.array(z.enum(API_SCOPES, { error: () => notOneOf(offeredScopes(false)) })).min(1, "choose at least one scope").max(API_SCOPES.length);

/** Days from today, or null for no end date. */
const lifetimeSchema = z.literal(KEY_LIFETIMES, { error: `expires_in_days must be ${KEY_LIFETIMES.join(", ")} or null` }).nullable();
const NO_END_DATES = "End dates aren't enabled on this server yet (database migration 194 pending).";

const createSchema = z.object({
  name: z.string().min(1, "name is required").max(60, "name must be 60 characters or fewer"),
  scopes: scopesSchema.optional(),
  expires_in_days: lifetimeSchema.optional(),
});

const endDateSchema = z.object({
  id: z.string().min(1, "id is required"),
  expires_in_days: lifetimeSchema,
});

const scopesUpdateSchema = z.object({
  id: z.string().min(1, "id is required"),
  scopes: scopesSchema,
});

const deleteSchema = z.object({
  id: z.string().min(1, "id is required"),
});

// Loose shape check only; validateAllowlist() owns the real rules.
const allowlistSchema = z.object({
  id: z.string().min(1, "id is required"),
  allowed_cidrs: z.array(z.string().max(64, "each entry must be 64 characters or fewer")).max(100),
});

type ApiKeyRow = {
  id: string;
  name: string;
  key_prefix: string;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
  allowed_cidrs?: string[];
  last_blocked_ip?: string | null;
  last_blocked_at?: string | null;
  scopes?: string[];
  expires_at?: string | null;
};

/** The client-facing shape — never key_hash. The allowlist columns arrive
 *  with migration 042, so they're read defensively. */
function toClientKey(row: ApiKeyRow) {
  return {
    id: row.id,
    name: row.name,
    key_prefix: row.key_prefix,
    last_used_at: row.last_used_at,
    revoked_at: row.revoked_at,
    created_at: row.created_at,
    allowed_cidrs: Array.isArray(row.allowed_cidrs) ? row.allowed_cidrs : [],
    last_blocked_ip: row.last_blocked_ip ?? null,
    last_blocked_at: row.last_blocked_at ?? null,
    scopes: readScopes(row.scopes),
    expires_at: row.expires_at ?? null,
  };
}


export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });

  if (caller.via !== "session") {
    return res.status(403).json({ error: "API keys can only be managed from a logged-in session, not with an API key." });
  }

  if (req.method === "GET") {
    // "*" so this works before and after migration 042; toClientKey() drops key_hash.
    const { data, error } = await supabaseAdmin
      .from("api_keys")
      .select("*")
      .eq("owner", caller.ownerId)
      .order("created_at", { ascending: false });

    if (error) return respondInternalError(res, "keys", error);
    return res.status(200).json({ keys: ((data ?? []) as ApiKeyRow[]).map(toClientKey), ...(await engagementOptions(supabaseAdmin, caller.ownerId, "keys")) });
  }

  if (req.method === "PATCH" && req.body && typeof req.body === "object" && "scopes" in req.body) {
    const parsed = parseBody(scopesUpdateSchema, req.body, res);
    if (!parsed) return;
    if (!(await choicesOffered(res, "keys", supabaseAdmin, caller.ownerId, "scopes", parsed.scopes, offeredScopes(false)))) return;
    const scopes = normaliseScopes(parsed.scopes);
    const { data: before, error: readError } = await supabaseAdmin
      .from("api_keys")
      .select("id, scopes")
      .eq("id", parsed.id)
      .eq("owner", caller.ownerId)
      .is("revoked_at", null)
      .maybeSingle();
    if (readError) {
      if (isMissingSchemaError(readError)) return res.status(503).json({ error: "Key scopes aren't enabled on this server yet (database migration 094 pending)." });
      return respondInternalError(res, "keys", readError);
    }
    if (!before) return res.status(404).json({ error: "Key not found" });
    const { error } = await supabaseAdmin.from("api_keys").update({ scopes }).eq("id", parsed.id).eq("owner", caller.ownerId);
    if (error) return respondInternalError(res, "keys", error);

    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: caller.ownerId,
      action: "api_key.scopes_changed",
      resourceType: "api_key",
      resourceId: parsed.id,
      metadata: { from: readScopes((before as { scopes?: unknown }).scopes), to: scopes },
    });
    return res.status(200).json({ id: parsed.id, scopes });
  }

  if (req.method === "PATCH" && req.body && typeof req.body === "object" && "expires_in_days" in req.body) {
    const parsed = parseBody(endDateSchema, req.body, res);
    if (!parsed) return;
    const now = new Date();
    const expires_at = keyEndsAt(parsed.expires_in_days, now);
    // A key that has ended stays ended: whoever still holds it was told it no longer works.
    const { data, error } = await supabaseAdmin
      .from("api_keys")
      .update({ expires_at, expiry_notice: null })
      .eq("id", parsed.id)
      .eq("owner", caller.ownerId)
      .is("revoked_at", null)
      .or(`expires_at.is.null,expires_at.gt.${now.toISOString()}`)
      .select("id")
      .maybeSingle();
    if (error) {
      if (isMissingSchemaError(error)) return res.status(503).json({ error: NO_END_DATES });
      return respondInternalError(res, "keys", error);
    }
    if (!data) return res.status(404).json({ error: "Key not found, or it has already ended. Make a new key instead." });

    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: caller.ownerId,
      action: "api_key.end_date_changed",
      resourceType: "api_key",
      resourceId: parsed.id,
      metadata: { expires_at },
    });
    return res.status(200).json({ id: parsed.id, expires_at });
  }

  if (req.method === "PATCH") {
    const parsed = parseBody(allowlistSchema, req.body, res);
    if (!parsed) return;
    const validation = validateAllowlist(parsed.allowed_cidrs);
    if (!validation.ok) return res.status(400).json({ error: validation.error });

    const { data, error } = await supabaseAdmin
      .from("api_keys")
      .update({ allowed_cidrs: validation.cidrs })
      .eq("id", parsed.id)
      .eq("owner", caller.ownerId)
      .is("revoked_at", null)
      .select("id")
      .maybeSingle();

    if (error) {
      if (isMissingSchemaError(error)) {
        return res.status(503).json({ error: "IP allowlists aren't enabled on this server yet (database migration 042 pending)." });
      }
      return respondInternalError(res, "keys", error);
    }
    if (!data) return res.status(404).json({ error: "Key not found" });

    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: caller.ownerId,
      action: "api_key.allowlist_updated",
      resourceType: "api_key",
      resourceId: parsed.id,
      metadata: { allowed_cidrs: validation.cidrs },
    });

    return res.status(200).json({ id: parsed.id, allowed_cidrs: validation.cidrs });
  }

  if (req.method === "POST") {
    const parsed = parseBody(createSchema, req.body, res);
    if (!parsed) return;
    const keyName = parsed.name.trim();
    if (!keyName) return res.status(400).json({ error: "name is required" });
    if (!(await choicesOffered(res, "keys", supabaseAdmin, caller.ownerId, "scopes", parsed.scopes ?? [], offeredScopes(false)))) return;

    // "*" so this works before migration 194; a key that has ended doesn't count.
    const { data: existing, error: countError } = await supabaseAdmin
      .from("api_keys")
      .select("*")
      .eq("owner", caller.ownerId)
      .is("revoked_at", null);
    if (countError) return respondInternalError(res, "keys", countError);

    if (((existing ?? []) as ApiKeyRow[]).filter((k) => keyEndState(k.expires_at) !== "ended").length >= 20) {
      return res.status(400).json({ error: "Key limit reached (20 active). Revoke an unused key first." });
    }

    const scopes = normaliseScopes(parsed.scopes ?? DEFAULT_KEY_SCOPES);
    const expires_at = keyEndsAt(parsed.expires_in_days ?? null);
    const minted = mintApiKey();
    const { data, error } = await supabaseAdmin
      .from("api_keys")
      .insert({
        owner: caller.ownerId,
        name: keyName,
        key_hash: minted.key_hash,
        key_prefix: minted.key_prefix,
        scopes,
        ...(expires_at && { expires_at }),
      })
      .select("id, name, key_prefix, created_at")
      .single();

    if (error && expires_at && isMissingSchemaError(error)) return res.status(503).json({ error: NO_END_DATES });
    if (error) return respondInternalError(res, "keys", error);

    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      action: "api_key.created",
      resourceType: "api_key",
      resourceId: data.id,
      ownerId: caller.ownerId,
      metadata: { name: keyName, key_prefix: data.key_prefix, scopes, expires_at },
    });

    // The only time the plaintext is ever returned. It is not stored, so it
    // cannot be shown again — the UI must make that clear to the user.
    return res.status(201).json({ ...data, scopes, expires_at, key: minted.plaintext });
  }

  if (req.method === "DELETE") {
    const parsed = parseBody(deleteSchema, req.body, res);
    if (!parsed) return;
    const { id } = parsed;

    // Revoke rather than delete: last_used_at stays available as an audit
    // trail of what the key did before it was turned off.
    const { error } = await supabaseAdmin
      .from("api_keys")
      .update({ revoked_at: new Date().toISOString() })
      .eq("id", id)
      .eq("owner", caller.ownerId);

    if (error) return respondInternalError(res, "keys", error);

    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: caller.ownerId,
      action: "api_key.revoked",
      resourceType: "api_key",
      resourceId: id,
    });

    return res.status(200).json({ ok: true });
  }

  return res.status(405).json({ error: "Method not allowed" });
}
