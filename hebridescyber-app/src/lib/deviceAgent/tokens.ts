// Per-device tokens for the patch-audit agent (agent/ at the repo root).
//
// Stored only as a SHA-256 hash, like API keys (apiKeys.ts explains why a
// fast hash is right for high-entropy random tokens). The plaintext is shown
// once, when the device is added, and pasted into `hebrides-agent enrol`.
// After that the agent gets a new one with each report (migration 127), and a
// token lapses after 30 days without one.
//
// A distinct prefix ("hcd_", not "hc_live_") keeps the two credential types
// apart: a device token can only post an inventory, and an API key is never
// accepted by the agent endpoint.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";

export const DEVICE_TOKEN_PREFIX = "hcd_";
/** Must match TokenPattern in agent/internal/upload/upload.go. */
export const DEVICE_TOKEN_RE = /^hcd_[A-Za-z0-9_-]{43}$/;
const PREFIX_DISPLAY_LENGTH = 12;

export type MintedDeviceToken = {
  /** Full token: return to the caller once, never persist. */
  plaintext: string;
  token_hash: string;
  token_prefix: string;
};

export function hashDeviceToken(plaintext: string): string {
  return createHash("sha256").update(plaintext).digest("hex");
}

export function mintDeviceToken(): MintedDeviceToken {
  // 32 random bytes in base64url is exactly 43 characters.
  const plaintext = `${DEVICE_TOKEN_PREFIX}${randomBytes(32).toString("base64url")}`;
  return { plaintext, token_hash: hashDeviceToken(plaintext), token_prefix: plaintext.slice(0, PREFIX_DISPLAY_LENGTH) };
}

export function isWellFormedDeviceToken(token: string): boolean {
  return DEVICE_TOKEN_RE.test(token);
}

/** The bearer token from an Authorization header, or null. */
export function bearerToken(header: string | string[] | undefined): string | null {
  const value = Array.isArray(header) ? header[0] : header;
  if (!value?.startsWith("Bearer ")) return null;
  const token = value.slice(7).trim();
  return token || null;
}

export type AgentDevice = {
  id: string;
  owner: string;
  name: string;
  pending_first_seen: Record<string, string>;
  last_match: unknown;
  matched_at: string | null;
};

const DAY_MS = 24 * 60 * 60 * 1000;
/** A token lapses after this long without an accepted report. */
export const TOKEN_SILENCE_DAYS = 30;
/** A replaced token still works this long, for a run that started before the swap. */
export const RETIRED_OVERLAP_MS = 60 * 60 * 1000;

export const tokenExpiry = (now: Date): string => new Date(now.getTime() + TOKEN_SILENCE_DAYS * DAY_MS).toISOString();

export type ResolveResult =
  /** `current`: the presented token is now the device's own, not one still working through the overlap. */
  | { ok: true; device: AgentDevice; current: boolean }
  /** A token this device replaced, tried again after the overlap: the device, for the warning. */
  | { ok: false; reason: "reused"; device: { id: string; owner: string; name: string } }
  | { ok: false; reason: "unknown" | "revoked" | "expired" | "error"; error?: unknown };

type Row = { id: string; owner: string; name: string; token_hash: string; next_token_hash: string | null; revoked_at: string | null; token_expires_at: string; pending_first_seen: unknown; last_match: unknown; matched_at: string | null };
const COLUMNS = "id, owner, name, token_hash, next_token_hash, revoked_at, token_expires_at, pending_first_seen, last_match, matched_at";

/** Belt and braces after an indexed equality lookup, as apiKeys.ts does. */
function sameHash(a: string, b: unknown): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

/**
 * The device a token belongs to: its current token, the one handed out with
 * the last answer (which becomes current here, and retires the old one), or
 * one retired within the overlap. Why a token was refused is for logging and
 * the owner's warning only; the route answers every refusal with the same 401.
 */
export async function resolveDeviceToken(db: SupabaseClient, plaintext: string, now: Date): Promise<ResolveResult> {
  const hash = hashDeviceToken(plaintext);
  const find = async (column: "token_hash" | "next_token_hash" | "id", value: string) => {
    const { data, error } = await db.from("agent_devices").select(COLUMNS).eq(column, value).maybeSingle();
    if (error) throw error;
    return data as Row | null;
  };
  const refused = (row: Row): ResolveResult | null =>
    row.revoked_at ? { ok: false, reason: "revoked" } : Date.parse(row.token_expires_at) <= now.getTime() ? { ok: false, reason: "expired" } : null;
  const accept = (row: Row, current: boolean): ResolveResult => {
    const seen = row.pending_first_seen;
    return {
      ok: true,
      current,
      device: {
        id: row.id,
        owner: row.owner,
        name: row.name,
        pending_first_seen: seen && typeof seen === "object" && !Array.isArray(seen) ? (seen as Record<string, string>) : {},
        last_match: row.last_match ?? null,
        matched_at: row.matched_at ?? null,
      },
    };
  };

  try {
    let row = await find("token_hash", hash);
    if (!row) {
      const waiting = await find("next_token_hash", hash);
      if (waiting && sameHash(hash, waiting.next_token_hash)) {
        const no = refused(waiting);
        if (no) return no;
        const { data: promoted, error } = await db.rpc("promote_agent_token", { p_device: waiting.id, p_next_hash: hash });
        if (error) throw error;
        if (promoted) return accept(waiting, true);
        // Another request with the same token made it current first.
        row = await find("token_hash", hash);
      }
    }
    if (row) {
      if (!sameHash(hash, row.token_hash)) return { ok: false, reason: "unknown" };
      return refused(row) ?? accept(row, true);
    }

    const { data, error } = await db.from("agent_retired_tokens").select("token_hash, device_id, retired_at").eq("token_hash", hash).maybeSingle();
    if (error) throw error;
    const retired = data as { token_hash: string; device_id: string; retired_at: string } | null;
    if (!retired || !sameHash(hash, retired.token_hash)) return { ok: false, reason: "unknown" };
    const owner = await find("id", retired.device_id);
    if (!owner) return { ok: false, reason: "unknown" };
    const no = refused(owner);
    if (no) return no;
    if (now.getTime() - Date.parse(retired.retired_at) <= RETIRED_OVERLAP_MS) return accept(owner, false);
    return { ok: false, reason: "reused", device: { id: owner.id, owner: owner.owner, name: owner.name } };
  } catch (error) {
    return { ok: false, reason: "error", error };
  }
}

/**
 * A new token for the device that presented `plaintext`, to go in the answer.
 * It waits beside the current one, which keeps working until the new one is
 * used, and replaces any earlier one that never was. Null when that token is
 * no longer the device's own: whoever holds an old token never gets a new one.
 */
export async function issueNextToken(db: SupabaseClient, deviceId: string, plaintext: string, now: Date): Promise<string | null> {
  const next = mintDeviceToken();
  const { data, error } = await db
    .from("agent_devices")
    .update({ next_token_hash: next.token_hash, next_token_prefix: next.token_prefix, next_token_issued_at: now.toISOString() })
    .eq("id", deviceId)
    .eq("token_hash", hashDeviceToken(plaintext))
    .is("revoked_at", null)
    .select("id")
    .maybeSingle();
  if (error) throw error;
  return data ? next.plaintext : null;
}
