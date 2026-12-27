// Reads of the ownership marks and proofs behind ownershipState.ts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { readAllRows, type ReadAll } from "../pagedRead";
import { isVerificationCurrent, type VerificationTimes } from "../verificationExpiry";
import { webHostKey } from "./keys";
import { isOffLimits, OFF_LIMITS_TEXT, type KnownSites, type OwnershipMark } from "./ownershipState";

/** The mark on one site, or "error" when it couldn't be read, which callers must treat as "don't scan". */
export async function siteMark(sb: SupabaseClient, ownerId: string, targetUrl: string): Promise<OwnershipMark | null | "error"> {
  const host = webHostKey(targetUrl);
  if (!host) return null;
  const { data, error } = await sb.from("assets").select("ownership_mark").eq("owner", ownerId).eq("kind", "web_host").eq("asset_key", host).maybeSingle();
  if (!error) return (data as { ownership_mark?: OwnershipMark | null } | null)?.ownership_mark ?? null;
  // The workers run master's code in the minutes before the migration is applied: nothing is marked yet.
  if (isMissingSchemaError(error)) return null;
  console.error(`[ownership] could not read the mark for account ${ownerId}: ${error.message}`);
  return "error";
}

/** Why a scan of this site is refused: the mark's own words, or what the caller would have said. */
export async function refusalText(sb: SupabaseClient, ownerId: string, targetUrl: string, otherwise: string): Promise<string> {
  const mark = await siteMark(sb, ownerId, targetUrl);
  return mark !== "error" && isOffLimits(mark) ? OFF_LIMITS_TEXT[mark] : otherwise;
}

/** Every host marked as not to be tested. */
export async function loadOffLimits(sb: SupabaseClient, ownerId: string): Promise<ReadAll<{ id: string; asset_key: string; ownership_mark: "third_party" | "excluded" }>> {
  const read = await readAllRows<{ id: string; asset_key: string; ownership_mark: "third_party" | "excluded" }>(() =>
    sb.from("assets").select("id, asset_key, ownership_mark").eq("owner", ownerId).eq("kind", "web_host").in("ownership_mark", ["third_party", "excluded"])
  );
  return !read.ok && isMissingSchemaError(read.error) ? { ok: true, rows: [] } : read;
}

export async function loadKnownSites(sb: SupabaseClient, ownerId: string, now: Date): Promise<{ ok: true; sites: KnownSites } | { ok: false; error: { code?: string; message: string } }> {
  const [proofs, targets] = await Promise.all([
    readAllRows<VerificationTimes & { id: string; domain: string }>(() => sb.from("verifications").select("id, domain, verified_at, expires_at").eq("owner", ownerId)),
    readAllRows<{ id: string; target_url: string }>(() => sb.from("monitored_targets").select("id, target_url").eq("owner", ownerId)),
  ]);
  if (!proofs.ok) return { ok: false, error: proofs.error };
  if (!targets.ok) return { ok: false, error: targets.error };
  const keys = (values: string[]) => new Set(values.map(webHostKey).filter((h): h is string => h !== null));
  return {
    ok: true,
    sites: {
      proved: keys(proofs.rows.filter((p) => isVerificationCurrent(p, now)).map((p) => p.domain)),
      named: keys([...proofs.rows.filter((p) => p.verified_at).map((p) => p.domain), ...targets.rows.map((t) => t.target_url)]),
    },
  };
}
