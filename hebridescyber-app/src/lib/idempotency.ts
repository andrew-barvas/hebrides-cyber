// Safe retries for the public API: a caller that sends an Idempotency-Key
// header and retries gets the first answer again, not a second scan
// (api_idempotency_keys, migration 182). Without the header nothing changes.
//
// Call it after the sign-in, scope and rate-limit checks, so a revoked key
// can't read an old answer. A limit on starting more work goes inside `run`. Keys belong to the account and the route.
import { createHash } from "node:crypto";
import type { NextApiRequest, NextApiResponse } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { respondInternalError } from "./apiError";
import { isMissingSchemaError } from "./dbErrors";

const TABLE = "api_idempotency_keys";
export const IDEMPOTENCY_KEEP_MS = 24 * 60 * 60 * 1000;
/** A request still "running" after this has crashed: longer than our host lets any request run. */
export const IDEMPOTENCY_STALE_MS = 5 * 60 * 1000;
const RETRY_SECONDS = 15;

/** Printable ASCII, 1 to 200 characters. */
const VALID_KEY = /^[\x20-\x7e]{1,200}$/;

type Body = Record<string, unknown>;
export type Answer = { status: number; body: Body };
type RowKey = { owner: string; route: string; key_hash: string };
type Claim = { kind: "ours"; claimedAt: string } | { kind: "replay"; answer: Answer } | { kind: "different" } | { kind: "running"; retryAfter: number };

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

/** JSON with every object's fields in one order, so the same request always hashes the same. */
function canonical(value: unknown): string {
  const sorted = (_key: string, v: unknown) => (v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v);
  return JSON.stringify(value, sorted);
}

export const requestHash = (method: string, route: string, body: unknown): string => sha256(canonical([method, route, body ?? null]));

/** Claims the key, or says who has it. Throws when the store can't be read or written. */
async function claimKey(db: SupabaseClient, id: RowKey, hash: string): Promise<Claim> {
  for (let attempt = 0; attempt < 3; attempt++) {
    const claimedAt = new Date().toISOString();
    const { error } = await db.from(TABLE).insert({ ...id, request_hash: hash, state: "running", created_at: claimedAt });
    if (!error) return { kind: "ours", claimedAt };
    if (error.code !== "23505") throw error;

    const { data: held, error: readError } = await db
      .from(TABLE)
      .select("request_hash, state, response_status, response_body, created_at")
      .eq("owner", id.owner)
      .eq("route", id.route)
      .eq("key_hash", id.key_hash)
      .maybeSingle();
    if (readError) throw readError;
    if (!held) continue; // Released since: try again.

    const age = Date.now() - Date.parse(held.created_at);
    if (age < (held.state === "done" ? IDEMPOTENCY_KEEP_MS : IDEMPOTENCY_STALE_MS)) {
      if (held.request_hash !== hash) return { kind: "different" };
      if (held.state === "done") return { kind: "replay", answer: { status: held.response_status, body: held.response_body } };
      // Soon while it is probably still running; after a minute it has probably crashed.
      return { kind: "running", retryAfter: age < 60_000 ? RETRY_SECONDS : Math.ceil((IDEMPOTENCY_STALE_MS - age) / 1000) };
    }

    // Expired. Only one request can take it over: the row must still be as we read it.
    const { data: taken, error: takeError } = await db
      .from(TABLE)
      .update({ request_hash: hash, state: "running", response_status: null, response_body: null, created_at: claimedAt })
      .eq("owner", id.owner)
      .eq("route", id.route)
      .eq("key_hash", id.key_hash)
      .eq("state", held.state)
      .eq("created_at", held.created_at)
      .select("state");
    if (takeError) throw takeError;
    if (taken && taken.length > 0) return { kind: "ours", claimedAt };
  }
  return { kind: "running", retryAfter: RETRY_SECONDS };
}

/** Lets go of our own claim, so a retry can work. If this fails, the claim expires by itself. */
async function releaseKey(db: SupabaseClient, id: RowKey, claimedAt: string): Promise<void> {
  try {
    const { error } = await db.from(TABLE).delete().eq("owner", id.owner).eq("route", id.route).eq("key_hash", id.key_hash).eq("state", "running").eq("created_at", claimedAt);
    if (error) throw error;
  } catch (err) {
    console.error("[idempotency] could not release a key:", (err as Error).message);
  }
}

async function storeAnswer(db: SupabaseClient, id: RowKey, claimedAt: string, answer: Answer): Promise<void> {
  try {
    const { error } = await db
      .from(TABLE)
      .update({ state: "done", response_status: answer.status, response_body: answer.body })
      .eq("owner", id.owner)
      .eq("route", id.route)
      .eq("key_hash", id.key_hash)
      .eq("state", "running")
      .eq("created_at", claimedAt);
    if (error) throw error;
  } catch (err) {
    // The work is done, so the claim stays: retries are refused until it expires, not run again.
    console.error("[idempotency] could not store an answer:", (err as Error).message);
  }
}

export type IdempotentRoute = {
  ownerId: string;
  /** The route's path, such as "/api/v1/scans". */
  route: string;
  /** The answer's fields to store. Any other is left out, so a secret added to the answer later isn't stored by accident. */
  store: readonly string[];
  /** Fields of the answer that only repeat the request. Not stored: a retry sends the same request, so they are put back from it. */
  fromRequest: Body;
};

/**
 * Does the work once per Idempotency-Key. `run` returns a successful answer for
 * this to send, or null when it has already answered with an error.
 */
export async function withIdempotency(db: SupabaseClient, req: NextApiRequest, res: NextApiResponse, options: IdempotentRoute, run: () => Promise<Answer | null>): Promise<void> {
  const key = req.headers["idempotency-key"];
  if (key === undefined) {
    const answer = await run();
    if (answer) res.status(answer.status).json(answer.body);
    return;
  }
  if (typeof key !== "string" || !VALID_KEY.test(key)) {
    return res.status(400).json({ error: "Idempotency-Key must be 1 to 200 printable characters.", code: "invalid_idempotency_key" });
  }

  const id: RowKey = { owner: options.ownerId, route: options.route, key_hash: sha256(key) };
  let claim: Claim;
  try {
    claim = await claimKey(db, id, requestHash(req.method ?? "", options.route, req.body));
  } catch (err) {
    res.setHeader("Retry-After", String(RETRY_SECONDS));
    return respondInternalError(res, "idempotency", err as Error, {
      status: 503,
      publicMessage: "We couldn't check your Idempotency-Key, so nothing was started. Try again with the same key.",
      extra: { code: "idempotency_unavailable" },
    });
  }

  if (claim.kind === "different") {
    return res.status(422).json({ error: "This Idempotency-Key was already used for a different request. Use a new key for each new request.", code: "idempotency_key_reused" });
  }
  if (claim.kind === "running") {
    res.setHeader("Retry-After", String(claim.retryAfter));
    return res.status(409).json({ error: "The first request with this Idempotency-Key hasn't finished. Try again after the Retry-After header.", code: "idempotency_in_progress" });
  }
  if (claim.kind === "replay") {
    res.setHeader("Idempotency-Replayed", "true");
    return res.status(claim.answer.status).json({ ...claim.answer.body, ...options.fromRequest });
  }

  let answer: Answer | null;
  try {
    answer = await run();
  } catch (err) {
    await releaseKey(db, id, claim.claimedAt);
    throw err;
  }
  if (!answer || answer.status < 200 || answer.status > 299) {
    await releaseKey(db, id, claim.claimedAt);
  } else {
    // Before it is sent, so a caller that has the answer can always have it again.
    const stored = Object.fromEntries(Object.entries(answer.body).filter(([field]) => options.store.includes(field)));
    await storeAnswer(db, id, claim.claimedAt, { status: answer.status, body: stored });
  }
  if (answer) res.status(answer.status).json(answer.body);
}

/** Deletes keys past their 24 hours. Before migration 182 there is nothing to delete. */
export async function deleteExpiredIdempotencyKeys(db: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const { count, error } = await db.from(TABLE).delete({ count: "exact" }).lt("created_at", new Date(now.getTime() - IDEMPOTENCY_KEEP_MS).toISOString());
  if (error) return { deleted: 0, error: isMissingSchemaError(error) ? null : error.message };
  return { deleted: count ?? 0, error: null };
}
