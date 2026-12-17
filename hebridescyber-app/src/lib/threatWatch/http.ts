// Shared by the customer /api/threats routes, in this order: the feature flag
// and method (threatBoardOpen), then the route authenticates the caller itself
// (so the LIVE-1 rate-limit-coverage check sees it), then the session, the
// plan gate (§14: every paid plan) and the board kill switch (threatBoardGate).
// Each answers the request itself and returns false when the caller may not
// see the board.
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin, type ApiCaller } from "../apiAuth";
import { respondInternalError } from "../apiError";
import { asRegisterRole, type RegisterRole } from "../assetRegister/access";
import { resolveFindingAccount } from "../findingAccess";
import { planGate } from "../planAccess";
import { accountRole, roleCanAct } from "../teamAccess";
import { isMissingSchemaError } from "../dbErrors";
import { THREAT_BOARD_TIER, THREAT_EXPOSURES_TIER, THREAT_PORTFOLIO_TIER, readThreatSwitches, threatWatchEnabled } from "./config";

export const BOARD_PAUSED = "The threat board is paused for a moment. Try again later.";

export function threatBoardOpen(req: NextApiRequest, res: NextApiResponse, methods: readonly string[] = ["GET"]): boolean {
  // Flag off: the route doesn't exist yet (§10.4).
  if (!threatWatchEnabled()) {
    res.status(404).json({ error: "Not found" });
    return false;
  }
  if (!methods.includes(req.method ?? "")) {
    res.setHeader("Allow", methods.join(", "));
    res.status(405).json({ error: "Method not allowed" });
    return false;
  }
  return true;
}

/**
 * Whose threats a request is about: the caller's own, or with `?account=` a
 * team's they're on (any role may read, §6.2). Answers 404 for an account
 * they can't see. Call after authenticating, before threatBoardGate.
 */
export async function threatAccount(req: NextApiRequest, res: NextApiResponse, caller: ApiCaller | null): Promise<string | null> {
  if (!caller) return "";
  const account = await resolveFindingAccount(supabaseAdmin, caller, req.query.account, "view");
  if (account.ok) return account.ownerId;
  res.status(account.status).json({ error: account.status === 404 ? account.error : "You can't view that account's threats." });
  return null;
}

/** `ownerId` is the account being looked at, whose plan decides. Defaults to the caller's own. */
export async function threatBoardGate(res: NextApiResponse, route: string, caller: ApiCaller | null, ownerId?: string): Promise<boolean> {
  if (!caller) {
    res.status(401).json({ error: "Missing or invalid Authorization header" });
    return false;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "The threat board is only available from a logged-in session." });
    return false;
  }
  const gate = await planGate(supabaseAdmin, ownerId || caller.ownerId, THREAT_BOARD_TIER);
  if (gate === "error") {
    respondInternalError(res, route, { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
    return false;
  }
  if (gate === "denied") {
    res.status(403).json({ error: "The threat board is on every paid plan.", code: "plan_required" });
    return false;
  }
  // An unreadable switch table leaves the board on: the threats are public information.
  const off = await readThreatSwitches(supabaseAdmin);
  if (off?.has("threat_watch.board")) {
    res.status(503).json({ error: BOARD_PAUSED, code: "paused" });
    return false;
  }
  return true;
}

/**
 * After threatBoardGate: the per-asset "Am I affected?" rows are Pro and up
 * (§14). Basic sees the board and its own counts; this answers 403
 * plan_required, which the page turns into an upgrade note.
 */
export async function threatExposuresGate(res: NextApiResponse, route: string, ownerId: string): Promise<boolean> {
  const gate = await planGate(supabaseAdmin, ownerId, THREAT_EXPOSURES_TIER);
  if (gate === "error") {
    respondInternalError(res, route, { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
    return false;
  }
  if (gate === "denied") {
    res.status(403).json({ error: "Per-host answers with evidence are on Pro and above.", code: "plan_required" });
    return false;
  }
  return true;
}

/**
 * The gate for /api/threats/portfolio: threatBoardGate, then Agency on the
 * caller's own plan. Being on clients' teams isn't enough by itself.
 */
export async function threatPortfolioGate(res: NextApiResponse, route: string, caller: ApiCaller | null): Promise<boolean> {
  if (!(await threatBoardGate(res, route, caller)) || !caller) return false;
  const gate = await planGate(supabaseAdmin, caller.ownerId, THREAT_PORTFOLIO_TIER);
  if (gate === "ok") return true;
  if (gate === "error") respondInternalError(res, route, { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
  else res.status(403).json({ error: "Seeing every client's threats together is part of the Agency plan.", code: "plan_required" });
  return false;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type ExposureAccess = {
  callerId: string;
  ownerId: string;
  /** The caller's role on the account: "owner", or their team role. */
  role: string;
  canAct: boolean;
  exposure: { id: string; threatId: string };
};

/**
 * The gate for /api/threats/exposures/[id]/*: a logged-in session, an
 * exposure on the caller's own account or a team they're on, the board
 * switch, and Pro on the account that owns it. `need: "act"` also wants the
 * owner, a team admin or a developer (§6.2). An exposure the caller can't see
 * answers 404, never 403. Answers the request itself and returns null when
 * access is refused.
 */
export async function threatExposureAccess(req: NextApiRequest, res: NextApiResponse, route: string, caller: ApiCaller | null, need: "view" | "act"): Promise<ExposureAccess | null> {
  if (!caller) {
    res.status(401).json({ error: "Missing or invalid Authorization header" });
    return null;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "The fix tracker is only available from a logged-in session." });
    return null;
  }
  const notFound = () => {
    res.status(404).json({ error: "Exposure not found" });
    return null;
  };
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return notFound();
  const { data, error } = await supabaseAdmin.from("threat_exposures").select("id, owner, threat_id").eq("id", id).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) res.status(503).json({ error: "Exposure checks aren't available yet." });
    else respondInternalError(res, route, error);
    return null;
  }
  const row = data as { id: string; owner: string; threat_id: string } | null;
  if (!row) return notFound();
  let role: string | null;
  try {
    role = await accountRole(supabaseAdmin, caller.ownerId, row.owner);
  } catch (err) {
    respondInternalError(res, route, err as Error);
    return null;
  }
  if (!role) return notFound();
  if (!(await threatBoardGate(res, route, caller, row.owner))) return null;
  if (!(await threatExposuresGate(res, route, row.owner))) return null;
  const canAct = roleCanAct(role);
  if (need === "act" && !canAct) {
    res.status(403).json({ error: "Your team role can read this but not change it." });
    return null;
  }
  return { callerId: caller.ownerId, ownerId: row.owner, role, canAct, exposure: { id: row.id, threatId: row.threat_id } };
}

export type AccountAccess = { callerId: string; ownerId: string; role: RegisterRole; canAct: boolean };

/**
 * The gate for the routes about a whole account's exposures (the cross-threat
 * list, saved views, bulk actions, tags, coverage): a logged-in session, the
 * caller's own account or with `?account=` a team's they're on, the board
 * switch, and Pro on the account being looked at. `need: "act"` also wants
 * the owner, a team admin or a developer. Answers the request itself and
 * returns null when access is refused.
 */
export async function threatAccountAccess(req: NextApiRequest, res: NextApiResponse, route: string, caller: ApiCaller | null, need: "view" | "act"): Promise<AccountAccess | null> {
  const ownerId = await threatAccount(req, res, caller);
  if (ownerId === null || !(await threatBoardGate(res, route, caller, ownerId)) || !caller) return null;
  if (!(await threatExposuresGate(res, route, ownerId))) return null;
  let role: string | null;
  try {
    role = await accountRole(supabaseAdmin, caller.ownerId, ownerId);
  } catch (err) {
    respondInternalError(res, route, err as Error);
    return null;
  }
  if (!role) {
    res.status(404).json({ error: "No such account on your teams." });
    return null;
  }
  const canAct = roleCanAct(role);
  if (need === "act" && !canAct) {
    res.status(403).json({ error: "Your team role can read this but not change it." });
    return null;
  }
  return { callerId: caller.ownerId, ownerId, role: role === "owner" ? "owner" : asRegisterRole(role), canAct };
}

/** Send a library failure: 500s go through respondInternalError, the rest as they are. */
export function respondFailure(res: NextApiResponse, route: string, f: { status: number; error: string; code?: string; retryAfterSeconds?: number }) {
  if (f.status === 500) return respondInternalError(res, route, { message: f.error });
  if (f.retryAfterSeconds) res.setHeader("Retry-After", String(f.retryAfterSeconds));
  return res.status(f.status).json({ error: f.error, ...(f.code ? { code: f.code } : {}), ...(f.retryAfterSeconds ? { retryAfterSeconds: f.retryAfterSeconds } : {}) });
}
