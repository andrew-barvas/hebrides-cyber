// Shared by the customer /api/threats routes, in this order: the feature flag
// and method (threatBoardOpen), then the route authenticates the caller itself
// (so the LIVE-1 rate-limit-coverage check sees it), then the session, the
// plan gate (§14: every paid plan) and the board kill switch (threatBoardGate).
// Each answers the request itself and returns false when the caller may not
// see the board.
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin, type ApiCaller } from "../apiAuth";
import { respondInternalError } from "../apiError";
import { planGate } from "../planAccess";
import { THREAT_BOARD_TIER, THREAT_EXPOSURES_TIER, readThreatSwitches, threatWatchEnabled } from "./config";

export const BOARD_PAUSED = "The threat board is paused for a moment. Try again later.";

export function threatBoardOpen(req: NextApiRequest, res: NextApiResponse): boolean {
  // Flag off: the route doesn't exist yet (§10.4).
  if (!threatWatchEnabled()) {
    res.status(404).json({ error: "Not found" });
    return false;
  }
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    res.status(405).json({ error: "Method not allowed" });
    return false;
  }
  return true;
}

export async function threatBoardGate(res: NextApiResponse, route: string, caller: ApiCaller | null): Promise<boolean> {
  if (!caller) {
    res.status(401).json({ error: "Missing or invalid Authorization header" });
    return false;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "The threat board is only available from a logged-in session." });
    return false;
  }
  const gate = await planGate(supabaseAdmin, caller.ownerId, THREAT_BOARD_TIER);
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
