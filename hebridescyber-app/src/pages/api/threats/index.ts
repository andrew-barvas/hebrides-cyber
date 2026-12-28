// /api/threats — Threat Watch's board (docs/THREAT-WATCH.md §3.1, phase 1).
// Every paid plan, session only, behind THREAT_WATCH_ENABLED (404 when off).
//   GET → { threats: ThreatCard[], check } every published threat, newest first,
//         from its published snapshot (src/lib/threatWatch/board.ts), each
//         with the caller's yourStatus counts (phase 2) and the threats that
//         affect them pinned first
//         check: when the exposure check last finished, and whether it is late
//   ?account=<owner id>: a team's board, for anyone on that team
// 503 { code: "paused" } while the board's kill switch is off.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadBoard } from "@/lib/threatWatch/board";
import { readCustomerCheckRun } from "@/lib/threatWatch/watermark";
import { threatAccount, threatBoardGate, threatBoardOpen } from "@/lib/threatWatch/http";

const ROUTE = "threats";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  const ownerId = await threatAccount(req, res, caller);
  if (ownerId === null || !(await threatBoardGate(res, ROUTE, caller, ownerId))) return;
  const [board, check] = await Promise.all([loadBoard(supabaseAdmin, ownerId), readCustomerCheckRun(supabaseAdmin)]);
  if (!board.ok) {
    if (board.status === 503) return res.status(503).json({ error: "The threat board isn't available yet." });
    return respondInternalError(res, ROUTE, { message: board.error });
  }
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ threats: board.threats, check });
}
