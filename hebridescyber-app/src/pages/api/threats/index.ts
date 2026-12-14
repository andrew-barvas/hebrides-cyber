// /api/threats — Threat Watch's board (docs/THREAT-WATCH.md §3.1, phase 1).
// Every paid plan, session only, behind THREAT_WATCH_ENABLED (404 when off).
//   GET → { threats: ThreatCard[] } every published threat, newest first,
//         from its published snapshot (src/lib/threatWatch/board.ts)
// 503 { code: "paused" } while the board's kill switch is off.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadBoard } from "@/lib/threatWatch/board";
import { threatBoardGate, threatBoardOpen } from "@/lib/threatWatch/http";

const ROUTE = "threats";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  if (!(await threatBoardGate(res, ROUTE, await authenticateApiRequest(req)))) return;
  const board = await loadBoard(supabaseAdmin);
  if (!board.ok) {
    if (board.status === 503) return res.status(503).json({ error: "The threat board isn't available yet." });
    return respondInternalError(res, ROUTE, { message: board.error });
  }
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ threats: board.threats });
}
