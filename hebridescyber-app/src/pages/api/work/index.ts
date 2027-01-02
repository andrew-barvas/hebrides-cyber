// GET /api/work — the work list (docs/WORK-LIST.md): open scan findings, threat
// exposures, penetration-test findings, software parts with known flaws and
// lookalike domains in one order, most urgent first.
//   ?view=todo|waiting  (default todo; waiting = fixed, not checked yet)
//   ?product=scan|threat|test|software|lookalike  ?assignee=me|unassigned|<person>  ?page=
// The signed-in owner's own account. Session only: it includes penetration-test
// findings, which an API key can't read either.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { workCaller } from "@/lib/workAccess";
import { filterWork, loadWorkList, workCounts } from "@/lib/workList";

const PAGE_SIZE = 50;
const query = z.object({
  view: z.enum(["todo", "waiting"]).default("todo"),
  product: z.enum(["scan", "threat", "test", "software", "lookalike"]).optional(),
  assignee: z.union([z.enum(["me", "unassigned"]), z.string().uuid()]).optional(),
  page: z.coerce.number().int().min(1).max(1000).default(1),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const me = await workCaller(req, res, "GET", await authenticateApiRequest(req), { max: 600, windowSeconds: 60 * 60 });
  if (!me) return;
  const parsed = query.safeParse(req.query);
  if (!parsed.success) return res.status(400).json({ error: "That filter isn't valid. Reload the page." });
  const { page, ...filter } = parsed.data;
  try {
    const list = await loadWorkList(supabaseAdmin, me);
    const matching = filterWork(list.items, filter, me);
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({
      items: matching.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE),
      counts: workCounts(list.items),
      matching: matching.length,
      page,
      pages: Math.max(1, Math.ceil(matching.length / PAGE_SIZE)),
      people: list.people,
      me,
      complete: list.complete,
      couldNotCheck: list.couldNotCheck,
    });
  } catch (err) {
    return respondInternalError(res, "work", err as Error, { publicMessage: "Could not load your work list." });
  }
}
