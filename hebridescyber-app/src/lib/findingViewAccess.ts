// Who is asking for findings views, on which account: the caller's own, or
// with ?account= a team's they are on, in any role. Session only, as another
// account's findings are. Answers the request itself and returns null when
// they may not.
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin, type ApiCaller } from "./apiAuth";
import { respondInternalError } from "./apiError";
import { resolveFindingAccount } from "./findingAccess";
import type { ViewScope } from "./savedViews";
import { accountRole } from "./teamAccess";

export async function findingViewAccess(req: NextApiRequest, res: NextApiResponse, route: string, caller: ApiCaller | null): Promise<ViewScope | null> {
  if (!caller) {
    res.status(401).json({ error: "Unauthorized" });
    return null;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "Saved views are used from a logged-in session." });
    return null;
  }
  const account = await resolveFindingAccount(supabaseAdmin, caller, req.query.account, "view");
  if (!account.ok) {
    res.status(account.status).json({ error: account.error });
    return null;
  }
  try {
    const role = await accountRole(supabaseAdmin, caller.ownerId, account.ownerId);
    if (role) return { ownerId: account.ownerId, callerId: caller.ownerId, role };
    res.status(404).json({ error: "No such account on your teams." });
  } catch (err) {
    respondInternalError(res, route, err as Error);
  }
  return null;
}
