// /api/asset-register/bulk — one change to many assets (docs/ASSET-REGISTER.md §8.3).
//   GET                → { editable, people }: what this person may change, and who can look after an asset
//   POST { ids, edit } → { results: [{ id, ok, changed?, error? }] }, up to 25 at a time
//   ?account=<owner id>  a team member working on that owner's register
// Each asset is saved by editAsset, so its role rules, history and audit row
// are those of editing it by hand, and one refusal doesn't stop the rest.
// Hidden (404) while ASSET_REGISTER_ENABLED is off.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { canEditAny, editableFields } from "@/lib/assetRegister/access";
import { BULK_BATCH, BULK_MAX } from "@/lib/assetRegister/bulkLimits";
import { assetEditSchema } from "@/lib/assetRegister/edit";
import { firstQueryValue, REGISTER_READ_POLICY, resolveRegisterContext } from "@/lib/assetRegister/http";
import { editAsset, loadTeamPeople } from "@/lib/assetRegister/service";
import { chunk } from "@/lib/pagedRead";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";

const ROUTE = "asset-register/bulk";
// Ten of the largest selections an hour.
const SAVE_POLICY = { max: (10 * BULK_MAX) / BULK_BATCH, windowSeconds: 60 * 60 };
/** Assets saved at once within a request. */
const AT_ONCE = 5;

const bodySchema = z.object({
  ids: z.array(z.string().uuid()).min(1).max(BULK_BATCH),
  // Only what makes sense for many at once: a name or a note belongs to one asset.
  edit: assetEditSchema
    .pick({ criticality: true, environment: true, status: true, responsible_user: true, responsible_name: true })
    .strict()
    .refine((e) => Object.values(e).some((v) => v !== undefined), { message: "Choose something to change." }),
});

type Result = { id: string; ok: boolean; changed?: boolean; error?: string };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  const saving = req.method === "POST";

  const limit = await checkRateLimit(caller.ownerId, saving ? "asset-register-bulk" : "asset-register-read", saving ? SAVE_POLICY : REGISTER_READ_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many changes. Please try again later." });
  }
  const ctx = await resolveRegisterContext(supabaseAdmin, res, ROUTE, caller.ownerId, firstQueryValue(req.query.account));
  if (!ctx) return;
  if (!canEditAny(ctx.role)) return res.status(403).json({ error: "Your team role can't change the asset register." });
  res.setHeader("Cache-Control", "no-store");

  if (!saving) {
    const people = await loadTeamPeople(supabaseAdmin, ctx.ownerId);
    if (!people) return respondInternalError(res, ROUTE, { message: "team lookup failed" }, { publicMessage: "Could not load your team." });
    return res.status(200).json({ editable: editableFields(ctx.role), people });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const now = new Date();
  const results: Result[] = [];
  for (const group of chunk([...new Set(body.ids)], AT_ONCE)) {
    results.push(
      ...(await Promise.all(
        group.map(async (id): Promise<Result> => {
          const r = await editAsset(supabaseAdmin, { ownerId: ctx.ownerId, actorId: caller.ownerId, id, role: ctx.role, edit: body.edit, now });
          if (r.ok) return { id, ok: true, changed: r.value.changed };
          if (r.status < 500) return { id, ok: false, error: r.error };
          console.error(`[${ROUTE}] not saved:`, r.error, r.cause?.message);
          return { id, ok: false, error: "This one couldn't be saved. Please try it again." };
        }),
      )),
    );
  }
  return res.status(200).json({ results });
}
