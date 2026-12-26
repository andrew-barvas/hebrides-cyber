// GET /api/threats/exposures/options — what the filter bar and the bulk
// actions can offer: the published threats, the account's tags and people,
// and what this person may do (docs/THREAT-WATCH.md §3.8).
//   ?account=<owner id> for a team's
//   → { threats, tags, people, viewerId, rights }
// Null for a list that couldn't be read, so the page can say so. Session
// only, Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { canEditField, canViewKind } from "@/lib/assetRegister/access";
import { canManageTags, canTagAssets, listTags } from "@/lib/assetRegister/tags";
import { loadAssignees } from "@/lib/findingAssignments";
import { threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";

const ROUTE = "threats/exposures/options";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "view");
  if (!access) return;
  const [threats, tags, people] = await Promise.all([
    supabaseAdmin.from("threats").select("slug, name").eq("status", "published").order("name", { ascending: true }).limit(500),
    listTags(supabaseAdmin, access.ownerId),
    loadAssignees(supabaseAdmin, access.ownerId),
  ]);
  if (threats.error) console.error(`[${ROUTE}] threats couldn't be read: ${threats.error.message}`);
  if (!tags.ok && tags.status !== 503) console.error(`[${ROUTE}] tags couldn't be read: ${tags.error}`);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({
    threats: threats.error ? null : threats.data,
    tags: tags.ok ? tags.tags : null,
    people: people.ok ? people.assignees : null,
    viewerId: access.callerId,
    rights: {
      act: access.canAct,
      tag: canTagAssets(access.role),
      manageTags: canManageTags(access.role),
      context: canEditField(access.role, "criticality"),
      // A device's details and tags are the account owner's alone.
      devices: canViewKind(access.role, "device"),
    },
  });
}
