// /api/admin/threats — the admin Threats tab (docs/THREAT-WATCH.md §4.1).
//   GET  → { enabled, switches, threats, factsNote, engine } drafts (newest
//          KEV entry first), then published, then retired, each with its
//          sources, vendor score and whether it is exploited; factsNote says
//          why the vendor details are missing, if they are (§20.10); engine is
//          the exposure engine's last successful run and whether it is stale
//          (§10.3)
//   POST { draft } → 201 { id } a new curated draft (threat.drafted)
// Admins only. Works whether or not THREAT_WATCH_ENABLED is on, so the
// catalogue can be prepared before customers see it. Raw error text on
// purpose: admin-only, the owner's diagnostic (CLAUDE.md rule 31).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { parseBody } from "@/lib/validate";
import { threatDraftSchema } from "@/lib/threatWatch/catalogue";
import { THREAT_SWITCHES, THREAT_SWITCH_LABELS, readThreatSwitches, threatWatchEnabled } from "@/lib/threatWatch/config";
import { createDraft, listThreatsForAdmin } from "@/lib/threatWatch/store";
import { loadRunHealth, type RunHealth } from "@/lib/threatWatch/sourceFreshness";

const createSchema = z.object({ draft: threatDraftSchema }).strict();

/** The last run that worked of the exposure engine and of each source (§10.3), or null when it can't be read (before migration 093). */
async function runHealth(): Promise<{ engine: RunHealth | null; sources: RunHealth[] | null }> {
  const health = await loadRunHealth(supabaseAdmin).catch(() => null);
  return { engine: health?.find((h) => h.key === "answers") ?? null, sources: health?.filter((h) => h.key !== "answers") ?? null };
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });

  if (req.method === "GET") {
    const listed = await listThreatsForAdmin(supabaseAdmin);
    if (!listed.ok) return res.status(listed.status).json({ error: listed.error });
    const off = await readThreatSwitches(supabaseAdmin);
    return res.status(200).json({
      enabled: threatWatchEnabled(),
      switches: THREAT_SWITCHES.map((name) => ({ name, ...THREAT_SWITCH_LABELS[name], disabled: off?.has(name) ?? false })),
      switchesReadable: off !== null,
      threats: listed.threats,
      factsNote: listed.factsNote,
      ...(await runHealth()),
    });
  }

  if (req.method === "POST") {
    const body = parseBody(createSchema, req.body, res);
    if (!body) return;
    const created = await createDraft(supabaseAdmin, body.draft, adminId);
    if (!created.ok) return res.status(created.status).json({ error: created.error });
    return res.status(201).json({ id: created.id });
  }

  res.setHeader("Allow", "GET, POST");
  return res.status(405).json({ error: "Method not allowed" });
}
