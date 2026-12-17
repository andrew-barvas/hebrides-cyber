// /api/admin/threats/[id] — one threat in the admin editor.
//   GET → { threat, draft, cves, versions, problems, safeCheckAllowlist,
//         facts, factsNote } facts is what each vendor advisory says about the
//         threat's CVEs (§20.10): for the curator, never in a published version
//   PUT { draft } → { ok: true } saves the draft rows. Customers keep seeing
//       the last published version until the next publish.
// Admins only; raw error text on purpose (rule 31).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { parseBody } from "@/lib/validate";
import { SAFE_CHECK_ALLOWLIST, THREAT_ID_RE as UUID_RE, publishProblems, threatDraftSchema } from "@/lib/threatWatch/catalogue";
import { loadAdvisoryFacts } from "@/lib/threatWatch/advisoryFactsStore";
import { loadThreatForAdmin, saveDraft } from "@/lib/threatWatch/store";

const saveSchema = z.object({ draft: threatDraftSchema }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(400).json({ error: "id must be a threat id" });

  if (req.method === "GET") {
    const loaded = await loadThreatForAdmin(supabaseAdmin, id);
    if (!loaded.ok) return res.status(loaded.status).json({ error: loaded.error });
    const facts = await loadAdvisoryFacts(
      supabaseAdmin,
      loaded.cves.map((c) => c.cve_id)
    );
    return res.status(200).json({
      threat: loaded.row,
      draft: loaded.draft,
      cves: loaded.cves,
      versions: loaded.versions,
      problems: publishProblems(loaded.draft),
      safeCheckAllowlist: SAFE_CHECK_ALLOWLIST,
      facts: facts.rows,
      factsNote: facts.note,
    });
  }

  if (req.method === "PUT") {
    const body = parseBody(saveSchema, req.body, res);
    if (!body) return;
    const saved = await saveDraft(supabaseAdmin, id, body.draft);
    if (!saved.ok) return res.status(saved.status).json({ error: saved.error });
    return res.status(200).json({ ok: true, problems: publishProblems(body.draft) });
  }

  res.setHeader("Allow", "GET, PUT");
  return res.status(405).json({ error: "Method not allowed" });
}
