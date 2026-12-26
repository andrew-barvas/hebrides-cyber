// GET /api/admin/encryption-keys: a short code for each key that protects stored
// credentials, as this website has them, so the owner can check they match the
// ones GitHub's jobs have before removing one (docs/RUNBOOK.md 7.4). Never the keys.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin } from "@/lib/adminAuth";
import { keyCodes, secondKeyState } from "@/lib/credentialEncryption";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });
  if (!(await requireAdmin(req))) return res.status(403).json({ error: "Admin access required" });
  return res.status(200).json({ ...keyCodes(), secondState: secondKeyState() });
}
