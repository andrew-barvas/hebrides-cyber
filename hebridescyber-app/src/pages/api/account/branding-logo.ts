// The agency's own logo and name on the PDF reports it creates
// (subscriptions.brand_logo_url and brand_name).
//
// GET    the logo, for the Account and Partner pages
// POST   { dataUrl } a PNG or JPEG, and/or { brandName }
// DELETE no logo any more
//
// Session only, Agency and up, checked here (planGate). What counts as a logo
// is decided in clientLogos.ts, the same as for a client's. An old file is
// kept when the logo changes: emails already sent show it from there. Erasing
// the account deletes it.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { fetchLogo, logosAvailable, readLogo, storeLogo } from "@/lib/clientLogos";
import { planGate } from "@/lib/planAccess";
import { parseBody } from "@/lib/validate";

// 1 MB as base64, with room for the rest of the request.
export const config = { api: { bodyParser: { sizeLimit: "2mb" } } };

const MAX_BRAND_NAME_LENGTH = 80;
const bodySchema = z.object({
  dataUrl: z.string().min(1).optional(),
  brandName: z.string().max(MAX_BRAND_NAME_LENGTH, `brandName must be ${MAX_BRAND_NAME_LENGTH} characters or fewer`).optional(),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST" && req.method !== "DELETE") {
    res.setHeader("Allow", "GET, POST, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Branding can only be managed from a logged-in session, not with an API key." });
  }
  const gate = await planGate(supabaseAdmin, caller.ownerId, "agency");
  if (gate === "error") return res.status(500).json({ error: "Could not check your plan — try again." });
  if (gate === "denied") return res.status(403).json({ error: "White-label branding is an Agency-plan feature." });

  if (req.method === "GET") {
    const { data, error } = await supabaseAdmin.from("subscriptions").select("brand_logo_url").eq("owner", caller.ownerId).maybeSingle();
    if (error) return respondInternalError(res, "account/branding-logo", error);
    try {
      const file = data?.brand_logo_url ? await fetchLogo(caller.ownerId, data.brand_logo_url as string, "agency") : null;
      if (!file) return res.status(404).json({ error: "You have no logo saved." });
      if (!file.type) return res.status(415).json({ error: "This logo isn't a PNG or JPG, so reports leave it out. Choose a PNG or JPG version." });
      res.setHeader("Content-Type", file.type);
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Cache-Control", "private, no-store");
      return res.status(200).send(file.data);
    } catch (err) {
      return respondInternalError(res, "account/branding-logo", err as Error, { publicMessage: "Couldn't load the logo. Try again." });
    }
  }

  const update: { brand_logo_url?: string | null; brand_name?: string | null } = {};
  if (req.method === "DELETE") {
    update.brand_logo_url = null;
  } else {
    const parsed = parseBody(bodySchema, req.body, res);
    if (!parsed) return;
    const { dataUrl, brandName } = parsed;
    if (!dataUrl && brandName === undefined) return res.status(400).json({ error: "Provide dataUrl and/or brandName" });
    if (dataUrl) {
      if (!logosAvailable()) return res.status(503).json({ error: "Logos can't be stored on this server yet." });
      const read = await readLogo(dataUrl);
      if (!read.ok) return res.status(400).json({ error: read.error });
      try {
        update.brand_logo_url = await storeLogo(caller.ownerId, read.logo, "agency");
      } catch (err) {
        return respondInternalError(res, "account/branding-logo", err as Error, { publicMessage: "Couldn't save the logo. Try again." });
      }
    }
    // Empty clears it, back to our name.
    if (brandName !== undefined) update.brand_name = brandName.trim() || null;
  }

  const { data, error } = await supabaseAdmin.from("subscriptions").update(update).eq("owner", caller.ownerId).select("brand_logo_url, brand_name").single();
  if (error) return respondInternalError(res, "account/branding-logo", error);
  return res.status(200).json(data);
}
