// /api/account/terms: has this person accepted the Terms of Service in force?
//   GET   { version, updated, accepted, before }
//   POST  { version }  records it; 409 when the terms changed since the page loaded
//
// Session only: accepting the terms is something a person does, not an API key.
// Before migration 125 nobody is asked, because an answer couldn't be kept.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { recordTermsAcceptance, TERMS_UPDATED, TERMS_VERSION } from "@/lib/terms";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ version: z.string().max(40) });
const ROUTE = "account/terms";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Sign in to accept the terms. An API key can't." });

  const { data, error } = await supabaseAdmin.from("users").select("email, terms_version").eq("id", caller.ownerId).maybeSingle();
  if (error && !isMissingSchemaError(error)) return respondInternalError(res, ROUTE, error);

  if (req.method === "GET") {
    const version = (data?.terms_version as string | null | undefined) ?? null;
    return res.status(200).json({ version: TERMS_VERSION, updated: TERMS_UPDATED, accepted: Boolean(error) || version === TERMS_VERSION, before: version !== null });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (body.version !== TERMS_VERSION) return res.status(409).json({ error: "The terms have changed since you opened this page. Reload it to see the new ones." });

  const result = await recordTermsAcceptance(supabaseAdmin, { id: caller.ownerId, email: (data?.email as string | null | undefined) ?? null }, "prompt");
  if (!result.ok) return respondInternalError(res, ROUTE, result.error, { publicMessage: "We couldn't save that. Please try again." });
  return res.status(200).json({ accepted: true });
}
