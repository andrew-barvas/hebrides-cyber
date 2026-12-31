// POST/GET/DELETE /api/account/api-spec — manages OpenAPI/Swagger specs
// stored against a target URL for spec-aware security testing (E-33).
//
// POST: accepts { target_url, spec_url } (URL to fetch) or
//       { target_url, spec_text } (JSON or YAML) or
//       { target_url, spec_content } (a JSON object). Validates that the spec
//       is a parseable OpenAPI 2/3 document and stores it.
// GET:  returns specs for the authenticated user.
// DELETE: removes a spec by id.
//
// Same pattern as connect-repo.ts/target-auth.ts: writes go through
// supabaseAdmin (service role) because the table's RLS is read-only from
// the browser, and the route does validation before writing.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { parseBody } from "@/lib/validate";
import { validateNoSsrf } from "@/lib/ownership";
import { getPublic } from "@/lib/publicOnly";
import { respondInternalError } from "@/lib/apiError";
import { MAX_SPEC_BYTES, parseSpecText } from "@/lib/apiSpecText";

// The page promises 5MB. Next.js stops at 1MB unless told, and text grows a
// little when it is put inside a request.
export const config = { api: { bodyParser: { sizeLimit: "7mb" } } };

const SPEC_FETCH_TIMEOUT_MS = 15_000;

const postBodySchema = z.union([
  z.object({
    target_url: z.string().url("target_url must be a valid URL"),
    spec_url: z.string().url("spec_url must be a valid URL"),
  }),
  z.object({
    target_url: z.string().url("target_url must be a valid URL"),
    spec_text: z.string().min(1).max(MAX_SPEC_BYTES, "The description can be 5MB at most"),
  }),
  z.object({
    target_url: z.string().url("target_url must be a valid URL"),
    spec_content: z.record(z.string(), z.unknown()).refine(
      (v) => Object.keys(v).length > 0,
      "spec_content must be a non-empty JSON object"
    ),
  }),
]);

const deleteBodySchema = z.object({
  id: z.string().uuid("id must be a valid UUID"),
});

type SpecFormat = "openapi3" | "openapi2" | "swagger";

/**
 * Detects the spec format and validates it has the minimum structure needed
 * for the scanner to do useful work (a `paths` object with at least one
 * entry). Deliberately lenient on everything else — we're a scanner, not
 * a spec linter, and rejecting a valid-but-unusual spec costs more than
 * accepting one that has slightly unusual structure.
 */
function detectFormat(spec: Record<string, unknown>): { format: SpecFormat; endpointCount: number } | { error: string } {
  const paths = spec.paths;
  if (!paths || typeof paths !== "object" || Array.isArray(paths)) {
    return { error: "Spec has no 'paths' object — not a valid OpenAPI/Swagger document." };
  }

  const endpointCount = Object.keys(paths).length;
  if (endpointCount === 0) {
    return { error: "Spec has an empty 'paths' object — no endpoints to test." };
  }

  if (typeof spec.openapi === "string" && spec.openapi.startsWith("3")) {
    return { format: "openapi3", endpointCount };
  }
  if (typeof spec.swagger === "string" && spec.swagger.startsWith("2")) {
    return { format: "openapi2", endpointCount };
  }
  // Fallback: if it has paths but no version key, treat it as openapi3 since
  // most modern specs are, and the scanner's path-walking logic is the same.
  if (typeof spec.openapi === "string" || typeof spec.swagger === "string") {
    return { format: "swagger", endpointCount };
  }
  return { error: "Spec must have an 'openapi' or 'swagger' top-level key." };
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST" && req.method !== "GET" && req.method !== "DELETE") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });

  // ---------- GET: list specs for this user ----------
  if (req.method === "GET") {
    const { data, error } = await supabaseAdmin
      .from("api_specs")
      .select("id, target_url, spec_format, source_url, created_at, updated_at, spec_content")
      .eq("owner", caller.ownerId)
      .order("updated_at", { ascending: false });

    if (error) return respondInternalError(res, "account/api-spec", error);

    // Return a summary rather than the full spec content to keep the
    // payload size reasonable — the scanner reads spec_content itself.
    const specs = (data ?? []).map((row) => {
      const content = row.spec_content as Record<string, unknown> | null;
      const paths = content?.paths;
      const endpointCount = paths && typeof paths === "object" && !Array.isArray(paths)
        ? Object.keys(paths).length
        : 0;
      return {
        id: row.id,
        target_url: row.target_url,
        spec_format: row.spec_format,
        source_url: row.source_url,
        endpoint_count: endpointCount,
        created_at: row.created_at,
        updated_at: row.updated_at,
      };
    });

    return res.status(200).json({ specs });
  }

  // ---------- DELETE: remove by id ----------
  if (req.method === "DELETE") {
    const parsed = parseBody(deleteBodySchema, req.body, res);
    if (!parsed) return;

    const { error } = await supabaseAdmin
      .from("api_specs")
      .delete()
      .eq("id", parsed.id)
      .eq("owner", caller.ownerId);

    if (error) return respondInternalError(res, "account/api-spec", error);
    return res.status(200).json({ ok: true });
  }

  // ---------- POST: import a spec ----------
  const parsed = parseBody(postBodySchema, req.body, res);
  if (!parsed) return;

  const { target_url } = parsed;
  let specContent: Record<string, unknown>;
  let sourceUrl: string | null = null;

  if ("spec_url" in parsed) {
    // Fetch the spec from a URL
    sourceUrl = parsed.spec_url;
    // The server fetches this URL on the caller's behalf, so it gets the same
    // SSRF guard as every scan target: no private/loopback/link-local hosts
    // (cloud metadata included), and no following redirects — a public URL
    // that 302s to an internal one would otherwise walk straight past the check.
    try {
      await validateNoSsrf(parsed.spec_url);
    } catch (err) {
      return res.status(400).json({ error: `Invalid spec_url: ${(err as Error).message}` });
    }
    try {
      // Connects only to an address it has checked: the name could lead
      // somewhere else by the time it is used.
      const reply = await getPublic(parsed.spec_url, {
        headers: { Accept: "application/json, application/yaml, */*" },
        timeoutMs: SPEC_FETCH_TIMEOUT_MS,
        maxBytes: MAX_SPEC_BYTES,
      });
      if (reply.status >= 300 && reply.status < 400) {
        return res.status(400).json({ error: "spec_url redirected — use the final URL of the spec directly." });
      }
      if (reply.status < 200 || reply.status >= 300) {
        return res.status(400).json({ error: `Could not fetch spec: HTTP ${reply.status} from ${parsed.spec_url}` });
      }
      if (reply.tooLarge) {
        return res.status(400).json({ error: `Spec exceeds ${MAX_SPEC_BYTES / 1024 / 1024}MB size limit.` });
      }

      const read = parseSpecText(reply.text);
      if (!read.ok) return res.status(400).json({ error: read.error });
      specContent = read.spec;
    } catch (err) {
      return res.status(400).json({ error: `Could not fetch spec: ${(err as Error).message}` });
    }
  } else if ("spec_text" in parsed) {
    const read = parseSpecText(parsed.spec_text);
    if (!read.ok) return res.status(400).json({ error: read.error });
    specContent = read.spec;
  } else {
    specContent = parsed.spec_content;
  }

  // Validate the spec structure
  const detection = detectFormat(specContent);
  if ("error" in detection) {
    return res.status(400).json({ error: detection.error });
  }

  // Upsert: one spec per (owner, target_url). Importing again for the same
  // target replaces the previous spec rather than accumulating duplicates.
  const { data: existing, error: readError } = await supabaseAdmin
    .from("api_specs")
    .select("id")
    .eq("owner", caller.ownerId)
    .eq("target_url", target_url)
    .maybeSingle();
  if (readError) return respondInternalError(res, "account/api-spec", readError);

  if (existing) {
    const { error } = await supabaseAdmin
      .from("api_specs")
      .update({
        spec_format: detection.format,
        spec_content: specContent,
        source_url: sourceUrl,
        updated_at: new Date().toISOString(),
      })
      .eq("id", existing.id);
    if (error) return respondInternalError(res, "account/api-spec", error);
  } else {
    const { error } = await supabaseAdmin
      .from("api_specs")
      .insert({
        owner: caller.ownerId,
        target_url,
        spec_format: detection.format,
        spec_content: specContent,
        source_url: sourceUrl,
      });
    if (error) return respondInternalError(res, "account/api-spec", error);
  }

  return res.status(200).json({
    ok: true,
    spec_format: detection.format,
    endpoint_count: detection.endpointCount,
  });
}
