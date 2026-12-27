// GET /threats/csaf/hc-<slug>.json: one of our own advisories in CSAF 2.0
// (src/lib/threatWatch/csaf.ts). On whenever the advisory's page is.
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { advisoryVersions, csafDocument, slugFromCsafFile } from "@/lib/threatWatch/csaf";
import { loadPublicAdvisory } from "@/lib/threatWatch/publicAdvisories";
import { publicSwitches } from "@/lib/threatWatch/publicVulns";

export const dynamic = "force-dynamic";

const notFound = () => new Response("Not found", { status: 404 });
const unavailable = () => new Response("The advisory couldn't be loaded. Please try again later.", { status: 503, headers: { "Retry-After": "600", "Cache-Control": "no-store" } });

export async function GET(_request: Request, { params }: { params: Promise<{ file: string }> }): Promise<Response> {
  const slug = slugFromCsafFile((await params).file);
  if (!slug) return notFound();
  const on = await publicSwitches(supabaseAdmin);
  if (!on) return unavailable();
  if (!on.pages) return notFound();
  const advisory = await loadPublicAdvisory(supabaseAdmin, slug);
  if (!advisory.ok) return unavailable();
  if (!advisory.value) return notFound();
  try {
    const document = csafDocument(advisory.value, await advisoryVersions(supabaseAdmin, slug));
    return new Response(JSON.stringify(document, null, 2), { headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "public, max-age=300", "Access-Control-Allow-Origin": "*", "X-Content-Type-Options": "nosniff" } });
  } catch (err) {
    console.error("[threats/csaf]", (err as Error).message);
    return unavailable();
  }
}
