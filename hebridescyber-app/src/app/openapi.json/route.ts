// /openapi.json: the public contract for /api/v1 (src/lib/apiContract/openapi.ts).
// The same for everyone and changed only by a deploy, so it's built with the site.
import { buildOpenApi } from "@/lib/apiContract/openapi";

export const dynamic = "force-static";

export function GET() {
  return Response.json(buildOpenApi(process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk"), {
    headers: { "Cache-Control": "public, max-age=3600" },
  });
}
