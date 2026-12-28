// GET /threats/list.json: see src/lib/threatWatch/listDownload.ts.
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { listDownload } from "@/lib/threatWatch/listDownload";

export const dynamic = "force-dynamic";

export const GET = (request: Request) => listDownload(supabaseAdmin, request, "json");
