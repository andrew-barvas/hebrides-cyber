// Reads the account's summary: GET /api/v1/summary and the assistant's
// account_summary (src/lib/assistant) both use it. Apart from apiSummary.ts so
// the API contract can import that file's names without the database code.
import type { SupabaseClient } from "@supabase/supabase-js";
import { apiSummary } from "./apiSummary";
import { loadPulse } from "./pulse";
import { loadPulseTrend } from "./pulseHistory";

export async function loadApiSummary(sb: SupabaseClient, ownerId: string): Promise<ReturnType<typeof apiSummary>> {
  const [pulse, trend] = await Promise.all([
    loadPulse(sb, ownerId),
    loadPulseTrend(sb, ownerId).catch((err: Error) => {
      console.error("[summary] trend could not be read:", err.message);
      return "error" as const;
    }),
  ]);
  return apiSummary(pulse, trend);
}
