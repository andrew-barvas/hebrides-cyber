// Whether the site's header and footer link to /threats. The root layout asks on every page, so the
// answer is kept for a minute, shared by simultaneous requests, and never holds a page up: a slow or
// failed read hides the links. The pages themselves always read the switch.
import type { SupabaseClient } from "@supabase/supabase-js";
import { publicAdvisoriesEnabled } from "./publicAdvisories";

const TTL_MS = 60_000;
const TIMEOUT_MS = 1_000;

let cached: { at: number; shown: Promise<boolean> } | null = null;

/** Tests only. */
export function clearAdvisoryNavCache(): void {
  cached = null;
}

async function read(supabase: SupabaseClient): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const tooSlow = new Promise<boolean>((resolve) => {
    timer = setTimeout(() => resolve(false), TIMEOUT_MS);
  });
  try {
    return await Promise.race([publicAdvisoriesEnabled(supabase), tooSlow]);
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

export function showAdvisoryLinks(supabase: SupabaseClient): Promise<boolean> {
  if (!cached || Date.now() - cached.at >= TTL_MS) cached = { at: Date.now(), shown: read(supabase) };
  return cached.shown;
}
