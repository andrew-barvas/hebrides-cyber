// Reads the Agency portfolio report's threat section (portfolioSection.ts
// draws it), behind the flag. The route has already checked the Agency plan.
// A read that failed says so; it never drops the section.
import type { SupabaseClient } from "@supabase/supabase-js";
import { threatWatchEnabled } from "./config";
import { loadPortfolio, loadPortfolioMetrics } from "./portfolio";
import type { PortfolioSection } from "./portfolioSection";
import type { PortfolioScope } from "./portfolioView";

export async function loadPortfolioSection(supabase: SupabaseClient, callerId: string, scope: PortfolioScope, now: Date = new Date()): Promise<PortfolioSection> {
  if (!threatWatchEnabled()) return null;
  try {
    const [portfolio, metrics] = await Promise.all([
      loadPortfolio(supabase, callerId, { now, scope }),
      loadPortfolioMetrics(supabase, callerId, { now, scope }).catch((err: Error) => {
        console.error(`[threatWatch] portfolio report metrics: ${err.message}`);
        return null;
      }),
    ]);
    return { ok: true, scope, portfolio, metrics };
  } catch (err) {
    console.error(`[threatWatch] portfolio report: ${(err as Error).message}`);
    return { ok: false };
  }
}

/** Whether the section is worth sending without any sites: it has clients, or has to say they couldn't be read. */
export const sectionStandsAlone = (s: PortfolioSection): boolean => Boolean(s?.ok && (!s.portfolio.clientsRead || s.portfolio.clients.some((c) => !c.own)));
