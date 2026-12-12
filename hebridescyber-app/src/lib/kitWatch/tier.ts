// Who may use Kit Watch, importable from client code (job.ts is server-only).
//
// PACKAGING IS UNDECIDED (owner decision, OT item): Kit Watch may become a
// Basic retention feature or a paid add-on. Every gate reads this constant,
// so that decision changes one line here, not the routes or the page.
import type { PlanTier } from "@/lib/planAccess";

export const KIT_WATCH_TIER: PlanTier = "pro";
