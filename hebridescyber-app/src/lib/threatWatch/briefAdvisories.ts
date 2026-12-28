// The advisories the daily brief announces (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md):
// public advisories first published on the whole UTC day before the brief's date, only while the
// pages are on, so a permanent blog post never links to a page that 404s. A failed read never
// stops the brief: it publishes without the section, and the warning names no advisory.
import type { SupabaseClient } from "@supabase/supabase-js";
import { previousUtcDay } from "../newsletter";
import { listAdvisoriesFirstPublishedBetween, publicAdvisoriesEnabled, type AdvisoryLink } from "./publicAdvisories";

export async function newAdvisoriesForBrief(
  supabase: SupabaseClient,
  date: string,
  warn: (message: string) => void = console.warn,
  env: Record<string, string | undefined> = process.env
): Promise<AdvisoryLink[]> {
  try {
    if (!(await publicAdvisoriesEnabled(supabase, env))) return [];
    const { fromIso, toIso } = previousUtcDay(date);
    const result = await listAdvisoriesFirstPublishedBetween(supabase, fromIso, toIso);
    if (result.ok) return result.value;
    warn("Couldn't read new advisories for the daily brief; publishing without that section.");
  } catch {
    warn("Couldn't check new advisories for the daily brief; publishing without that section.");
  }
  return [];
}
