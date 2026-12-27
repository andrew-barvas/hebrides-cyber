// Finding wording to use again (migration 159). An entry says nothing about any
// customer: no evidence, and their systems and email addresses are taken out
// before it is saved. Names of people and companies can't be spotted this way, so
// the screen asks the person saving it to read it through.
import type { SupabaseClient } from "@supabase/supabase-js";
import { getDomain } from "tldts";
import { isMissingSchemaError } from "./dbErrors";
import type { Loaded } from "./engagementProgress";
import type { FindingSeverity } from "./findingsView";

export const MAX_LIBRARY = 500;
export type LibraryEntry = { id: string; title: string; severity: FindingSeverity; area: string | null; cvss_vector: string | null; business_impact: string; remediation: string };

const SYSTEM = "[the system]";
// The limits here and on the scheme below keep long text quick to check: without
// them every character starts another read to the end.
const EMAIL = /[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+/gi;
const ADDRESS = /(?:https?:\/\/)?(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.]*\d)(?::\d+)?(?:[/?#][^\s"'<>)]*)?/gi;
/** Addresses that mean the same thing everywhere: this machine, any address, and the cloud metadata service. */
const GENERAL = /^(?:127\.|0\.0\.0\.0$|169\.254\.169\.254$)/;

/** `hosts` are the engagement's systems. Everything under the same domain counts as theirs. */
export function withoutCustomer(text: string, hosts: readonly string[]): string {
  const names = [...new Set(hosts.filter((h) => /[a-z]/i.test(h)).map((h) => getDomain(h, { allowPrivateDomains: true }) ?? h))];
  const cleaned = names.reduce((out, name) => {
    const theirs = new RegExp(String.raw`(?:[a-z][a-z0-9+-]{0,20}:\/\/)?(?<![a-z0-9_.-])(?:[a-z0-9_-]+\.)*${name.replace(/[.\\]/g, "\\$&")}(?![a-z0-9-]|\.[a-z0-9])(?::\d+)?(?:[/?#][^\s"'<>)]*)?`, "gi");
    return out.replace(theirs, SYSTEM);
  }, text.replace(EMAIL, "[an email address]"));
  return cleaned.replace(ADDRESS, (whole, ip: string) => (GENERAL.test(ip) || ip.split(".").some((n) => Number(n) > 255) ? whole : SYSTEM));
}

export function customerDetails(texts: readonly string[], hosts: readonly string[]): boolean {
  return texts.some((t) => withoutCustomer(t, hosts) !== t);
}

const COLUMNS = "id, title, severity, area, cvss_vector, business_impact, remediation";

/** In title order. Empty before migration 159. */
export async function listLibrary(admin: SupabaseClient): Promise<Loaded<LibraryEntry[]>> {
  const { data, error } = await admin.from("finding_library").select(COLUMNS).order("title", { ascending: true }).limit(MAX_LIBRARY);
  if (error) return isMissingSchemaError(error) ? { ok: true, data: [] } : { ok: false, error };
  return { ok: true, data: (data ?? []) as unknown as LibraryEntry[] };
}

/** Every system the engagement has ever listed, in scope or not. */
export async function everyHost(admin: SupabaseClient, engagementId: string): Promise<Loaded<string[]>> {
  const { data, error } = await admin.from("engagement_scope_hosts").select("host").eq("engagement_id", engagementId).limit(1000);
  if (error) return { ok: false, error };
  return { ok: true, data: ((data ?? []) as Array<{ host: string }>).map((h) => h.host) };
}
