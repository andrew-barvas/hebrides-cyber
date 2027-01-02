// Holds a whole scan to the customer's "never visit" list (leftOutPaths.ts).
//
// The worker runs each job inside leavingOut(). In there:
//   - fetch refuses a listed page, and each redirect to one, before asking for
//     it. The checks call plain fetch in many places, so fetch itself is changed
//     while such a job runs, as testPace.ts does. A refused request fails like
//     one with no answer, so its check is incomplete and nothing counts as fixed;
//   - the crawler doesn't follow a link to one (skipReason in crawler.ts);
//   - the browser is kept from loading one (keepBrowserOut);
//   - ZAP and katana are given the list, and a tool that can't be held to one
//     doesn't run (KEEPS_TO_LEFT_OUT in scanProfiles.ts).
import { AsyncLocalStorage } from "node:async_hooks";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Page } from "playwright";
import { isMissingSchemaError } from "./dbErrors";
import { leftOutPattern, matchesLeftOut, sameSiteHost } from "./leftOutPaths";
import { readAllRows } from "./pagedRead";
import { fetchByHop } from "./toolHalt";

/** `since`: when the list last gained an entry. */
export type LeftOut = { host: string; paths: string[]; since?: string | null };
const list = new AsyncLocalStorage<LeftOut>();

export class LeftOutError extends Error {
  constructor() {
    // No address: worker logs are public.
    super("this page is on the customer's list of pages never to visit");
    this.name = "LeftOutError";
  }
}

/** The list the current job is held to, if it has one. */
export const currentLeftOut = (): LeftOut | undefined => list.getStore();

/** Whether the current job must not ask for this address. */
export function isLeftOut(url: URL): boolean {
  const own = list.getStore();
  return own !== undefined && sameSiteHost(url.hostname, own.host) && matchesLeftOut(own.paths, url.href);
}

/** The list as one pattern for an outside program, or null when there is none. */
export function currentLeftOutPattern(): string | null {
  const own = list.getStore();
  return own ? leftOutPattern(own.host, own.paths) : null;
}

/** Runs `fn` held to the list. With no list, just runs it. */
export async function leavingOut<T>(own: LeftOut | null, fn: () => Promise<T>): Promise<T> {
  if (!own?.paths.length) return fn();
  const plain = globalThis.fetch;
  const held: typeof fetch = (input, init) =>
    list.getStore()
      ? fetchByHop(input, init, async (url, next) => {
          if (isLeftOut(url)) throw new LeftOutError();
          return plain(url, next);
        })
      : plain(input, init);
  globalThis.fetch = held;
  try {
    return await list.run(own, fn);
  } finally {
    if (globalThis.fetch === held) globalThis.fetch = plain;
  }
}

/**
 * Keeps a browser page (or a whole context) from loading a listed page. A
 * browser follows a redirect without asking, so where `start` leads is looked up
 * first. Throws LeftOutError when that is a listed page.
 */
export async function keepBrowserOut(page: Pick<Page, "route">, start: string): Promise<void> {
  if (!list.getStore()) return;
  const res = await fetch(start, { signal: AbortSignal.timeout(15_000) });
  await res.body?.cancel();
  const inJob = AsyncLocalStorage.bind((url: URL) => isLeftOut(url));
  await page.route((url) => inJob(url), (route) => route.abort());
}

/** The list for the site a job scans: every entry on any of the account's sites with the same host. */
export async function loadLeftOut(sb: SupabaseClient, ownerId: string, targetUrl: string): Promise<{ ok: true; leftOut: LeftOut | null } | { ok: false; error: string }> {
  if (!URL.canParse(targetUrl)) return { ok: true, leftOut: null };
  const host = new URL(targetUrl).hostname;
  const read = await readAllRows<{ id: string; target_url: string; never_visit: string[] | null; never_visit_since?: string | null }>(() => sb.from("monitored_targets").select("id, target_url, never_visit, never_visit_since").eq("owner", ownerId));
  // Before migration 215 nobody can have a list.
  if (!read.ok) return isMissingSchemaError(read.error) ? { ok: true, leftOut: null } : { ok: false, error: read.error.message };
  const rows = read.rows.filter((r) => r.never_visit?.length && URL.canParse(r.target_url) && sameSiteHost(new URL(r.target_url).hostname, host));
  if (rows.length === 0) return { ok: true, leftOut: null };
  const times = rows.map((r) => r.never_visit_since ?? null);
  // One list whose start we don't know leaves the whole start unknown.
  const since = times.includes(null) ? null : times.reduce((a, b) => (Date.parse(b!) > Date.parse(a!) ? b : a));
  return { ok: true, leftOut: { host, paths: [...new Set(rows.flatMap((r) => r.never_visit ?? []))], since } };
}
