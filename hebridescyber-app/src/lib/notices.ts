// The notices list in the app (PL-13, migration 188): the alerts we already
// send, kept where a person can find them again.
//
// Whoever sends an alert records it here, once: when it goes, for a sender that
// tries again after a failure, and whether or not it went for one that doesn't.
// So a lost email can still be read here, and a retry isn't listed twice.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import type { NoticeKind } from "./noticeKinds";
import { forPublicLog } from "./publicLog";
import { readViewableAccounts } from "./teamAccess";

export const NOTICE_RETENTION_DAYS = 90;
export const NOTICE_PAGE = 30;
const TITLE_MAX = 200;

export type NewNotice = {
  /** The account it is about. */
  owner: string;
  /** Who it is for, by user id. The owner, unless said otherwise. */
  people?: readonly string[];
  kind: NoticeKind;
  /** One line. No finding's detail, address or note: those stay behind the link. */
  title: string;
  /** The page to open, or null when the person has none to open. */
  path: `/${string}` | null;
};

/** The page a link of ours opens, without the site's address. */
export const sitePath = (url: string): `/${string}` => {
  const { pathname, search, hash } = new URL(url, "https://www.hebridescyber.co.uk");
  return `${pathname}${search}${hash}` as `/${string}`;
};

/** Never throws, and never holds up the alert it records. */
export async function recordNotice(db: SupabaseClient, { owner, people = [owner], kind, title, path }: NewNotice): Promise<void> {
  try {
    const line = title.replace(/\s+/g, " ").trim();
    const rows = [...new Set(people)].map((person) => ({ person, owner, kind, title: line.length > TITLE_MAX ? `${line.slice(0, TITLE_MAX - 1)}…` : line, path }));
    if (rows.length === 0) return;
    const { error } = await db.from("notices").insert(rows);
    // Workers can run in the minutes before the migration is applied.
    if (error && !isMissingSchemaError(error)) throw new Error(error.message);
  } catch (err) {
    console.error(`[notices] a ${kind} notice wasn't saved:`, forPublicLog((err as Error).message));
  }
}

export type Notice = { id: string; kind: string; title: string; path: string | null; created_at: string; read: boolean; /** Whose account it is about, when it isn't the reader's own. */ account: string | null };

/** The accounts this person may see now, with a name for the ones that aren't theirs. Throws when it can't tell. */
async function visibleAccounts(db: SupabaseClient, person: string): Promise<Map<string, string | null>> {
  const teams = await readViewableAccounts(db, person);
  if (!teams.ok) throw new Error(`could not read the teams: ${teams.error}`);
  return new Map([[person, null], ...teams.accounts.map((a): [string, string] => [a.ownerId, a.email ?? "a team you're on"])]);
}

async function countUnread(db: SupabaseClient, person: string, owners: string[]): Promise<number> {
  const { count, error } = await db.from("notices").select("id", { count: "exact", head: true }).eq("person", person).in("owner", owners).is("read_at", null);
  if (error) throw new Error(`could not count the notices: ${error.message}`);
  return count ?? 0;
}

export async function unreadNotices(db: SupabaseClient, person: string): Promise<number> {
  return countUnread(db, person, [...(await visibleAccounts(db, person)).keys()]);
}

export async function listNotices(db: SupabaseClient, person: string, opts: { unread?: boolean; kinds?: readonly string[]; before?: string } = {}): Promise<{ notices: Notice[]; unread: number; more: boolean; /** When this was read, for "mark all as read". */ as_of: string }> {
  const as_of = new Date().toISOString();
  const accounts = await visibleAccounts(db, person);
  const owners = [...accounts.keys()];
  let query = db.from("notices").select("id, owner, kind, title, path, created_at, read_at").eq("person", person).in("owner", owners);
  if (opts.unread) query = query.is("read_at", null);
  if (opts.kinds) query = query.in("kind", [...opts.kinds]);
  if (opts.before) query = query.lt("created_at", opts.before);
  const [page, unread] = await Promise.all([query.order("created_at", { ascending: false }).limit(NOTICE_PAGE + 1), countUnread(db, person, owners)]);
  if (page.error) throw new Error(`could not read the notices: ${page.error.message}`);
  const rows = (page.data ?? []) as Array<{ id: string; owner: string; kind: string; title: string; path: string | null; created_at: string; read_at: string | null }>;
  return {
    notices: rows.slice(0, NOTICE_PAGE).map((r) => ({ id: r.id, kind: r.kind, title: r.title, path: r.path, created_at: r.created_at, read: r.read_at !== null, account: accounts.get(r.owner) ?? null })),
    unread,
    more: rows.length > NOTICE_PAGE,
    as_of,
  };
}

/** Marks some of this person's own notices as read, or all of those up to a moment. */
export async function markRead(db: SupabaseClient, person: string, which: { ids: string[] } | { upTo: string }, now: Date = new Date()): Promise<void> {
  const update = db.from("notices").update({ read_at: now.toISOString() }).eq("person", person).is("read_at", null);
  const { error } = await ("ids" in which ? update.in("id", which.ids) : update.lte("created_at", which.upTo));
  if (error) throw new Error(`could not mark notices as read: ${error.message}`);
}

/** The nightly clean-up. */
export async function deleteOldNotices(db: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const cutoff = new Date(now.getTime() - NOTICE_RETENTION_DAYS * 86_400_000).toISOString();
  const { count, error } = await db.from("notices").delete({ count: "exact" }).lt("created_at", cutoff);
  if (error) return { deleted: 0, error: isMissingSchemaError(error) ? null : error.message };
  return { deleted: count ?? 0, error: null };
}
