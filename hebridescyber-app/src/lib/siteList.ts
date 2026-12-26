// Reads a pasted list or a CSV of sites for "Add several at once"
// (components/AddManySites.tsx). Pure: it says what would happen to each line,
// and nothing is added until the person has seen that.
export const MAX_SITE_LINES = 1000;

export type SiteLineState = "add" | "already" | "repeat" | "no_room" | "not_a_site";
export type SiteLine = { line: number; text: string; url: string | null; state: SiteLineState };
export type SiteList = { lines: SiteLine[]; tooMany: boolean };

const HOST = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;

/** A site's address as we'd store it, or null. A name with no scheme is taken as https. */
export function siteAddress(raw: string): string | null {
  const text = raw.trim();
  if (!text || /[\s@]/.test(text)) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (!HOST.test(url.hostname)) return null;
  return `${url.protocol}//${url.host}${url.pathname === "/" ? "" : url.pathname}`;
}

const host = (url: string): string | null => {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return null;
  }
};

/** One line's cells. Quotes may hold a comma; a doubled quote inside them is one. */
function cells(line: string): string[] {
  const out: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') cell += line[++i];
      else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === "," || c === ";" || c === "\t") {
      out.push(cell);
      cell = "";
    } else cell += c;
  }
  return [...out, cell];
}

/**
 * `existing`: the addresses already monitored. `room`: how many more the plan
 * allows, null when that isn't known. The first cell on a line that is an
 * address is used, so a client's name beside it does no harm; one written with
 * http:// or https:// wins. A line without one is kept, to be shown as such.
 */
export function readSiteList(text: string, existing: readonly string[], room: number | null): SiteList {
  const all = text.replace(/^\uFEFF/, "").split(/\r\n|\r|\n/).map((t, i) => ({ line: i + 1, text: t.trim() })).filter((l) => /[^,;\t\s"]/.test(l.text));
  const have = new Set(existing.flatMap((u) => host(u) ?? []));
  const seen = new Set<string>();
  let left = room ?? Infinity;
  const lines: SiteLine[] = [];
  for (const l of all.slice(0, MAX_SITE_LINES)) {
    const row = cells(l.text);
    const url = row.filter((c) => /^\s*https?:\/\//i.test(c)).map(siteAddress).find(Boolean) ?? row.map(siteAddress).find(Boolean) ?? null;
    if (!url) {
      lines.push({ ...l, url, state: "not_a_site" });
      continue;
    }
    const h = host(url)!;
    const state: SiteLineState = have.has(h) ? "already" : seen.has(h) ? "repeat" : left > 0 ? "add" : "no_room";
    seen.add(h);
    if (state === "add") left--;
    lines.push({ ...l, url, state });
  }
  return { lines, tooMany: all.length > MAX_SITE_LINES };
}
