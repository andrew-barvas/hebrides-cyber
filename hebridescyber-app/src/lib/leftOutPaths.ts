// The pages a customer told us never to visit, as patterns: "/admin" means that
// page and everything under it, and * stands for any text. Pure, client-safe;
// leftOut.ts is what holds a scan to them.

export const MAX_LEFT_OUT = 50;
export const MAX_LEFT_OUT_LENGTH = 200;
const MAX_STARS = 5;

const bareHost = (host: string) => host.toLowerCase().replace(/\.$/, "").replace(/^www\./, "");

/** One entry as typed, tidied: a whole address loses its site, and a missing first slash is added. */
export function tidyLeftOut(entry: string): string {
  const typed = entry.trim();
  const path = /^https?:\/\//i.test(typed) ? typed.replace(/^https?:\/\/[^/?#]*/i, "") || "/" : typed;
  return (path.startsWith("/") || path.startsWith("*") ? path : `/${path}`).replace(/\/{2,}/g, "/").replace(/\*{2,}/g, "*");
}

/** Why this list can't be saved, in the customer's words, or null. `sites`: the addresses we scan on the same host. */
export function leftOutProblem(paths: string[], sites: string[] = []): string | null {
  if (paths.length > MAX_LEFT_OUT) return `That's more than ${MAX_LEFT_OUT} entries. Use * to cover several pages with one.`;
  for (const p of paths) {
    if (p.length > MAX_LEFT_OUT_LENGTH) return `"${p.slice(0, 40)}…" is too long. Entries can be up to ${MAX_LEFT_OUT_LENGTH} characters.`;
    if (/[?#]/.test(p)) return `"${p}" has a ? or # in it. Give only the part of the address before that.`;
    if (/[\s\\<>"]/.test(p) || /[^\x20-\x7e]/.test(p)) return `"${p}" has a character a web address can't have. Copy it from your browser's address bar.`;
    if ((p.match(/\*/g) ?? []).length > MAX_STARS) return `"${p}" has too many *. Use up to ${MAX_STARS}.`;
    if (/^[/*]*$/.test(p)) return "That would leave out the whole site. To stop scanning a site, remove it from your list instead.";
    const blocked = sites.find((s) => matchesLeftOut([p], s));
    if (blocked) return `"${p}" would leave out ${blocked} itself, which is the page each scan starts from.`;
  }
  return null;
}

// Anything that isn't a letter, a digit or one of these is written as \xNN, which
// JavaScript, Go (katana) and Java (ZAP) all read the same way. katana splits its
// list on commas, so there must be none.
const literal = (text: string) => text.replace(/[^A-Za-z0-9/_-]/g, (c) => (c.charCodeAt(0) < 256 ? `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}` : "."));

function pathPattern(entry: string): string {
  const parts = tidyLeftOut(entry).replace(/(.)\/$/, "$1").split("*");
  const end = parts.at(-1) === "" ? ".*" : "(?:[/?#].*)?";
  // Customers can write their own rows, so a list can hold more than the form allows: it then covers more, never less.
  const kept = parts.slice(0, MAX_STARS + 1);
  return kept.map(literal).join("[^?#]*") + (kept.length < parts.length ? ".*" : end);
}

const compiled = new Map<string, RegExp>();
/** `address` is a path or a whole address; its site isn't compared. */
export function matchesLeftOut(paths: readonly string[], address: string): boolean {
  if (!paths.length) return false;
  const path = readable(address);
  if (path === null) return false;
  return paths.some((p) => {
    let re = compiled.get(p);
    if (!re) {
      if (compiled.size > 500) compiled.clear();
      compiled.set(p, (re = new RegExp(`^${pathPattern(p)}$`, "is")));
    }
    // As sent, and as a web server reads it: %61dmin is admin.
    return re.test(path.sent) || re.test(path.read);
  });
}

function readable(address: string): { sent: string; read: string } | null {
  let url: URL;
  try {
    // A path that starts "//" would be read as a host.
    url = /^https?:\/\//i.test(address) ? new URL(address) : new URL(`http://x${address.startsWith("/") ? "" : "/"}${address}`);
  } catch {
    return null;
  }
  const sent = url.pathname.replace(/\/{2,}/g, "/");
  try {
    return { sent, read: decodeURIComponent(sent).replace(/\/{2,}/g, "/") };
  } catch {
    return { sent, read: sent };
  }
}

/** For a program that takes a pattern for whole addresses to keep away from. Matches with or without "www.", on any port. */
export function leftOutPattern(host: string, paths: readonly string[]): string {
  return `(?i)^https?://(?:www\\x2e)?${literal(bareHost(host))}(?::[0-9]+)?/*(?:${paths.map((p) => pathPattern(p).replace(/^\//, "/+")).join("|")})$`;
}

export const sameSiteHost = (a: string, b: string) => bareHost(a) === bareHost(b);
