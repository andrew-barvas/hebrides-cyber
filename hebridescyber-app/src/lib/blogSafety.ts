// What a public blog post may say about our own scan findings.
//
// The daily brief and weekly newsletter close with "most common issues" from
// customers' scans. Finding titles come straight from the scanner, and some
// name the customer's site ("Subdomain: www.<customer>.org") or the tool that
// raised them ("[ZAP] User Agent Fuzzer"). From 22 November to 9 December 2026
// one customer's domain appeared in 17 public posts this way, and nearly every
// post led with a scanning tool's background noise. publicFindingTitle is the
// one rule for what may appear; scrubBlogBody applies it to posts already
// published (src/scripts/scrub-blog-posts.ts).

/** "[ZAP] ", "[Nuclei] ": which tool raised a finding is not for a public post. */
const TOOL_PREFIX = /^\s*\[[^\]]{1,40}\]\s*/;

/** Findings that are scanner background noise, not something a reader should fix. */
const NOISE = [/\buser[- ]agent fuzzer\b/i];

/** A scanner's internal code used as a title ("cert_trust_wildcard"): it tells a reader nothing. */
const RAW_CODE = /^\w+_\w+$/;

/** Findings that are about one customer's site by their nature, whatever their wording. */
const PER_SITE = [/^subdomain\b/i];

const URL_OR_EMAIL = /[a-z][a-z0-9+.-]*:\/\/|[a-z0-9._%+-]+@[a-z0-9-]+\./i;
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/;
/** label.label…tld, where the last label starts with a letter and has 2+ characters. */
const DOTTED_NAME = /\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]\b/gi;

/** Technology names that look like hostnames. */
const TECH_NAMES = new Set([
  "node.js", "next.js", "nuxt.js", "vue.js", "react.js", "angular.js", "ember.js", "backbone.js",
  "moment.js", "d3.js", "chart.js", "three.js", "socket.io", "asp.net",
]);
/** A dotted name ending in one of these is a file (robots.txt, wp-config.php), not a site. */
const FILE_EXTENSIONS = new Set([
  "txt", "php", "js", "mjs", "html", "htm", "xml", "json", "env", "bak", "sql", "git", "yml", "yaml",
  "conf", "config", "ini", "log", "zip", "gz", "tar", "map", "css", "asp", "aspx", "jsp", "md", "lock",
]);

function namesASite(title: string): boolean {
  if (URL_OR_EMAIL.test(title) || IPV4.test(title)) return true;
  for (const match of title.match(DOTTED_NAME) ?? []) {
    const name = match.toLowerCase();
    if (TECH_NAMES.has(name)) continue;
    if (FILE_EXTENSIONS.has(name.slice(name.lastIndexOf(".") + 1))) continue;
    return true;
  }
  return false;
}

/**
 * The finding title as a public post may show it, or null when it may not appear at all:
 * it names a site, address, email or IP; it's about one customer's site by its nature; or
 * it's scanner noise. A leading "[Tool]" prefix is removed.
 */
export function publicFindingTitle(title: string): string | null {
  const t = title.replace(TOOL_PREFIX, "").trim();
  if (!t) return null;
  if (RAW_CODE.test(t)) return null;
  if (NOISE.some((r) => r.test(t)) || PER_SITE.some((r) => r.test(t))) return null;
  if (namesASite(t)) return null;
  return t;
}

/** The note the templated post used to end with, telling the reader how to configure our AI write-up. The first newsletters wrapped the line after "see". */
const DEV_NOTE = /\s*Set\s+AZURE_OPENAI_ENDPOINT\/KEY\/DEPLOYMENT[\s\S]*?see\s+src\/lib\/newsletter\.ts\./;
const ISSUE_LINE = /^(\s*)\d+\.\s+(.+?)\s+\(seen (\d+)x\)\s*$/;
const NO_ISSUES = "Nothing stood out — most sites checked out clean.";

export type ScrubResult = {
  body: string;
  /** Issue lines removed: they named a site, were about one site, or were noise. */
  removedLines: number;
  /** Issue lines kept but with a "[Tool]" prefix taken off. */
  renamedLines: number;
  removedDevNote: boolean;
};

/**
 * Applies publicFindingTitle to a published post's "Most common issues" list and removes the
 * developer note. Only "N. title (seen Nx)" lines change: news, CVE and KEV sections (which
 * cite sources by address on purpose) are left as they are. If no issue line survives, the list
 * becomes the sentence the generator uses when there's nothing to list.
 */
export function scrubBlogBody(body: string): ScrubResult {
  const eol = body.includes("\r\n") ? "\r\n" : "\n";
  let removedLines = 0;
  let renamedLines = 0;

  const withoutNote = body.replace(DEV_NOTE, "");
  const removedDevNote = withoutNote !== body;

  const lines = withoutNote.split(/\r?\n/);
  const kept: string[] = [];
  for (const line of lines) {
    const m = ISSUE_LINE.exec(line);
    if (!m) {
      kept.push(line);
      continue;
    }
    const [, indent, title, count] = m;
    const safe = publicFindingTitle(title);
    if (safe === null) {
      removedLines++;
      continue;
    }
    if (safe !== title.trim()) renamedLines++;
    kept.push(`${indent}1. ${safe} (seen ${count}x)`);
  }

  let out = kept.join(eol);
  if (removedLines > 0 && !kept.some((l) => ISSUE_LINE.test(l))) {
    out = out.replace(/Most common issues:(\r?\n)+/, `${NO_ISSUES}${eol}${eol}`);
  }
  return { body: out, removedLines, renamedLines, removedDevNote };
}
