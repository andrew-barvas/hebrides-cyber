// Directory listing (autoindex) scanner — detects Apache/nginx-style raw
// directory browsing left enabled on common upload/asset/backup paths.
// Deliberately scoped to genuine autoindex pages (an "Index of /..."
// title/heading plus a "Parent Directory" link) rather than "probe common
// paths and flag any 200", which would recreate the exact catch-all
// false-positive class exposure.ts was hardened against — see httpProbe.ts.
import {
  type Baseline,
  normaliseBody,
  fetchBaseline, isNoAnswer,
  matchesBaselineHeaders,
  isCatchAllBody,
} from "./httpProbe";
import { buildHttpEvidence, type FindingEvidence } from "../findingEvidence";

export type DirectoryListingResult =
  | { status: "checked"; listings: OpenDirectory[]; /** checkIds whose request got no answer (findingLifecycle.ts). */ incompleteChecks?: string[] }
  | { status: "error"; note: string };

export type OpenDirectory = {
  path: string;
  // Approximate — derived from anchor count, not a guaranteed exact total.
  fileCount: number | null;
  /** The GET that proved it (findingEvidence.ts). The body is HTML, so only the "Index of" heading is kept. */
  evidence?: FindingEvidence;
};

const CANDIDATE_PATHS = [
  "/uploads/",
  "/images/",
  "/assets/",
  "/static/",
  "/media/",
  "/files/",
  "/downloads/",
  "/backup/",
  "/backups/",
  "/old/",
  "/tmp/",
  "/temp/",
  "/log/",
  "/logs/",
  "/data/",
  "/db/",
  "/includes/",
  "/wp-content/uploads/",
];

// Apache: <title>Index of /path</title>  —  nginx: <h1>Index of /path</h1>
const INDEX_TITLE = /<(?:title|h1)[^>]*>\s*Index of \/[^<]*<\/(?:title|h1)>/i;
// The link back up a level: Apache labels it "Parent Directory", nginx's
// autoindex links "../" with no such text. Present on virtually every
// autoindex page and almost nowhere else — requiring this and INDEX_TITLE
// together is what makes it safe to flag without a per-path content assertion
// the way exposure.ts needs one for each individual file type.
const PARENT_DIRECTORY = /Parent Directory|<a\s+href=["']\.\.\/["']/i;

function countListedEntries(body: string): number | null {
  const hrefs = body.match(/<a href="(?!\/|\?|\.\.\/?")[^"]+"/gi);
  return hrefs ? hrefs.length : null;
}

async function probeDirectory(baseUrl: string, path: string, baseline: Baseline): Promise<OpenDirectory | null | "no-answer"> {
  const url = baseUrl.replace(/\/$/, "") + path;
  try {
    const res = await fetch(url, {
      redirect: "manual", // a redirect elsewhere (e.g. to a 404 page) is not a listing
      signal: AbortSignal.timeout(6000),
    });
    if (isNoAnswer(res.status)) return "no-answer";
    if (res.status !== 200) return null;

    const contentType = res.headers.get("content-type") ?? "";
    if (contentType && !contentType.includes("text/html")) return null;

    if (matchesBaselineHeaders(baseline, res)) return null;

    const text = await res.text();
    if (!INDEX_TITLE.test(text) || !PARENT_DIRECTORY.test(text)) return null;

    const masked = normaliseBody(text, path);
    if (isCatchAllBody(baseline, masked)) return null;

    const heading = INDEX_TITLE.exec(text)?.[0].replace(/<[^>]+>/g, "").trim();
    return {
      path,
      fileCount: countListedEntries(text),
      evidence: buildHttpEvidence({ url, status: res.status, headers: res.headers, matched: heading }),
    };
  } catch {
    return "no-answer"; // Not a finding, and not proof the listing is off either.
  }
}

export async function checkDirectoryListing(targetUrl: string): Promise<DirectoryListingResult> {
  try {
    const origin = new URL(targetUrl).origin;
    const baseline = await fetchBaseline(origin);

    const results = await Promise.all(CANDIDATE_PATHS.map((p) => probeDirectory(origin, p, baseline)));
    if (results.every((r) => r === "no-answer")) return { status: "error", note: "The site didn't answer, so directory listings weren't checked." };

    const listings = results.filter((r): r is OpenDirectory => r !== null && r !== "no-answer");
    const incompleteChecks = CANDIDATE_PATHS.filter((_, i) => results[i] === "no-answer").map((p) => `directory-listing.open-directory:${p}`);
    return { status: "checked", listings, ...(incompleteChecks.length ? { incompleteChecks } : {}) };
  } catch (err) {
    return { status: "error", note: `Directory listing scan failed: ${(err as Error).message}` };
  }
}
