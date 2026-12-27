// The public threat list as data: /threats/list.json and /threats/list.csv, for
// a spreadsheet or another tool. Either takes the same filters as the page's
// address, so a filtered view downloads as it is shown.
import type { SupabaseClient } from "@supabase/supabase-js";
import { csvCell } from "../csv";
import { csafFile } from "./csaf";
import { NVD_NOTICE } from "./nvdNotice";
import { loadPublicItems } from "./publicItems";
import { publicSwitches } from "./publicVulns";
import { filterFromParams, filterItems, SOURCE_LABELS, type ListItem } from "./vulnFilter";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
export const LIST_NOTICE = `Compiled by Hebrides Cyber from the sources named on each entry. Likelihood scores are FIRST's EPSS. CVE is a registered trademark of The MITRE Corporation. ${NVD_NOTICE}`;

export type ListRow = {
  id: string;
  cves: string[];
  title: string;
  vendor: string | null;
  product: string;
  date: string;
  exploited: boolean;
  ransomware: boolean;
  cvss: number | null;
  epss: number | null;
  cwes: string[];
  sources: string[];
  url: string;
  /** Our own advisories only. */
  csaf: string | null;
};

export function listRow(i: ListItem): ListRow {
  const ours = i.sources.includes("ours") && !/^CVE-/.test(i.key);
  return {
    id: i.key,
    cves: i.cves,
    title: i.name,
    vendor: i.vendor,
    product: i.product,
    date: i.date,
    exploited: i.exploited,
    ransomware: i.ransomware,
    cvss: i.score,
    epss: i.epss,
    cwes: i.cwes,
    sources: i.sources.map((s) => SOURCE_LABELS[s]),
    url: `${SITE_URL}${i.href}`,
    csaf: ours ? `${SITE_URL}/threats/csaf/${csafFile(i.key)}` : null,
  };
}

const COLUMNS = ["id", "cves", "title", "vendor", "product", "date", "exploited", "ransomware", "cvss", "epss", "cwes", "sources", "url", "csaf"] as const satisfies ReadonlyArray<keyof ListRow>;
const cell = (v: ListRow[keyof ListRow]) => csvCell(v === null ? "" : typeof v === "boolean" ? (v ? "yes" : "no") : Array.isArray(v) ? v.join(" ; ") : String(v));

/** The byte order mark is what makes Excel read the file as UTF-8. */
export const listCsv = (rows: ListRow[]) => "\uFEFF" + [COLUMNS.join(","), ...rows.map((r) => COLUMNS.map((c) => cell(r[c])).join(","))].join("\r\n") + "\r\n";

const SHARED = { "Access-Control-Allow-Origin": "*", "X-Content-Type-Options": "nosniff" };
const unavailable = () => new Response("The list couldn't be loaded. Please try again later.", { status: 503, headers: { "Retry-After": "600", "Cache-Control": "no-store" } });

/** 404 while the list is off, and 503 when it can't be read: never an empty list that looks like good news. */
export async function listDownload(supabase: SupabaseClient, request: Request, format: "json" | "csv", now = new Date()): Promise<Response> {
  const on = await publicSwitches(supabase);
  if (!on) return unavailable();
  if (!on.list) return new Response("Not found", { status: 404 });
  const loaded = await loadPublicItems(supabase);
  if (!loaded.ok || !loaded.value) return unavailable();
  const params = new URL(request.url).searchParams;
  const { items } = filterItems(loaded.value, filterFromParams((k) => params.get(k)), now.toISOString().slice(0, 10));
  const rows = items.map(listRow);
  const headers = { ...SHARED, "Cache-Control": "public, max-age=300" };
  if (format === "csv") return new Response(listCsv(rows), { headers: { ...headers, "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="threats-${now.toISOString().slice(0, 10)}.csv"` } });
  const body = { title: "Threat advisories | Hebrides Cyber", url: `${SITE_URL}/threats`, generatedAt: now.toISOString(), notice: LIST_NOTICE, count: rows.length, items: rows };
  return new Response(JSON.stringify(body, null, 2), { headers: { ...headers, "Content-Type": "application/json; charset=utf-8" } });
}
