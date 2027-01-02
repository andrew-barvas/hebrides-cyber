// The register as a CSV file (docs/ASSET-REGISTER.md §8.4): every asset the
// page's filters match, in the page's words. Cells go through csvCell, so a
// name a scanned site chose can't run as a spreadsheet formula.
import type { SupabaseClient } from "@supabase/supabase-js";
import { csvCell } from "../csv";
import { CRITICALITY_LABELS, ENVIRONMENT_LABELS, KIND_LABELS, SOURCE_LABELS, STATUS_LABELS } from "./labels";
import { OWNERSHIP_LABELS } from "./ownershipState";
import { listAssets, type ListedAsset, type ServiceResult } from "./service";

export const EXPORT_MAX_ROWS = 20_000;
/** Assets per read: under the 1,000 rows Supabase returns at most. */
const EXPORT_PAGE = 500;

const HEADER = ["name", "your_name", "kind", "owner", "criticality", "environment", "internet_facing", "whose", "status", "seen_by", "first_seen", "last_seen", "last_penetration_test"];
const FACING = { yes: "Yes", no: "No", unknown: "Unknown" } as const;

export function assetsToCsv(assets: readonly ListedAsset[]): string {
  const rows = assets.map((a) => [
    a.label,
    a.display_name ?? "",
    KIND_LABELS[a.kind],
    a.responsible_label ?? "",
    CRITICALITY_LABELS[a.criticality],
    a.environment ? ENVIRONMENT_LABELS[a.environment] : "",
    FACING[a.internet_facing.value],
    a.ownership ? OWNERSHIP_LABELS[a.ownership] : "",
    STATUS_LABELS[a.status],
    a.seen_by.map((s) => SOURCE_LABELS[s]).join("; "),
    a.first_seen_at ?? "",
    a.last_seen_at ?? "",
    a.last_test === "unread" ? "Couldn't be read" : (a.last_test?.on ?? ""),
  ]);
  return [HEADER, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

/** Every matching asset, or a failure: never part of the list. */
export async function loadAllAssets(sb: SupabaseClient, input: Omit<Parameters<typeof listAssets>[1], "pageSize">): Promise<ServiceResult<ListedAsset[]>> {
  const all: ListedAsset[] = [];
  let cursor: string | undefined;
  do {
    const page = await listAssets(sb, { ...input, query: { ...input.query, cursor }, pageSize: EXPORT_PAGE });
    if (!page.ok) return page;
    all.push(...page.value.assets);
    if (all.length > EXPORT_MAX_ROWS) return { ok: false, status: 400, error: `That's more than ${EXPORT_MAX_ROWS.toLocaleString("en-GB")} assets. Filter the list and download it in parts.` };
    cursor = page.value.nextCursor ?? undefined;
  } while (cursor);
  return { ok: true, value: all };
}
