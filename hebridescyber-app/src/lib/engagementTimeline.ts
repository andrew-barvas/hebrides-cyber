// The shared test log as a spreadsheet, for the customer's own monitoring team
// to line up with their logs: what ran, when, from where and against what.
import { csvCell } from "./csv";
import { areaName } from "./engagementCoverage";
import { RESPONSE_LABEL } from "./engagementDefence";
import type { ActivityEntry } from "./engagementProgress";

const HEADER = ["started_utc", "ended_utc", "system", "from_address", "how", "test_area", "what_we_ran", "your_answer", "noticed_utc", "your_note"];
const utc = (at: string | null) => (at ? new Date(at).toISOString().slice(0, 19).replace("T", " ") : "");

export function timelineCsv(entries: readonly ActivityEntry[]): string {
  const rows = entries.map((e) => [
    utc(e.started_at),
    utc(e.ended_at) || "not recorded",
    e.host,
    e.source_ip ?? "not recorded",
    e.kind,
    areaName(e.area) ?? "",
    e.description,
    e.response ? RESPONSE_LABEL[e.response] : "",
    utc(e.noticed_at),
    e.response_note ?? "",
  ]);
  // The byte-order mark is what makes Excel read accented letters and pound signs correctly.
  return "\ufeff" + [HEADER, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}
