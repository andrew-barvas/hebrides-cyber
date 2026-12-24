// Merge fields for simulation templates (design §6.7): first name, last name,
// department, company name, today's date and the tracked link, and nothing
// else. Pure.
import { escapeAttr } from "./sanitise";

export const MERGE_FIELDS = ["first_name", "last_name", "department", "company_name", "date", "link"] as const;
export type MergeField = (typeof MERGE_FIELDS)[number];

export const MERGE_FIELD_LABELS: Record<MergeField, string> = {
  first_name: "First name",
  last_name: "Last name",
  department: "Department",
  company_name: "Company name",
  date: "Today's date",
  link: "The tracked link (every link in the email goes here)",
};

// Spaces are capped: unlimited, "{{" and a long run of spaces takes minutes.
const FIELD_RE = /\{\{\s{0,20}([^{}]{0,40}?)\s{0,20}\}\}/g;

export type MergeValues = {
  firstName?: string | null;
  lastName?: string | null;
  department?: string | null;
  companyName?: string | null;
  /** Rendered as "12 December 2026", UK time. */
  date: Date;
  /** The recipient's tracked lesson URL. */
  link: string;
};

export type MergeFieldScan = { used: MergeField[]; unknown: string[]; strayBraces: boolean };

export function isMergeField(name: string): name is MergeField {
  return (MERGE_FIELDS as readonly string[]).includes(name);
}

/** Which merge fields a piece of template text uses, and any it doesn't recognise. */
export function scanMergeFields(text: string): MergeFieldScan {
  const used = new Set<MergeField>();
  const unknown = new Set<string>();
  for (const m of text.matchAll(FIELD_RE)) {
    const name = m[1].trim().toLowerCase();
    if (isMergeField(name)) used.add(name);
    else unknown.add(m[1].trim() || "(empty)");
  }
  const withoutFields = text.replace(FIELD_RE, "");
  return {
    used: MERGE_FIELDS.filter((f) => used.has(f)),
    unknown: [...unknown],
    strayBraces: withoutFields.includes("{{") || withoutFields.includes("}}"),
  };
}

export function formatMergeDate(date: Date): string {
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" }).format(date);
}

function valueFor(field: MergeField, v: MergeValues): string {
  switch (field) {
    case "first_name":
      return v.firstName?.trim() || "there";
    case "last_name":
      return v.lastName?.trim() ?? "";
    case "department":
      return v.department?.trim() || "your team";
    case "company_name":
      return v.companyName?.trim() || "your organisation";
    case "date":
      return formatMergeDate(v.date);
    case "link":
      return v.link;
  }
}

/**
 * Fills the merge fields. `html` escapes the values for an HTML body (the
 * link is attribute-safe); `text` leaves them as they are. An unrecognised
 * field becomes empty, so nothing the author typed between braces is ever
 * sent unprocessed.
 */
export function renderMergeFields(template: string, values: MergeValues, mode: "html" | "text"): string {
  return template.replace(FIELD_RE, (_m, raw: string) => {
    const name = raw.trim().toLowerCase();
    if (!isMergeField(name)) return "";
    const value = valueFor(name, values);
    // Quotes escaped too, since a field can sit inside an attribute (alt text).
    return mode === "text" ? value : escapeAttr(value);
  });
}
