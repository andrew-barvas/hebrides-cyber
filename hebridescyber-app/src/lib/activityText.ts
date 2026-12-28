// An activity entry's details as a short line of plain text.
const WORDS: Record<string, string> = { new_role: "to", invited_email: "email", key_prefix: "key starts", target_url: "site", check_id: "check", checkId: "check", expires_at: "until", due_on: "due", tz: "time zone", warn_days: "warning days", loginUrl: "sign-in page", issue_key: "ticket", assignee_email: "to", allowed_cidrs: "addresses" };
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHOWN = 5;

function text(value: unknown): string {
  if (value === null || value === undefined || value === "") return "";
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "string") {
    // Our own ids mean nothing to a reader. The download has them.
    if (ID.test(value)) return "";
    return /^\d{4}-\d{2}-\d{2}T/.test(value) ? value.slice(0, 10) : value;
  }
  if (Array.isArray(value)) {
    const all = value.map(text).filter(Boolean);
    return all.length > SHOWN ? `${all.slice(0, SHOWN).join(", ")} and ${all.length - SHOWN} more` : all.join(", ");
  }
  if (typeof value === "object") {
    return Object.values(value).map(text).filter(Boolean).join(" ");
  }
  return String(value);
}

export function activityDetails(metadata: Record<string, unknown> | null): string {
  return Object.entries(metadata ?? {})
    .map(([k, v]) => [WORDS[k] ?? k.replace(/_/g, " "), text(v)] as const)
    .filter(([, v]) => v !== "")
    .map(([k, v]) => `${k}: ${v}`)
    .join(" · ");
}
