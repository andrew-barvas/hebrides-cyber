// A campaign's recipient list, pasted or uploaded as CSV (design §4 step 1).
// Pure. Only the authorising customer's own staff: anyone whose email domain
// the authorisation doesn't cover is rejected here, and again at send time.
import { emailDomain, normaliseEmail } from "./sender";

export const MAX_RECIPIENTS = 2000;

export type ParsedRecipient = { email: string; first_name: string | null; last_name: string | null; department: string | null };
export type RejectedLine = { line: number; text: string; reason: string };

function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (ch === '"') quoted = false;
      else cur += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === "," || ch === ";" || ch === "\t") {
      out.push(cur);
      cur = "";
    } else cur += ch;
  }
  out.push(cur);
  return out.map((c) => c.trim());
}

const clip = (s: string | undefined, max: number) => {
  const t = (s ?? "").replace(/[\u0000-\u001f]/g, " ").trim();
  return t ? t.slice(0, max) : null;
};

/**
 * Lines of "email, first name, last name, department" (only the email is
 * needed). A header row is skipped. Duplicates are kept once.
 */
export function parseRecipientList(text: string, allowedDomains: readonly string[]): { recipients: ParsedRecipient[]; rejected: RejectedLine[] } {
  const allowed = new Set(allowedDomains.map((d) => d.toLowerCase()));
  const recipients: ParsedRecipient[] = [];
  const rejected: RejectedLine[] = [];
  const seen = new Set<string>();
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, idx) => {
    const line = raw.trim();
    if (!line) return;
    const cells = splitCsvLine(line);
    const email = normaliseEmail(cells[0]);
    if (!email) {
      if (idx === 0 && /e-?mail/i.test(cells[0] ?? "")) return; // header row
      rejected.push({ line: idx + 1, text: line.slice(0, 120), reason: "Not an email address" });
      return;
    }
    const domain = emailDomain(email);
    if (!domain || !allowed.has(domain)) {
      rejected.push({ line: idx + 1, text: email, reason: "Email domain isn't covered by the authorisation" });
      return;
    }
    if (seen.has(email)) return;
    if (recipients.length >= MAX_RECIPIENTS) {
      rejected.push({ line: idx + 1, text: email, reason: `More than ${MAX_RECIPIENTS} people` });
      return;
    }
    seen.add(email);
    recipients.push({ email, first_name: clip(cells[1], 80), last_name: clip(cells[2], 80), department: clip(cells[3], 80) });
  });
  return { recipients, rejected };
}
