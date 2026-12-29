// Who to contact at a Lookout customer (migration 179): who is emailed when a
// report is published, and who we ring about something urgent, in what order.
// Pure, and used by the page, the routes and the admin tab. A contact is only a
// name and how to reach them: they get no access to the account.

export const MAX_LOOKOUT_CONTACTS = 10;
export const CONTACT_NAME_MAX = 120;
export const CONTACT_EMAIL_MAX = 254;
export const CONTACT_PHONE_MAX = 40;
export const LOOKOUT_CONTACT_COLUMNS = "id, name, role, email, phone, gets_reports, urgent_order";

export type LookoutContactInput = {
  name: string;
  role: string;
  email: string | null;
  phone: string | null;
  gets_reports: boolean;
  /** 1 is rung first. Null: not on the call list. */
  urgent_order: number | null;
};
export type LookoutContact = LookoutContactInput & { id: string };

const EMAIL = /^[^\s@,;:<>"]+@[^\s@,;:<>".]+(?:\.[^\s@,;:<>".]+)+$/;
const PHONE = /^\+?[0-9 ().-]+(?:(?:ext|x)[. ]*[0-9]+)?$/i;
const MIN_PHONE_DIGITS = 7;

/** One line, without stray spaces. Undefined when it isn't text at all. */
function line(value: unknown): string | undefined {
  if (value === undefined || value === null) return "";
  return typeof value === "string" ? value.replace(/\s+/g, " ").trim() : undefined;
}

export type CheckedContact = { ok: true; contact: LookoutContactInput } | { ok: false; error: string };

/** Tidies and checks what was typed or sent. The error is for the person filling in the form. */
export function checkContact(raw: unknown): CheckedContact {
  const no = (error: string): CheckedContact => ({ ok: false, error });
  if (typeof raw !== "object" || raw === null) return no("Enter the contact's details.");
  const r = raw as Record<string, unknown>;
  const [name, role, email, phone] = [line(r.name), line(r.role), line(r.email), line(r.phone)];
  const gets_reports = r.gets_reports ?? false;
  const urgent_order = r.urgent_order ?? null;
  if (name === undefined || role === undefined || email === undefined || phone === undefined || typeof gets_reports !== "boolean") return no("Those details aren't in the right form.");
  if (urgent_order !== null && !(typeof urgent_order === "number" && Number.isInteger(urgent_order) && urgent_order >= 1 && urgent_order <= MAX_LOOKOUT_CONTACTS)) return no(`Choose a place in the call order from 1 to ${MAX_LOOKOUT_CONTACTS}.`);

  if (!name) return no("Enter a name.");
  if (name.length > CONTACT_NAME_MAX) return no(`Keep the name to ${CONTACT_NAME_MAX} characters.`);
  if (role.length > CONTACT_NAME_MAX) return no(`Keep the role to ${CONTACT_NAME_MAX} characters.`);
  if (email && (email.length > CONTACT_EMAIL_MAX || !EMAIL.test(email))) return no("Enter one full email address, like name@example.com.");
  if (phone && (phone.length > CONTACT_PHONE_MAX || !PHONE.test(phone) || phone.replace(/\D/g, "").length < MIN_PHONE_DIGITS)) return no("Enter a full phone number, with its area or country code.");
  if (!email && !phone) return no("Enter an email address or a phone number.");
  if (gets_reports && !email) return no("Add an email address, so we can tell them when a report is ready.");
  if (urgent_order !== null && !phone) return no("Add a phone number, so we can ring them about something urgent.");
  return { ok: true, contact: { name, role, email: email || null, phone: phone || null, gets_reports, urgent_order } };
}

/** The call list first, in order, then everyone else by name. */
export function sortContacts<T extends Pick<LookoutContact, "name" | "urgent_order">>(contacts: readonly T[]): T[] {
  return [...contacts].sort((a, b) => (a.urgent_order ?? Infinity) - (b.urgent_order ?? Infinity) || a.name.localeCompare(b.name));
}

export const ordinal = (n: number): string => `${n}${n % 100 >= 11 && n % 100 <= 13 ? "th" : (["th", "st", "nd", "rd"][n % 10] ?? "th")}`;

/** "Ring 1st", or that they aren't on the call list. */
export const urgentLabel = (order: number | null): string => (order === null ? "Not on the call list" : `Ring ${ordinal(order)}`);

/** The places nobody else has, for the form. `self` keeps its own. */
export function freePlaces(contacts: readonly LookoutContact[], self?: string): number[] {
  const taken = new Set(contacts.filter((c) => c.id !== self).map((c) => c.urgent_order));
  return Array.from({ length: MAX_LOOKOUT_CONTACTS }, (_, i) => i + 1).filter((n) => !taken.has(n));
}

/** Which details changed, by name only: the audit log holds none of the details themselves. */
export function changedFields(before: LookoutContactInput, after: LookoutContactInput): string[] {
  return (["name", "role", "email", "phone", "gets_reports", "urgent_order"] as const).filter((k) => before[k] !== after[k]);
}
