// The customer's own contact list, read-only, beside the report being written.
import { sortContacts, urgentLabel, type LookoutContact } from "@/lib/lookoutContacts";

/** `contacts` is null when the list couldn't be read, which isn't the same as empty. */
export function LookoutContactsList({ contacts }: { contacts: LookoutContact[] | null }) {
  return (
    <section aria-labelledby="lookout-contacts-heading" className="space-y-2 rounded-md border border-cyberborder p-3 text-sm">
      <h4 id="lookout-contacts-heading" className="font-semibold">
        Who to contact
      </h4>
      {contacts === null && <p className="text-warning">The customer&apos;s contacts couldn&apos;t be read. Reopen the report to try again.</p>}
      {contacts?.length === 0 && <p className="text-cybermuted">The customer hasn&apos;t listed anyone, so use the account owner.</p>}
      {contacts && contacts.length > 0 && (
        <ul className="divide-y divide-cyberborder">
          {sortContacts(contacts).map((c) => (
            <li key={c.id} className="flex flex-wrap gap-x-4 gap-y-1 py-2">
              <span className={c.urgent_order === null ? "text-cybermuted" : "font-semibold"}>{urgentLabel(c.urgent_order)}</span>
              <span className="break-words">
                {c.name}
                {c.role && <span className="text-cybermuted">, {c.role}</span>}
              </span>
              {c.phone && <span className="font-mono text-xs">{c.phone}</span>}
              {c.email && <span className="break-all font-mono text-xs">{c.email}</span>}
              {c.gets_reports && <span className="text-cybermuted">Emailed when a report is published</span>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
