"use client";

// An agency's clients (MS-01), above its monitored sites: the list, and the
// choice of client on each site. Saved through /api/account/clients.
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { getSession } from "@/lib/auth";
import type { Client, ClientRecords as Records } from "@/lib/clientGroups";

/** Null when signed out. Throws when it couldn't be read. */
export async function loadClientRecords(): Promise<Records | null> {
  const session = await getSession();
  if (!session) return null;
  const res = await fetch("/api/account/clients", { headers: { Authorization: `Bearer ${session.access_token}` } });
  const records = res.ok ? ((await res.json()) as Partial<Records> | null) : null;
  // Anything else would take the whole site list down with it.
  if (!Array.isArray(records?.clients) || !records.sites) throw new Error("clients not read");
  return records as Records;
}

const FAILED = "That didn't save. Try again.";

/** Sends one change. Returns what went wrong, or null. */
async function send(method: string, body: Record<string, unknown>): Promise<string | null> {
  try {
    const session = await getSession();
    if (!session) return "You're signed out. Sign in and try again.";
    const res = await fetch("/api/account/clients", { method, headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.access_token}` }, body: JSON.stringify(body) });
    if (res.ok) return null;
    return ((await res.json().catch(() => ({}))) as { error?: string }).error ?? FAILED;
  } catch {
    return FAILED;
  }
}

/** Runs one change at a time and keeps its error. */
function useSave(onChange: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function save(method: string, body: Record<string, unknown>): Promise<boolean> {
    setBusy(true);
    setError(null);
    const problem = await send(method, body);
    if (problem) setError(problem);
    else await onChange();
    setBusy(false);
    return problem === null;
  }
  return { busy, error, save };
}

const Problem = ({ text }: { text: string | null }) =>
  text && (
    <p role="alert" className="text-sm text-danger">
      {text}
    </p>
  );

function ClientForm({ client, busy, onSave, onCancel }: { client: Client | null; busy: boolean; onSave: (fields: Record<string, string>) => Promise<boolean>; onCancel?: () => void }) {
  const id = useId();
  const blank = { name: client?.name ?? "", contactName: client?.contactName ?? "", contactEmail: client?.contactEmail ?? "" };
  const [fields, setFields] = useState(blank);
  const field = (key: keyof typeof blank, label: string, more: React.InputHTMLAttributes<HTMLInputElement>) => (
    <div className="space-y-1">
      <Label htmlFor={`${id}-${key}`}>{label}</Label>
      <Input id={`${id}-${key}`} className="max-md:h-11 max-md:text-base" disabled={busy} value={fields[key]} onChange={(e) => setFields({ ...fields, [key]: e.target.value })} {...more} />
    </div>
  );
  return (
    <form
      className="space-y-3"
      onSubmit={async (e) => {
        e.preventDefault();
        if ((await onSave(fields)) && !client) setFields(blank);
      }}
    >
      <div className="grid gap-3 sm:grid-cols-3">
        {field("name", "Client name", { required: true, maxLength: 100 })}
        {field("contactName", "Contact name (optional)", { maxLength: 100 })}
        {field("contactEmail", "Contact email (optional)", { type: "email", maxLength: 254 })}
      </div>
      <div className="flex flex-wrap gap-3">
        <Button type="submit" variant="secondary" disabled={busy}>
          {client ? "Save changes" : "Add client"}
        </Button>
        {onCancel && (
          <Button variant="ghost" disabled={busy} onClick={onCancel}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  );
}

export function ClientRecords({ records, onChange }: { records: Records; onChange: () => Promise<void> }) {
  const { busy, error, save } = useSave(onChange);
  const [open, setOpen] = useState<{ id: string; what: "edit" | "delete" } | null>(null);
  const { clients, sites, canEdit } = records;
  if (!canEdit && clients.length === 0) return null;
  const count = (id: string) => Object.values(sites).filter((c) => c === id).length;

  return (
    <details className="mb-4 text-sm text-cybertext">
      <summary className="cursor-pointer text-xs text-cybermuted hover:text-neon max-md:py-3">Clients{clients.length > 0 && ` (${clients.length})`}</summary>
      <div className="mt-3 space-y-4 rounded-md border border-cyberborder p-4">
        <p className="text-xs text-cybermuted">Group your sites by client. This is your own list: adding a client doesn&apos;t email them or give them access to anything.</p>
        {clients.length > 0 && (
          <ul className="divide-y divide-cyberborder">
            {clients.map((c) => (
              <li key={c.id} className="space-y-2 py-3">
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                  <div className="min-w-0">
                    <p className="break-words font-medium">
                      {c.name}
                      {c.archived && <span className="ml-2 text-xs font-normal text-cybermuted">Archived</span>}
                    </p>
                    <p className="break-all text-xs text-cybermuted">{[`${count(c.id)} site${count(c.id) === 1 ? "" : "s"}`, c.contactName, c.contactEmail].filter(Boolean).join(" · ")}</p>
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {canEdit && (
                      <>
                        <Button variant="ghost" size="sm" className="max-md:min-h-11" disabled={busy} aria-label={`Edit ${c.name}`} onClick={() => setOpen({ id: c.id, what: "edit" })}>
                          Edit
                        </Button>
                        <Button variant="ghost" size="sm" className="max-md:min-h-11" disabled={busy} aria-label={`${c.archived ? "Restore" : "Archive"} ${c.name}`} onClick={() => void save("PATCH", { clientId: c.id, archived: !c.archived })}>
                          {c.archived ? "Restore" : "Archive"}
                        </Button>
                      </>
                    )}
                    <Button variant="ghost" size="sm" className="max-md:min-h-11" disabled={busy} aria-label={`Delete ${c.name}`} onClick={() => setOpen({ id: c.id, what: "delete" })}>
                      Delete
                    </Button>
                  </div>
                </div>
                {open?.id === c.id && open.what === "edit" && (
                  <ClientForm
                    client={c}
                    busy={busy}
                    onCancel={() => setOpen(null)}
                    onSave={async (fields) => {
                      const ok = await save("PATCH", { clientId: c.id, ...fields });
                      if (ok) setOpen(null);
                      return ok;
                    }}
                  />
                )}
                {open?.id === c.id && open.what === "delete" && (
                  <div className="flex flex-wrap items-center gap-3">
                    <span>Delete {c.name}? Their sites stay and keep being scanned.</span>
                    <Button variant="danger" size="sm" className="max-md:min-h-11" disabled={busy} onClick={() => void save("DELETE", { clientId: c.id })}>
                      Delete client
                    </Button>
                    <Button variant="ghost" size="sm" className="max-md:min-h-11" disabled={busy} onClick={() => setOpen(null)}>
                      Keep
                    </Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
        <Problem text={error} />
        {canEdit ? <ClientForm client={null} busy={busy} onSave={(fields) => save("POST", fields)} /> : <p className="text-xs text-cybermuted">Adding and changing clients is on the Agency plan and above.</p>}
      </div>
    </details>
  );
}

/** Which client one site is for. */
export function SiteClient({ siteId, targetUrl, records, onChange }: { siteId: string; targetUrl: string; records: Records; onChange: () => Promise<void> }) {
  const id = useId();
  const { busy, error, save } = useSave(onChange);
  const current = records.sites[siteId] ?? "";
  // An archived client is only offered to a site it already has.
  const choices = records.clients.filter((c) => c.id === current || (records.canEdit && !c.archived));
  if (choices.length === 0) return null;
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-cybermuted">
      <label htmlFor={id}>
        Client<span className="sr-only"> for {targetUrl}</span>
      </label>
      <select
        id={id}
        value={current}
        disabled={busy}
        onChange={(e) => void save("PUT", { siteId, clientId: e.target.value || null })}
        className="max-w-full rounded-md border border-cyberborder bg-cyberbg px-2 py-1 text-xs text-cybertext focus-visible:border-neon focus-visible:outline-hidden max-md:min-h-11 max-md:text-base"
      >
        <option value="">None</option>
        {choices.map((c) => (
          <option key={c.id} value={c.id}>
            {c.name}
            {c.archived && " (archived)"}
          </option>
        ))}
      </select>
      <Problem text={error} />
    </div>
  );
}
