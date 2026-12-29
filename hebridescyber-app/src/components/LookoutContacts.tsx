"use client";

// Who to contact at a Lookout customer (lookoutContacts.ts): who is emailed
// when a report is ready, and who we ring about something urgent, in order.
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { checkContact, CONTACT_EMAIL_MAX, CONTACT_NAME_MAX, CONTACT_PHONE_MAX, freePlaces, MAX_LOOKOUT_CONTACTS, sortContacts, urgentLabel, type LookoutContact, type LookoutContactInput } from "@/lib/lookoutContacts";

const TALL = "max-md:min-h-11";
const BLANK: LookoutContactInput = { name: "", role: "", email: null, phone: null, gets_reports: true, urgent_order: null };
type Answer = { ok: boolean; body: { contacts?: LookoutContact[]; contact?: LookoutContact; error?: string } };

export function LookoutContacts({ token }: { token: string }) {
  const id = useId();
  const nameRef = useRef<HTMLInputElement>(null);
  const addRef = useRef<HTMLButtonElement>(null);
  const [contacts, setContacts] = useState<LookoutContact[] | "failed" | null>(null);
  /** The contact in the form: an id, "new", or null when the form is closed. */
  const [editing, setEditing] = useState<string | null>(null);
  const [form, setForm] = useState<LookoutContactInput>(BLANK);
  const [removing, setRemoving] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  /** Counts forms closed and contacts removed. */
  const [finished, setFinished] = useState(0);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  const call = useCallback(
    async (path: string, method: string, body?: unknown): Promise<Answer> => {
      const r = await fetch(`/api/lookout/contacts${path}`, { method, headers: { Authorization: `Bearer ${token}`, ...(body ? { "Content-Type": "application/json" } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) }).catch(() => null);
      return { ok: Boolean(r?.ok), body: ((await r?.json().catch(() => null)) as Answer["body"] | null) ?? {} };
    },
    [token]
  );

  useEffect(() => {
    let gone = false;
    void call("", "GET").then((r) => {
      if (!gone) setContacts(r.ok && r.body.contacts ? r.body.contacts : "failed");
    });
    return () => {
      gone = true;
    };
  }, [call]);

  // Into the form when it opens, and back to a button that still exists afterwards.
  useEffect(() => {
    if (editing) nameRef.current?.focus();
  }, [editing]);
  useEffect(() => {
    if (finished > 0) addRef.current?.focus();
  }, [finished]);

  const list = Array.isArray(contacts) ? contacts : [];
  const set = (patch: Partial<LookoutContactInput>) => setForm((now) => ({ ...now, ...patch }));

  function open(contact?: LookoutContact) {
    setMessage(null);
    setRemoving(null);
    setForm(contact ?? BLANK);
    setEditing(contact?.id ?? "new");
  }

  function close() {
    setEditing(null);
    setFinished((n) => n + 1);
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    const checked = checkContact(form);
    if (!checked.ok) return setMessage({ ok: false, text: checked.error });
    setBusy(true);
    setMessage(null);
    const r = editing === "new" ? await call("", "POST", checked.contact) : await call(`/${editing}`, "PUT", checked.contact);
    setBusy(false);
    const saved = r.body.contact;
    if (!r.ok || !saved) return setMessage({ ok: false, text: r.body.error ?? "That couldn't be saved. Try again in a minute." });
    setContacts(sortContacts([...list.filter((c) => c.id !== saved.id), saved]));
    setMessage({ ok: true, text: `${saved.name} is saved.` });
    close();
  }

  async function remove(contact: LookoutContact) {
    setBusy(true);
    setMessage(null);
    const r = await call(`/${contact.id}`, "DELETE");
    setBusy(false);
    setRemoving(null);
    if (!r.ok) return setMessage({ ok: false, text: r.body.error ?? "That contact couldn't be removed. Try again in a minute." });
    setContacts(list.filter((c) => c.id !== contact.id));
    setMessage({ ok: true, text: `${contact.name} is removed.` });
    setFinished((n) => n + 1);
  }

  return (
    <Card className="my-6">
      <CardHeader className="mb-2">
        <CardTitle>Who we contact</CardTitle>
        <CardDescription>
          We email the people you choose when a report is ready. The email holds nothing from the report, and they can&apos;t sign in to your account. If we need to ring you about something urgent, we use your call order. It isn&apos;t an emergency line, and we can&apos;t promise when we&apos;d ring.
        </CardDescription>
      </CardHeader>

      {contacts === null && <p className="text-sm text-cybermuted">Loading…</p>}
      {contacts === "failed" && (
        <p role="alert" className="text-sm text-danger">
          Your contacts couldn&apos;t be loaded. Refresh to try again.
        </p>
      )}
      {Array.isArray(contacts) && list.length === 0 && <p className="text-sm text-cybermuted">Nobody listed yet, so we only have the account owner&apos;s email address.</p>}
      {list.length > 0 && (
        <ul className="divide-y divide-cyberborder">
          {list.map((c) => (
            <li key={c.id} className="flex flex-wrap items-start justify-between gap-3 py-3 text-sm">
              <div className="min-w-0 space-y-0.5">
                <p className="break-words text-cybertext">
                  <span className="font-semibold">{c.name}</span>
                  {c.role && <span className="text-cybermuted">, {c.role}</span>}
                </p>
                <p className="break-all text-xs text-cybermuted">{[c.email, c.phone].filter(Boolean).join(", ")}</p>
                <p className="text-xs text-cybermuted">
                  {c.gets_reports ? "Emailed when a report is ready" : "Not emailed about reports"}. {urgentLabel(c.urgent_order)}.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                {removing === c.id ? (
                  <>
                    <Button size="sm" variant="danger" className={TALL} aria-label={`Yes, remove ${c.name}`} disabled={busy} onClick={() => void remove(c)}>
                      Yes, remove
                    </Button>
                    <Button size="sm" variant="ghost" className={TALL} aria-label={`Keep ${c.name}`} disabled={busy} onClick={() => setRemoving(null)}>
                      Keep
                    </Button>
                  </>
                ) : (
                  <>
                    <Button size="sm" variant="secondary" className={TALL} aria-label={`Edit ${c.name}`} disabled={busy} onClick={() => open(c)}>
                      Edit
                    </Button>
                    <Button size="sm" variant="ghost" className={TALL} aria-label={`Remove ${c.name}`} disabled={busy} onClick={() => setRemoving(c.id)}>
                      Remove
                    </Button>
                  </>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}

      {editing && (
        <form onSubmit={save} noValidate aria-label={editing === "new" ? "Add a contact" : "Edit a contact"} className="mt-4 space-y-4 border-t border-cyberborder pt-4 text-sm">
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor={`${id}-name`}>Name</Label>
              <Input id={`${id}-name`} ref={nameRef} className={TALL} required maxLength={CONTACT_NAME_MAX} autoComplete="off" value={form.name} onChange={(e) => set({ name: e.target.value })} />
            </div>
            <div className="space-y-1">
              <Label htmlFor={`${id}-role`}>Role (optional)</Label>
              <Input id={`${id}-role`} className={TALL} maxLength={CONTACT_NAME_MAX} autoComplete="off" value={form.role} onChange={(e) => set({ role: e.target.value })} placeholder="Office manager" />
            </div>
            <div className="space-y-1">
              <Label htmlFor={`${id}-email`}>Email</Label>
              <Input id={`${id}-email`} type="email" className={TALL} maxLength={CONTACT_EMAIL_MAX} autoComplete="off" value={form.email ?? ""} onChange={(e) => set({ email: e.target.value })} />
            </div>
            <div className="space-y-1">
              <Label htmlFor={`${id}-phone`}>Phone</Label>
              <Input id={`${id}-phone`} type="tel" className={TALL} maxLength={CONTACT_PHONE_MAX} autoComplete="off" value={form.phone ?? ""} onChange={(e) => set({ phone: e.target.value })} />
            </div>
          </div>
          <label className={`flex min-h-6 items-center gap-2 text-cybertext ${TALL}`}>
            <input type="checkbox" className="size-4 accent-neon" checked={form.gets_reports} onChange={(e) => set({ gets_reports: e.target.checked })} />
            Email them when a report is ready
          </label>
          <div className="space-y-1">
            <Label htmlFor={`${id}-urgent`}>Urgent calls</Label>
            <select
              id={`${id}-urgent`}
              value={form.urgent_order ?? ""}
              onChange={(e) => set({ urgent_order: e.target.value ? Number(e.target.value) : null })}
              className={`block h-10 w-full max-w-xs rounded-md border border-cyberborder bg-cyberbg px-3 text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 ${TALL}`}
            >
              <option value="">{urgentLabel(null)}</option>
              {freePlaces(list, editing).map((n) => (
                <option key={n} value={n}>
                  {urgentLabel(n)}
                </option>
              ))}
            </select>
          </div>
          <p className="text-xs text-cybermuted">Let them know you&apos;ve given us their details.</p>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" className={TALL} disabled={busy}>
              {busy ? "Saving…" : "Save contact"}
            </Button>
            <Button variant="ghost" className={TALL} disabled={busy} onClick={close}>
              Cancel
            </Button>
          </div>
        </form>
      )}

      {message && (
        <p role={message.ok ? "status" : "alert"} className={`mt-3 text-sm ${message.ok ? "text-cybermuted" : "text-danger"}`}>
          {message.text}
        </p>
      )}
      {Array.isArray(contacts) && (
        <div className="mt-4">
          {list.length >= MAX_LOOKOUT_CONTACTS ? (
            <p className="text-sm text-cybermuted">That&apos;s the most you can list ({MAX_LOOKOUT_CONTACTS}). Remove someone to add another.</p>
          ) : (
            <Button ref={addRef} variant="secondary" className={TALL} disabled={busy || editing !== null} onClick={() => open()}>
              Add a contact
            </Button>
          )}
        </div>
      )}
    </Card>
  );
}
