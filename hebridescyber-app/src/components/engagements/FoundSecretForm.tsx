"use client";

// Saves a password or key found during a test (/api/admin/engagement-handling).
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";

const EMPTY = { host: "", label: "", username: "", secret: "" };
export type FoundSecret = typeof EMPTY;

/** `onSave` answers true when it went through, which clears the form. */
export function FoundSecretForm({ hosts, busy, onSave }: { hosts: string[]; busy: boolean; onSave: (s: FoundSecret) => Promise<boolean> }) {
  const [form, setForm] = useState(EMPTY);
  const field = (key: keyof FoundSecret) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value });
  return (
    <form
      className="flex flex-wrap items-end gap-3"
      autoComplete="off"
      onSubmit={async (e) => {
        e.preventDefault();
        if (await onSave(form)) setForm(EMPTY);
      }}
    >
      <div className="max-w-full space-y-1">
        <Label htmlFor="found-host">Found on</Label>
        <select id="found-host" className="block h-10 max-w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext" value={form.host} onChange={field("host")}>
          <option value="">Choose a system</option>
          {hosts.map((h) => (
            <option key={h} value={h}>
              {h}
            </option>
          ))}
        </select>
      </div>
      <div className="space-y-1">
        <Label htmlFor="found-label">What it opens</Label>
        <Input id="found-label" maxLength={200} value={form.label} onChange={field("label")} />
      </div>
      <div className="space-y-1">
        <Label htmlFor="found-username">Username (optional)</Label>
        <Input id="found-username" maxLength={300} autoComplete="off" value={form.username} onChange={field("username")} />
      </div>
      <div className="space-y-1">
        <Label htmlFor="found-secret">Password or key</Label>
        <Input id="found-secret" type="password" maxLength={5000} autoComplete="new-password" value={form.secret} onChange={field("secret")} />
      </div>
      <Button type="submit" variant="secondary" disabled={busy || !form.host || !form.label.trim() || !form.secret}>
        Save a found secret
      </Button>
    </form>
  );
}
