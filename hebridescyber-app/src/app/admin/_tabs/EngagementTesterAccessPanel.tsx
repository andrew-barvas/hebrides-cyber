"use client";

// The Tester access box in the admin Engagements tab (/api/admin/engagement-tester-access,
// migration 172): give somebody who isn't an admin access to this one engagement.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { formatWhen } from "@/lib/engagementStatus";
import type { TesterEntry } from "@/lib/engagementTesterAccess";
import type { EngagementState } from "@/lib/exploitability/types";
import { apiFetch } from "../_shared";

const ROUTE = "/api/admin/engagement-tester-access";
const EMPTY = { email: "", endsOn: "", mayOpenSecrets: false, agreed: false };

export default function EngagementTesterAccessPanel({ engagementId, state, expiresAt, token }: { engagementId: string; state: EngagementState; expiresAt: string | null; token: string }) {
  const [testers, setTesters] = useState<TesterEntry[] | null>(null);
  const [form, setForm] = useState(EMPTY);
  const [notice, setNotice] = useState<{ variant: "success" | "danger"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [now] = useState(() => Date.now());

  const load = useCallback(async () => {
    try {
      setTesters((await apiFetch<{ testers: TesterEntry[] }>(`${ROUTE}?engagementId=${engagementId}`, token)).testers);
    } catch (e) {
      setNotice({ variant: "danger", text: `Couldn't load the testers: ${(e as Error).message}` });
    }
  }, [engagementId, token]);
  useEffect(() => {
    void load();
  }, [load]);

  async function send(body: Record<string, unknown>, done: string): Promise<boolean> {
    setBusy(true);
    setNotice(null);
    try {
      await apiFetch(ROUTE, token, { method: "POST", body: JSON.stringify({ engagementId, ...body }) });
      setNotice({ variant: "success", text: done });
      await load();
      return true;
    } catch (e) {
      setNotice({ variant: "danger", text: (e as Error).message });
      return false;
    } finally {
      setBusy(false);
    }
  }

  if (!testers) return notice ? <Alert variant={notice.variant}>{notice.text}</Alert> : null;
  const expires = expiresAt ? Date.parse(expiresAt) : Infinity;
  const over = state === "closed" || state === "aborted" || expires <= now;
  const until = (t: TesterEntry) => (Date.parse(t.ends_at) < expires ? t.ends_at : expiresAt);
  const status = (t: TesterEntry) => (t.removed_at ? `Taken off ${formatWhen(t.removed_at)}` : over || Date.parse(t.ends_at) <= now ? "Access has ended" : `Access until ${formatWhen(until(t))}${t.may_open_secrets ? ", may open passwords" : ""}`);
  return (
    <section className="space-y-3 border-t border-cyberborder pt-4">
      <CardTitle as="h3">Tester access</CardTitle>
      <p className="text-sm text-cybermuted">A sign-in for someone who isn&apos;t an admin, on this engagement only. It doesn&apos;t name them to the customer: do that under &quot;Who is testing&quot;. They draft findings and you confirm them. They work at /testing, so send them that address.</p>
      {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
      {testers.length === 0 && <p className="text-sm text-cybermuted">Nobody has access.</p>}
      <ul className="space-y-1 text-sm">
        {testers.map((t) => (
          <li key={t.id} className="flex flex-wrap items-center gap-x-3">
            <span className="break-all font-mono text-xs">{t.email ?? "Account deleted"}</span>
            <span className="text-cybermuted">{status(t)}</span>
            {!t.removed_at && !over && (
              <Button variant="ghost" size="sm" disabled={busy} aria-label={`Take ${t.email ?? "this tester"} off`} onClick={() => void send({ action: "remove", testerId: t.id }, "Taken off. They can't open this engagement any more.")}>
                Take off
              </Button>
            )}
          </li>
        ))}
      </ul>
      {!over && (
        <form
          className="space-y-3"
          onSubmit={async (e) => {
            e.preventDefault();
            // To the end of the day chosen, where the admin is.
            const endsAt = new Date(`${form.endsOn}T23:59:59`).toISOString();
            if (await send({ action: "assign", email: form.email.trim(), endsAt, mayOpenSecrets: form.mayOpenSecrets, agreed: form.agreed }, "Saved.")) setForm(EMPTY);
          }}
        >
          <div className="flex flex-wrap items-end gap-3">
            <div className="w-full max-w-sm space-y-1">
              <Label htmlFor="tester-email">Tester&apos;s account email</Label>
              <Input id="tester-email" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="tester-ends">Last day of access</Label>
              <Input id="tester-ends" type="date" value={form.endsOn} onChange={(e) => setForm({ ...form, endsOn: e.target.value })} />
            </div>
          </div>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-1 accent-neon" checked={form.mayOpenSecrets} onChange={(e) => setForm({ ...form, mayOpenSecrets: e.target.checked })} />
            May open this engagement&apos;s passwords while testing is open
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-1 accent-neon" checked={form.agreed} onChange={(e) => setForm({ ...form, agreed: e.target.checked })} />
            They have signed our terms, and the customer&apos;s agreement allows an outside tester
          </label>
          <Button type="submit" variant="secondary" disabled={busy || !form.email.trim() || !form.endsOn || !form.agreed}>
            Give access
          </Button>
          <p className="text-xs text-cybermuted">Give access to the same person again to change their date or permission.</p>
        </form>
      )}
    </section>
  );
}
