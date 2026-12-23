"use client";

// Passwords, keys and evidence on the customer's engagement page
// (/api/engagements/<id>/handling, migration 113): hand over sign-in details for
// the test, open a secret we found so it can be changed, and see when evidence
// will be deleted. A value they handed over is never shown back.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import type { SecretEntry } from "@/lib/engagementHandling";
import { SecretList, type OpenedSecret } from "@/components/engagements/SecretList";

type Data = { secrets: SecretEntry[]; canAdd: boolean; hosts: string[]; evidence: { days: number; deleteOn: string | null; deletedAt: string | null }; approval: { at: string; secondPerson: boolean } | null };
const EMPTY = { host: "", label: "", username: "", secret: "" };

export default function EngagementHandlingSection({ engagementId, accessToken }: { engagementId: string; accessToken: string }) {
  const [data, setData] = useState<Data | null>(null);
  const [failed, setFailed] = useState(false);
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState(EMPTY);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const r = await fetch(`/api/engagements/${engagementId}/handling`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    setFailed(!r?.ok);
    if (r?.ok) setData((await r.json()) as Data);
  }, [engagementId, accessToken]);
  useEffect(() => {
    void load();
  }, [load]);

  async function send<T>(body: object): Promise<T | null> {
    setBusy(true);
    setError(null);
    const r = await fetch(`/api/engagements/${engagementId}/handling`, { method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
    const answer = (await r?.json().catch(() => null)) as (T & { error?: string }) | null;
    setBusy(false);
    if (r?.ok && answer) return answer;
    setError(answer?.error ?? "That didn't go through. Try again.");
    return null;
  }

  if (!data) return failed ? <p className="mt-6 text-sm text-cybermuted">Passwords and evidence dates couldn&apos;t be loaded. Refresh to try again.</p> : null;
  const { secrets, evidence, approval } = data;
  const field = (key: keyof typeof EMPTY) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value });

  return (
    <Card className="mt-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">Passwords, keys and evidence</CardTitle>
          <CardDescription>
            Hand over a sign-in for us to test with, rather than emailing it. It&apos;s stored encrypted, only your testing team can open it, each opening is recorded, and it&apos;s erased when the engagement ends. Use an account made for the test, not your own.
          </CardDescription>
        </div>
      </CardHeader>
      {error && (
        <Alert variant="danger" role="alert" className="mb-3">
          {error}
        </Alert>
      )}
      <SecretList
        secrets={secrets}
        busy={busy}
        canOpen={(s) => s.kind === "found"}
        onOpen={(id) => send<OpenedSecret>({ action: "open", secretId: id })}
        onErase={async (id) => {
          if (await send({ action: "erase", secretId: id })) await load();
        }}
      />

      {data.canAdd && !adding && (
        <Button variant="secondary" className="mt-3" onClick={() => setAdding(true)}>
          Hand over a sign-in
        </Button>
      )}
      {data.canAdd && adding && (
        <form
          className="mt-3 space-y-3"
          autoComplete="off"
          onSubmit={async (e) => {
            e.preventDefault();
            if (!(await send({ action: "add", ...form }))) return;
            setForm(EMPTY);
            setAdding(false);
            await load();
          }}
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="secret-host">System</Label>
              <select id="secret-host" className="block h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext" value={form.host} onChange={field("host")}>
                <option value="">Choose a system</option>
                {data.hosts.map((h) => (
                  <option key={h} value={h}>
                    {h}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1">
              <Label htmlFor="secret-label">What is it for?</Label>
              <Input id="secret-label" maxLength={200} placeholder="For example: standard user" value={form.label} onChange={field("label")} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="secret-username">Username (optional)</Label>
              <Input id="secret-username" maxLength={300} autoComplete="off" value={form.username} onChange={field("username")} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="secret-value">Password or key</Label>
              <Input id="secret-value" type="password" maxLength={5000} autoComplete="new-password" value={form.secret} onChange={field("secret")} />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy || !form.host || !form.label.trim() || !form.secret}>
              Save it encrypted
            </Button>
            <Button
              type="button"
              variant="ghost"
              disabled={busy}
              onClick={() => {
                setForm(EMPTY);
                setAdding(false);
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      )}

      <p className="mt-4 text-sm text-cybermuted">
        {evidence.deletedAt
          ? `Evidence and messages from this test were deleted on ${evidence.deletedAt.slice(0, 10)}. What was found, and how to fix it, is kept.`
          : evidence.deleteOn
            ? `Evidence and messages from this test will be deleted on ${evidence.deleteOn.slice(0, 10)}. Download your report before then if you need it.`
            : `Evidence and messages from this test are deleted ${evidence.days} days after the engagement ends.`}{" "}
        If you ask for a retest, deletion waits for it, and what we told you about it is kept for at least 30 days. Results of any scans are separate: like all scan results in your account, they&apos;re kept for 12 months.
      </p>
      {approval?.secondPerson && <p className="mt-1 text-sm text-cybermuted">A second member of our team checked this engagement before testing was authorised, on {approval.at.slice(0, 10)}.</p>}
    </Card>
  );
}
