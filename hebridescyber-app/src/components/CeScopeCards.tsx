"use client";

// The two things the Cyber Essentials page keeps besides the answers: which
// cloud services the company uses, with whether MFA is on for each, and when the
// certificate they hold runs out. Saved by /api/account/ce-profile. The list
// also feeds the answers below it (src/lib/ceCloudServices.ts).
import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { CLOUD_MFA, CLOUD_MFA_LABEL, MAX_CLOUD_SERVICES, type CloudMfa, type CloudService } from "@/lib/ceCloudServices";
import type { CeProfile } from "@/lib/ceProfile";

const SELECT = "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 disabled:opacity-50 sm:w-64";

function MfaSelect({ id, label, value, disabled, onChange }: { id: string; label: string; value: CloudMfa; disabled?: boolean; onChange: (v: CloudMfa) => void }) {
  return (
    <select id={id} aria-label={label} className={SELECT} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value as CloudMfa)}>
      {CLOUD_MFA.map((v) => (
        <option key={v} value={v}>{CLOUD_MFA_LABEL[v]}</option>
      ))}
    </select>
  );
}

/** `save` keeps the change only once the server has it, and resolves to what went wrong, or null. */
type Props = { profile: CeProfile; save: (change: Partial<CeProfile>) => Promise<string | null> };

export function CloudServicesCard({ profile, save }: Props) {
  const services = profile.cloudServices;
  const [name, setName] = useState("");
  const [mfa, setMfa] = useState<CloudMfa>("everyone");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function put(next: CloudService[]): Promise<boolean> {
    setBusy(true);
    const problem = await save({ cloudServices: next });
    setBusy(false);
    setError(problem);
    return problem === null;
  }

  async function add(e: React.FormEvent) {
    e.preventDefault();
    const wanted = name.trim();
    if (!wanted) return;
    if (services.some((s) => s.name.toLowerCase() === wanted.toLowerCase())) return setError(`${wanted} is already on the list.`);
    if (await put([...services, { name: wanted, mfa }])) {
      setName("");
      setMfa("everyone");
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Your cloud services</CardTitle>
        <CardDescription>
          Every service that holds or handles your company&apos;s data is in scope, and none can be left out. Since April 2026, one that offers multi-factor authentication (MFA) without it turned on fails the assessment. Include email, files, accounts, payroll, CRM and hosting.
        </CardDescription>
      </CardHeader>
      {error && <Alert variant="danger" role="alert" className="mb-3">{error}</Alert>}
      {services.length === 0 ? (
        <p className="text-sm text-cybermuted">No services listed yet.</p>
      ) : (
        <ul className="divide-y divide-cyberborder" aria-label="Cloud services">
          {services.map((s, i) => (
            <li key={s.name} className="flex flex-col gap-2 py-3 sm:flex-row sm:items-center">
              <span className="min-w-0 flex-1 break-words text-sm text-cybertext">{s.name}</span>
              <MfaSelect id={`cloud-${i}`} label={`MFA on ${s.name}`} value={s.mfa} disabled={busy} onChange={(v) => void put(services.map((x) => (x === s ? { ...x, mfa: v } : x)))} />
              <Button type="button" variant="ghost" size="sm" disabled={busy} aria-label={`Remove ${s.name}`} onClick={() => void put(services.filter((x) => x !== s))}>
                Remove
              </Button>
            </li>
          ))}
        </ul>
      )}
      {services.length < MAX_CLOUD_SERVICES && (
        <form onSubmit={add} className="mt-3 flex flex-col gap-3 border-t border-cyberborder pt-4 sm:flex-row sm:items-end">
          <div className="min-w-0 flex-1">
            <Label htmlFor="cloud-name">Service</Label>
            <Input id="cloud-name" className="mt-1" maxLength={100} placeholder="Microsoft 365" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div>
            <Label htmlFor="cloud-mfa">MFA</Label>
            <div className="mt-1"><MfaSelect id="cloud-mfa" label="MFA" value={mfa} onChange={setMfa} /></div>
          </div>
          <Button type="submit" variant="secondary" disabled={busy || !name.trim()}>Add service</Button>
        </form>
      )}
    </Card>
  );
}

const DAY_MS = 86_400_000;
const longDate = (date: string) => new Date(`${date}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** How long is left, in words. The certificate still counts on the day it runs out. */
export function renewalText(date: string, now: Date): string {
  const days = Math.round((Date.parse(`${date}T00:00:00Z`) - Date.parse(`${now.toISOString().slice(0, 10)}T00:00:00Z`)) / DAY_MS);
  if (days < 0) return `Ran out on ${longDate(date)}. You don't hold a current certificate until you renew.`;
  return `Runs out on ${longDate(date)}${days === 0 ? ", today" : `, in ${days} day${days === 1 ? "" : "s"}`}.`;
}

export function RenewalCard({ profile, save }: Props) {
  const saved = profile.certificateExpiresOn;
  const [date, setDate] = useState(saved ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function put(next: string | null) {
    setBusy(true);
    const problem = await save({ certificateExpiresOn: next });
    setBusy(false);
    setError(problem);
    if (!problem) setDate(next ?? "");
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Certificate renewal</CardTitle>
        <CardDescription>If you already hold a certificate, give us the date it runs out. We&apos;ll email you 60 days before, 14 days before, and if it runs out.</CardDescription>
      </CardHeader>
      {error && <Alert variant="danger" role="alert" className="mb-3">{error}</Alert>}
      {saved && <p className="mb-3 text-sm text-cybertext">{renewalText(saved, new Date())}</p>}
      <form
        className="flex flex-col gap-3 sm:flex-row sm:items-end"
        onSubmit={(e) => {
          e.preventDefault();
          if (date) void put(date);
        }}
      >
        <div>
          <Label htmlFor="ce-expiry">Runs out on</Label>
          <Input id="ce-expiry" type="date" className="mt-1" value={date} onChange={(e) => setDate(e.target.value)} />
        </div>
        <Button type="submit" variant="secondary" disabled={busy || !date || date === saved}>Save date</Button>
        {saved && (
          <Button type="button" variant="ghost" disabled={busy} onClick={() => void put(null)}>Clear</Button>
        )}
      </form>
    </Card>
  );
}
