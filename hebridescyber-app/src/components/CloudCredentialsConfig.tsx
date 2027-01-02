"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { supabase } from "@/lib/supabaseClient";
import { AWS_READ_POLICY, CLOUD_SERVICES, isCloudService } from "@/lib/cloudSystems/types";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import AwsRoleConnect from "./AwsRoleConnect";

type Connectable = "aws" | "azure" | "cloudflare";
type Provider = Connectable | "gcp";
type CloudAccount = {
  id: string;
  provider: Provider;
  label: string;
  created_at: string;
  systems_status: "read" | "refused" | "failed" | null;
  systems_checked_at: string | null;
  systems_found: number | null;
  systems_unread: string[];
};
type Message = { variant: "success" | "warning" | "danger"; text: string };

const PROVIDERS: Record<Provider, string> = { aws: "AWS", azure: "Azure", gcp: "Google Cloud", cloudflare: "Cloudflare" };
const FIELDS: Record<Connectable, Array<{ key: string; label: string; secret?: boolean; placeholder?: string; start?: string }>> = {
  aws: [
    { key: "accessKeyId", label: "Access key ID", placeholder: "AKIA..." },
    { key: "secretAccessKey", label: "Secret access key", secret: true },
    { key: "region", label: "Main region", start: "us-east-1" },
  ],
  azure: [
    { key: "tenantId", label: "Tenant ID" },
    { key: "clientId", label: "Client ID" },
    { key: "clientSecret", label: "Client secret", secret: true },
    { key: "subscriptionId", label: "Subscription ID" },
  ],
  cloudflare: [{ key: "apiToken", label: "API token", secret: true }],
};
const starting = (p: Connectable) => Object.fromEntries(FIELDS[p].map((f) => [f.key, f.start ?? ""]));

const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const systems = (n: number) => `${n.toLocaleString("en-GB")} internet-facing ${n === 1 ? "system" : "systems"}`;
const services = (unread: string[]) => unread.map((s) => (isCloudService(s) ? CLOUD_SERVICES[s] : s)).join(", ");
const refused = (p: Provider) => `${PROVIDERS[p]} refused these details. Check they are right, still active and have the access shown under "Add account", then save them again with the same label.`;

async function api(path: string, method: "GET" | "POST" | "DELETE", body?: unknown): Promise<{ ok: boolean; json: Record<string, unknown> }> {
  try {
    const { data: { session } } = await supabase.auth.getSession();
    if (!session) return { ok: false, json: { error: "Your session has ended. Sign in again." } };
    const res = await fetch(path, {
      ...(method === "GET" ? {} : { method, body: JSON.stringify(body) }),
      headers: { Authorization: `Bearer ${session.access_token}`, ...(method === "GET" ? {} : { "Content-Type": "application/json" }) },
    });
    return { ok: res.ok, json: await res.json().catch(() => ({})) };
  } catch {
    return { ok: false, json: {} };
  }
}

/** What the last look at an account found, in its row. */
function LastLook({ account: a }: { account: CloudAccount }) {
  if (a.provider === "gcp") return <p className="text-xs text-cybermuted">Used for posture checks. We don&apos;t list Google Cloud systems.</p>;
  if (!a.systems_status || !a.systems_checked_at) return <p className="text-xs text-cybermuted">Systems not listed yet.</p>;
  if (a.systems_status === "refused") return <p className="text-xs text-warning">{refused(a.provider)}</p>;
  if (a.systems_status === "failed") return <p className="text-xs text-warning">We couldn&apos;t finish the check on {day(a.systems_checked_at)}. Nothing was removed from your assets.</p>;
  return (
    <>
      <p className="text-xs text-cybermuted">
        {systems(a.systems_found ?? 0)}, checked {day(a.systems_checked_at)}
      </p>
      {a.systems_unread.length > 0 && <p className="text-xs text-warning">Not read: {services(a.systems_unread)}. Check the access you gave us covers these.</p>}
    </>
  );
}

export default function CloudCredentialsConfig() {
  const [accounts, setAccounts] = useState<CloudAccount[] | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [adding, setAdding] = useState(false);
  const [provider, setProvider] = useState<Connectable>("aws");
  const [label, setLabel] = useState("");
  const [values, setValues] = useState<Record<string, string>>(starting("aws"));
  /** "save", or the id of the account being checked or removed. */
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<Message | null>(null);

  const load = useCallback(async (): Promise<CloudAccount[] | null> => {
    const { ok, json } = await api("/api/account/cloud-credentials", "GET");
    const list = ok && Array.isArray(json.credentials) ? (json.credentials as CloudAccount[]) : null;
    if (list) setAccounts(list);
    setLoadFailed(!list);
    return list;
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const start = (p: Connectable) => {
    setProvider(p);
    setValues(starting(p));
  };

  async function check(a: Pick<CloudAccount, "id" | "label" | "provider">): Promise<Message> {
    const { ok, json } = await api("/api/account/cloud-systems", "POST", { id: a.id });
    if (!ok) return { variant: "danger", text: typeof json.error === "string" ? json.error : "We couldn't check that account. Try again." };
    if (json.status === "refused") return { variant: "danger", text: `${a.label}: ${refused(a.provider)}` };
    if (json.status === "skipped") return { variant: "warning", text: `${a.label}: an account connected by a role can't be checked from here.` };
    const unread = Array.isArray(json.unread) ? (json.unread as string[]) : [];
    const found = `${a.label}: ${systems(Number(json.found) || 0)} found.`;
    return unread.length > 0 ? { variant: "warning", text: `${found} We couldn't read ${services(unread)}.` } : { variant: "success", text: found };
  }

  async function checkNow(a: CloudAccount) {
    setBusy(a.id);
    setMessage(null);
    setMessage(await check(a));
    await load();
    setBusy(null);
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy("save");
    setMessage(null);
    const { ok, json } = await api("/api/account/cloud-credentials", "POST", { provider, label, credentials: values });
    if (!ok) setMessage({ variant: "danger", text: typeof json.error === "string" ? json.error : "We couldn't save that account. Try again." });
    else {
      const saved = (await load())?.find((a) => a.provider === provider && a.label === label);
      setMessage(saved ? await check(saved) : { variant: "success", text: "Account saved." });
      setAdding(false);
      setLabel("");
      start("aws");
      await load();
    }
    setBusy(null);
  }

  async function remove(a: CloudAccount) {
    setBusy(a.id);
    const { ok, json } = await api("/api/account/cloud-credentials", "DELETE", { id: a.id });
    setMessage(ok ? { variant: "success", text: `${a.label} disconnected. Its systems stay in your assets, marked as no longer seen.` } : { variant: "danger", text: typeof json.error === "string" ? json.error : "We couldn't disconnect that account. Try again." });
    await load();
    setBusy(null);
  }

  return (
    <div className="rounded-lg border border-cyberborder bg-cyberpanel p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-cybertext">Cloud accounts</h3>
        <Button variant="secondary" size="sm" onClick={() => { setAdding(!adding); setMessage(null); }}>
          {adding ? "Cancel" : "Add account"}
        </Button>
      </div>
      <p className="mb-4 text-sm text-cybermuted">
        Connect Azure, AWS or Cloudflare with read-only access. Every day we list the systems each account has open to the internet and add them to your assets, including ones nobody remembers. Scans also check storage and account settings in Azure and AWS. We never scan a system just because we listed it.
      </p>

      {message && <Alert variant={message.variant} className="mb-4">{message.text}</Alert>}

      {adding && (
        <form onSubmit={save} className="mb-4 space-y-3 rounded-md border border-cyberborder bg-cyberbg p-4">
          <div className="space-y-1">
            <Label htmlFor="cloud-provider">Provider</Label>
            <select id="cloud-provider" value={provider} onChange={(e) => start(e.target.value as Connectable)} className="h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus-visible:outline-solid focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-neon">
              <option value="aws">AWS</option>
              <option value="azure">Azure</option>
              <option value="cloudflare">Cloudflare (DNS only)</option>
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="cloud-label">Label</Label>
            <Input id="cloud-label" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Production" maxLength={100} required />
          </div>
          {FIELDS[provider].map((f) => (
            <div key={f.key} className="space-y-1">
              <Label htmlFor={`cloud-${f.key}`}>{f.label}</Label>
              <Input id={`cloud-${f.key}`} type={f.secret ? "password" : "text"} autoComplete="off" value={values[f.key] ?? ""} onChange={(e) => setValues((v) => ({ ...v, [f.key]: e.target.value }))} placeholder={f.placeholder} required />
            </div>
          ))}
          {provider === "aws" ? (
            <div className="space-y-2 text-sm text-cybermuted">
              <p>Create an IAM user with only this policy. It can list and read settings, and can&apos;t change anything or open your files.</p>
              <pre tabIndex={0} role="region" aria-label="AWS policy" className="max-h-56 overflow-auto rounded-md border border-cyberborder bg-cyberpanel p-3 font-mono text-xs text-cybertext">{AWS_READ_POLICY}</pre>
            </div>
          ) : provider === "cloudflare" ? (
            <p className="text-sm text-cybermuted">Create an API token in Cloudflare with two permissions, Zone Read and DNS Read, for the zones you want listed, and nothing more. It lets us read your DNS records, and not change them. We list the names that point to a public address or another service.</p>
          ) : (
            <p className="text-sm text-cybermuted">Register an app in Microsoft Entra ID and give it the Reader role on the subscription, nothing more. Reader can see your resources and their settings, and can&apos;t change them or open your files.</p>
          )}
          <Button type="submit" disabled={busy !== null}>{busy === "save" ? "Saving and checking" : "Save and check"}</Button>
        </form>
      )}

      {loadFailed && <Alert variant="danger" className="mb-4">We couldn&apos;t load your cloud accounts. Reload the page to try again.</Alert>}
      {accounts === null ? (
        !loadFailed && <p className="text-sm text-cybermuted">Loading...</p>
      ) : accounts.length === 0 ? (
        <p className="text-sm text-cybermuted">No cloud accounts connected.</p>
      ) : (
        <ul className="space-y-2">
          {accounts.map((a) => (
            <li key={a.id} className="flex flex-wrap items-start justify-between gap-3 rounded-md border border-cyberborder bg-cyberbg p-3">
              <div className="min-w-0 space-y-1">
                <p className="text-sm text-cybertext">
                  <span className="break-words font-medium">{a.label}</span> <span className="text-cybermuted">{PROVIDERS[a.provider]}, added {day(a.created_at)}</span>
                </p>
                <LastLook account={a} />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {(a.systems_found ?? 0) > 0 && (
                  <Button asChild variant="ghost" size="sm">
                    <Link href="/dashboard/assets/register?seen_by=cloud_account">View in Assets</Link>
                  </Button>
                )}
                {a.provider !== "gcp" && (
                  <Button variant="secondary" size="sm" disabled={busy !== null} aria-label={`Check now: ${a.label}`} onClick={() => checkNow(a)}>
                    {busy === a.id ? "Checking" : "Check now"}
                  </Button>
                )}
                <Button variant="ghost" size="sm" disabled={busy !== null} aria-label={`Disconnect ${a.label}`} onClick={() => remove(a)}>
                  Disconnect
                </Button>
              </div>
            </li>
          ))}
        </ul>
      )}

      <AwsRoleConnect />
    </div>
  );
}
