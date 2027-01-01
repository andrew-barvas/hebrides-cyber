"use client";

import { useCallback, useEffect, useId, useState } from "react";
import Link from "next/link";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { DEFAULT_KEY_LIFETIME, KEY_LIFETIMES, keyEndState } from "@/lib/apiKeyExpiry";
import { API_SCOPES, BUILD_KEYS, DEFAULT_KEY_SCOPES, SCOPE_LABELS, UNLAUNCHED_SCOPES, beyondABuild, offeredScopes, type ApiScope } from "@/lib/apiScopes";

type ApiKey = {
  id: string;
  name: string;
  key_prefix: string;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
  /** Empty = any address. */
  allowed_cidrs: string[];
  last_blocked_ip: string | null;
  last_blocked_at: string | null;
  /** What the key may do (migration 094). */
  scopes?: ApiScope[];
  /** When it stops working (migration 202). Null = never. */
  expires_at?: string | null;
};

/** The choice's value in the form: a number of days, or "none". */
const lifetimeOf = (value: string) => (value === "none" ? null : Number(value));

function LifetimeSelect({ label, value, onChange }: { label: string; value: string; onChange: (value: string) => void }) {
  const id = useId();
  return (
    <div className="flex w-full flex-wrap items-center gap-2">
      <Label htmlFor={id} className="text-xs">{label}</Label>
      <select
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="rounded-md border border-cyberborder bg-cyberbg px-2 py-1.5 text-sm text-cybertext transition-colors focus:border-neon"
      >
        {KEY_LIFETIMES.map((days) => (
          <option key={days} value={days}>{days === 365 ? "1 year" : `${days} days`}</option>
        ))}
        <option value="none">No end date</option>
      </select>
    </div>
  );
}

function EndDate({ expiresAt }: { expiresAt: string | null | undefined }) {
  const state = keyEndState(expiresAt);
  if (state === "none") return <p className="mt-0.5 text-xs text-cybermuted">No end date</p>;
  if (state === "ended") return <p className="mt-0.5 text-xs text-danger">Stopped working on {formatDate(expiresAt!)}. Make a new key to replace it.</p>;
  return <p className={cn("mt-0.5 text-xs", state === "soon" ? "text-warning" : "text-cybermuted")}>Stops working on {formatDate(expiresAt!)}</p>;
}

function EndDateEditor({ apiKey, token, onSaved }: { apiKey: ApiKey; token: string; onSaved: () => Promise<void> }) {
  const [value, setValue] = useState(String(DEFAULT_KEY_LIFETIME));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save() {
    setSaving(true);
    setError(null);
    try {
      const res = await fetch("/api/keys", {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ id: apiKey.id, expires_in_days: lifetimeOf(value) }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not save the end date");
      await onSaved();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="mt-3 w-full space-y-2 rounded-md border border-cyberborder bg-cyberbg p-3">
      <LifetimeSelect label="Stops working, counted from today" value={value} onChange={setValue} />
      <p className="text-xs leading-relaxed text-cybermuted">
        We email the account owner 14 days before a key ends, and again when it has. A key that has ended can&apos;t be turned back on.
      </p>
      {error && <p className="text-xs text-danger" role="alert">{error}</p>}
      <Button size="sm" onClick={save} disabled={saving}>
        {saving ? "Saving…" : "Save end date"}
      </Button>
    </div>
  );
}

function AssistantNote({ scopes }: { scopes: ApiScope[] }) {
  // No assistant tool reads penetration tests or the activity log, so those alone give it nothing.
  const readsSomething = scopes.some((s) => s.endsWith(":read") && !["assistant:read", "engagements:read", "activity:read"].includes(s));
  return (
    <p role="note" className="w-full text-xs leading-relaxed text-cybertext/70">
      An AI assistant you give this key to can read what its Read scopes cover: for example your sites, open findings and how to fix them. It can&apos;t start a scan or change anything through this connection. What it reads goes to the company that runs it, so check you&apos;re happy with that first. Make a separate key for it, with only Read scopes ticked.
      {!readsSomething && <strong className="font-semibold"> Also tick at least one Read scope, or it will have nothing to read.</strong>}{" "}
      <Link href="/docs/api#assistant" className="text-neon hover:underline">How to set it up</Link>
    </p>
  );
}

function ScopeChecks({ value, onChange, engagements }: { value: ApiScope[]; onChange: (next: ApiScope[]) => void; engagements: boolean }) {
  const offered = offeredScopes(engagements);
  // One the key already has is always shown, so it can be taken away.
  const shown = API_SCOPES.filter((s) => offered.includes(s) || value.includes(s));
  return (
    <fieldset className="flex w-full flex-wrap gap-3" aria-label="What this key can do">
      {shown.map((scope) => (
        <label key={scope} className="flex items-center gap-1 text-xs text-cybertext/70" title={SCOPE_LABELS[scope].help}>
          <input
            type="checkbox"
            checked={value.includes(scope)}
            onChange={(e) => onChange(e.target.checked ? [...value, scope] : value.filter((s) => s !== scope))}
          />
          {SCOPE_LABELS[scope].label}
        </label>
      ))}
      {shown
        .filter((s) => UNLAUNCHED_SCOPES.includes(s))
        .map((s) => (
          <p key={s} className="w-full text-xs text-cybermuted">
            {SCOPE_LABELS[s].label}: {SCOPE_LABELS[s].help}
          </p>
        ))}
      {value.includes("assistant:read") && <AssistantNote scopes={value} />}
    </fieldset>
  );
}

/** Ticks only what a build needs. */
function BuildKeyChoices({ value, onChange }: { value: ApiScope[]; onChange: (next: ApiScope[]) => void }) {
  return (
    <div role="group" aria-label="For a build system" className="flex w-full flex-wrap items-center gap-2">
      <span className="text-xs text-cybertext/70">For a build system, tick only what it needs:</span>
      {Object.values(BUILD_KEYS).map(({ label, scopes }) => (
        <Button
          key={label}
          size="sm"
          variant="secondary"
          aria-pressed={value.length === scopes.length && scopes.every((s) => value.includes(s))}
          onClick={() => onChange([...scopes])}
        >
          {label}
        </Button>
      ))}
    </div>
  );
}

/** A leaked build key does less when it can do less. Says nothing for a key whose name isn't a build's. */
function BroadBuildKeyNote({ name, scopes, advice }: { name: string; scopes: ApiScope[]; advice: string }) {
  const extra = beyondABuild(name, scopes);
  if (extra.length === 0) return null;
  return (
    <p className="mt-0.5 w-full text-xs text-warning">
      If this key is for a build, it can do more than our build checks need: {extra.map((s) => SCOPE_LABELS[s].label).join(", ")}. {advice}
    </p>
  );
}

function ScopeEditor({ apiKey, token, engagements, onSaved }: { apiKey: ApiKey; token: string; engagements: boolean; onSaved: () => Promise<void> }) {
  const [draft, setDraft] = useState<ApiScope[]>(apiKey.scopes ?? [...DEFAULT_KEY_SCOPES]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save() {
    setSaving(true);
    setError(null);
    try {
      const res = await fetch("/api/keys", {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ id: apiKey.id, scopes: draft }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not save the scopes");
      await onSaved();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="mt-3 w-full space-y-2 rounded-md border border-cyberborder bg-cyberbg p-3">
      <BuildKeyChoices value={draft} onChange={setDraft} />
      <ScopeChecks value={draft} onChange={setDraft} engagements={engagements} />
      {error && <p className="text-xs text-danger" role="alert">{error}</p>}
      <Button size="sm" onClick={save} disabled={saving || draft.length === 0}>
        {saving ? "Saving…" : "Save scopes"}
      </Button>
    </div>
  );
}

function formatDate(iso: string) {
  return new Date(iso).toLocaleDateString("en-GB");
}

function AllowlistEditor({
  apiKey,
  token,
  onSaved,
  onCancel,
}: {
  apiKey: ApiKey;
  token: string;
  onSaved: () => Promise<void>;
  onCancel: () => void;
}) {
  const fieldId = useId();
  const [draft, setDraft] = useState(apiKey.allowed_cidrs.join("\n"));
  const [currentIp, setCurrentIp] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // The address as our API sees it, which is what the allowlist is checked
  // against — not necessarily what a third-party "what's my IP" site shows.
  useEffect(() => {
    let cancelled = false;
    fetch("/api/client-ip")
      .then((res) => (res.ok ? res.json() : null))
      .then((body: { ip?: string } | null) => {
        if (!cancelled && body?.ip) setCurrentIp(body.ip);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const entries = draft.split(/[\s,]+/).filter(Boolean);

  async function save() {
    setSaving(true);
    setError(null);
    try {
      const res = await fetch("/api/keys", {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ id: apiKey.id, allowed_cidrs: entries }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not save the allowlist");
      await onSaved();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="mt-3 w-full space-y-2 rounded-md border border-cyberborder bg-cyberbg p-3">
      <Label htmlFor={fieldId}>Allowed IP addresses and ranges, one per line</Label>
      <textarea
        id={fieldId}
        rows={3}
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        placeholder={"203.0.113.7\n198.51.100.0/24\n2001:db8::/48"}
        spellCheck={false}
        aria-describedby={`${fieldId}-help`}
        className="w-full rounded-md border border-cyberborder bg-cyberpanel px-3 py-2 font-mono text-xs text-cybertext placeholder-cybermuted focus:border-neon transition-colors"
      />
      <p id={`${fieldId}-help`} className="text-xs text-cybermuted leading-relaxed">
        Leave empty to allow any address. From anywhere else this key gets a 401, exactly like an invalid key, so a
        leaked key can&apos;t confirm it&apos;s real. Signing in to the dashboard isn&apos;t affected.
      </p>
      {error && (
        <p className="text-xs text-danger" role="alert">
          {error}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" onClick={save} disabled={saving}>
          {saving ? "Saving…" : "Save allowlist"}
        </Button>
        {currentIp && !entries.includes(currentIp) && (
          <Button size="sm" variant="secondary" onClick={() => setDraft(entries.concat(currentIp).join("\n"))}>
            Add my current IP ({currentIp})
          </Button>
        )}
        <Button size="sm" variant="ghost" onClick={onCancel} disabled={saving}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

export default function ApiKeys({ token }: { token: string }) {
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [loading, setLoading] = useState(true);
  const [name, setName] = useState("");
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Held in component state only, never persisted — the server cannot return
  // it again, so it's shown once and lost on navigation. That's the point.
  const [freshKey, setFreshKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [scopesId, setScopesId] = useState<string | null>(null);
  const [endDateId, setEndDateId] = useState<string | null>(null);
  const [lifetime, setLifetime] = useState(String(DEFAULT_KEY_LIFETIME));
  /** The account has an engagement, so its scope is offered. */
  const [engagements, setEngagements] = useState(false);
  const [newScopes, setNewScopes] = useState<ApiScope[]>([...DEFAULT_KEY_SCOPES]);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/keys", { headers: { Authorization: `Bearer ${token}` } });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not load API keys");
      setKeys(body.keys ?? []);
      setEngagements(body.engagement_options === true);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    load();
  }, [load]);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setCreating(true);
    setError(null);
    try {
      const res = await fetch("/api/keys", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ name, scopes: newScopes, expires_in_days: lifetimeOf(lifetime) }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not create key");
      setFreshKey(body.key);
      setName("");
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setCreating(false);
    }
  }

  async function revoke(id: string) {
    setError(null);
    try {
      const res = await fetch("/api/keys", {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ id }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not revoke key");
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function copyKey() {
    if (!freshKey) return;
    await navigator.clipboard.writeText(freshKey);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  const active = keys.filter((k) => !k.revoked_at);

  return (
    <section className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <h2 className="mb-4 font-mono text-xs text-cybermuted uppercase tracking-wide">// api keys</h2>

      <p className="mb-4 text-xs text-cybertext/50 leading-relaxed">
        Use an API key to run scans from CI or scripts:{" "}
        <code className="font-mono text-neon/70">POST /api/v1/scans</code>. Keys only
        work on domains you&apos;ve already verified. Ready-made templates for GitHub Actions,
        GitLab, Jenkins, Azure DevOps and Bitbucket are in the{" "}
        <Link href="/docs/ci" className="text-neon hover:underline">
          CI setup guide
        </Link>
        . Every route is in the{" "}
        <Link href="/docs/api" className="text-neon hover:underline">
          API reference
        </Link>
        .
      </p>

      {freshKey && (
        <div className="mb-4 rounded-lg border border-neon/30 bg-neon/10 p-4">
          <p className="mb-2 text-xs font-semibold text-neon">
            Copy this key now — it won&apos;t be shown again.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <code className="flex-1 break-all rounded-sm border border-cyberborder bg-cyberbg px-2 py-1.5 font-mono text-xs text-neon">
              {freshKey}
            </code>
            <button
              onClick={copyKey}
              className="rounded-md border border-neon/40 px-3 py-1.5 text-xs font-medium text-neon hover:bg-neon/10 transition-colors"
            >
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <button
            onClick={() => setFreshKey(null)}
            className="mt-3 text-xs text-cybermuted hover:text-cybertext/70"
          >
            I&apos;ve saved it — dismiss
          </button>
        </div>
      )}

      {error && <p className="mb-3 text-xs text-red-400" role="alert">{error}</p>}

      <form onSubmit={create} className="mb-4 flex flex-wrap gap-2">
        <input
          type="text"
          required
          maxLength={60}
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Key name (e.g. GitHub Actions)"
          className="min-w-0 flex-1 sm:min-w-[200px] rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext placeholder-cybertext/30 focus:border-neon focus:outline-hidden transition-colors"
        />
        <button
          type="submit"
          disabled={creating || !name.trim()}
          className="rounded-md bg-neon px-4 py-2 text-sm font-semibold text-cyberbg shadow-glowsm hover:opacity-90 disabled:opacity-40 transition-opacity"
        >
          {creating ? "Creating…" : "Create key"}
        </button>
        <LifetimeSelect label="Stops working after" value={lifetime} onChange={setLifetime} />
        <BuildKeyChoices value={newScopes} onChange={setNewScopes} />
        <ScopeChecks value={newScopes} onChange={setNewScopes} engagements={engagements} />
        <BroadBuildKeyNote name={name} scopes={newScopes} advice="Choose what the build does above to leave those out." />
      </form>

      {loading ? (
        <p className="font-mono text-xs text-cybermuted">// loading…</p>
      ) : active.length === 0 ? (
        <p className="text-xs text-cybermuted">No active keys.</p>
      ) : (
        <ul className="divide-y divide-cyberborder rounded-lg border border-cyberborder">
          {active.map((k) => (
            <li key={k.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
              <div className="min-w-0">
                <p className="text-sm font-medium text-cybertext/80">{k.name}</p>
                <p className="font-mono text-xs text-cybermuted break-all">
                  {k.key_prefix}…
                  {k.last_used_at ? ` · last used ${formatDate(k.last_used_at)}` : " · never used"}
                </p>
                <EndDate expiresAt={k.expires_at} />
                <p className="mt-0.5 text-xs text-cybermuted break-all">
                  {k.allowed_cidrs.length === 0
                    ? "Usable from any IP address"
                    : `Only from ${k.allowed_cidrs.slice(0, 3).join(", ")}${k.allowed_cidrs.length > 3 ? ` +${k.allowed_cidrs.length - 3} more` : ""}`}
                </p>
                <p className="mt-0.5 font-mono text-xs text-cybermuted break-all">
                  {(k.scopes ?? DEFAULT_KEY_SCOPES).join(" · ")}
                </p>
                <BroadBuildKeyNote name={k.name} scopes={k.scopes ?? [...DEFAULT_KEY_SCOPES]} advice="Take away what it doesn't use under Scopes; the key itself stays the same." />
                {k.last_blocked_at && k.last_blocked_ip && (
                  <p className="mt-0.5 text-xs text-warning break-all">
                    Refused a request from {k.last_blocked_ip} on {formatDate(k.last_blocked_at)} (not on the allowlist)
                  </p>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-3">
                {keyEndState(k.expires_at) !== "ended" && (<>
                <button
                  onClick={() => setEndDateId(endDateId === k.id ? null : k.id)}
                  aria-expanded={endDateId === k.id}
                  className="text-xs text-cybermuted hover:text-neon transition-colors"
                >
                  End date
                </button>
                <button
                  onClick={() => setEditingId(editingId === k.id ? null : k.id)}
                  aria-expanded={editingId === k.id}
                  className="text-xs text-cybermuted hover:text-neon transition-colors"
                >
                  IP allowlist
                </button>
                <button
                  onClick={() => setScopesId(scopesId === k.id ? null : k.id)}
                  aria-expanded={scopesId === k.id}
                  className="text-xs text-cybermuted hover:text-neon transition-colors"
                >
                  Scopes
                </button>
                </>)}
                <button
                  onClick={() => revoke(k.id)}
                  className="text-xs text-cybermuted hover:text-red-400 transition-colors"
                >
                  Revoke
                </button>
              </div>
              {endDateId === k.id && (
                <EndDateEditor
                  apiKey={k}
                  token={token}
                  onSaved={async () => {
                    setEndDateId(null);
                    await load();
                  }}
                />
              )}
              {scopesId === k.id && (
                <ScopeEditor
                  apiKey={k}
                  token={token}
                  engagements={engagements}
                  onSaved={async () => {
                    setScopesId(null);
                    await load();
                  }}
                />
              )}
              {editingId === k.id && (
                <AllowlistEditor
                  apiKey={k}
                  token={token}
                  onCancel={() => setEditingId(null)}
                  onSaved={async () => {
                    setEditingId(null);
                    await load();
                  }}
                />
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
