"use client";

import { useState } from "react";
import { getSession } from "@/lib/auth";
import { cn } from "@/lib/utils";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";

export type SignInKind = "cookie" | "basic" | "bearer" | "oauth2";
export type SignInStatus = { auth_type: SignInKind; token_expires_at?: string | null };

/** "login" is a choice in the form only: a recorded login is saved as a session cookie. */
type Choice = SignInKind | "login";
type Field = { key: string; label: string; placeholder?: string; type?: "url" | "password"; optional?: boolean; hint?: string };

const SAVED_AS: Record<SignInKind, string> = { cookie: "session cookie", basic: "username and password", bearer: "access token or API key", oauth2: "OAuth2 client" };

const CHOICES: Array<{ value: Choice; label: string; about: string; fields: Field[] }> = [
  {
    value: "login",
    label: "Log in for me",
    about: "We fill in the site's own login form and save the session it gives us. Works with a username and password, and a code from an authenticator app. Text message, push and security key steps aren't supported.",
    fields: [
      { key: "loginUrl", label: "Login page", type: "url", placeholder: "https://app.example.com/login" },
      { key: "username", label: "Username" },
      { key: "password", label: "Password", type: "password" },
      { key: "totpSecret", label: "Authenticator setup key", type: "password", optional: true, hint: "The key shown when the authenticator was set up. We only use it to work out the one-time code." },
    ],
  },
  {
    value: "cookie",
    label: "Session cookie",
    about: "A cookie copied from a browser that is signed in. It stops working when that session ends.",
    fields: [{ key: "cookieValue", label: "Cookie", placeholder: "session=abc123; other=xyz" }],
  },
  {
    value: "basic",
    label: "Username and password",
    about: "For a site where the browser itself asks for a username and password (Basic authentication).",
    fields: [
      { key: "username", label: "Username" },
      { key: "password", label: "Password", type: "password" },
    ],
  },
  {
    value: "bearer",
    label: "Access token or API key",
    about: "For an API. We send it with each request to this site, and check the endpoints in your API description while signed in.",
    fields: [
      { key: "token", label: "Token or key", type: "password" },
      { key: "headerName", label: "Header name", optional: true, placeholder: "X-API-Key", hint: "Leave empty to send it as an Authorization: Bearer token." },
    ],
  },
  {
    value: "oauth2",
    label: "OAuth2 client",
    about: "For an API that uses client credentials. Each scan asks your token service for a new token, so nothing runs out between scans. We try the details before saving them.",
    fields: [
      { key: "tokenUrl", label: "Token address", type: "url", placeholder: "https://login.example.com/oauth2/token" },
      { key: "clientId", label: "Client ID" },
      { key: "clientSecret", label: "Client secret", type: "password" },
      { key: "scope", label: "Scope", optional: true },
      { key: "audience", label: "Audience", optional: true, hint: "Only some services, such as Auth0, ask for this." },
    ],
  },
];

const control = "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40";
const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const WEEK_MS = 7 * 86_400_000;

function Expiry({ at }: { at: string }) {
  const [now] = useState(Date.now);
  const left = Date.parse(at) - now;
  if (left <= 0) return <span className="text-danger">It ran out on {day(at)}. Remove it and save a new one.</span>;
  return <span className={cn(left < WEEK_MS && "text-warning")}>Runs out on {day(at)}.</span>;
}

/** How scheduled scans sign in to one site (scanners/siteLogin.ts). What was saved is never shown again. */
export function SiteSignIn({ monitoredTargetId, status, onChange }: { monitoredTargetId: string; status: SignInStatus | null; onChange: () => Promise<void> }) {
  const [open, setOpen] = useState(false);
  const [choice, setChoice] = useState<Choice>("login");
  const [values, setValues] = useState<Record<string, string>>({});
  const [inForm, setInForm] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { about, fields } = CHOICES.find((c) => c.value === choice)!;
  const id = (key: string) => `sign-in-${monitoredTargetId}-${key}`;

  function reset() {
    setValues({});
    setInForm(false);
    setAcknowledged(false);
    setError(null);
  }

  async function send(method: "POST" | "DELETE", path: string, body: object, otherwise: string): Promise<boolean> {
    setError(null);
    setBusy(true);
    try {
      const session = await getSession();
      if (!session) throw new Error("Your session has ended. Sign in again.");
      const res = await fetch(path, { method, headers: { Authorization: `Bearer ${session.access_token}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
      const reply = (await res?.json().catch(() => null)) as { error?: string } | null;
      if (!res?.ok) throw new Error(reply?.error ?? otherwise);
      await onChange();
      return true;
    } catch (err) {
      setError((err as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    // A cookie or password is sent as typed; only the ends of the rest are tidied.
    const filled = Object.fromEntries(fields.map((f) => [f.key, f.key === "password" || f.key === "clientSecret" ? (values[f.key] ?? "") : (values[f.key] ?? "").trim()]).filter(([, v]) => v !== ""));
    const body = choice === "login" ? { monitoredTargetId, ...filled, acknowledged } : { monitoredTargetId, authType: choice, ...filled, ...(choice === "oauth2" ? { clientAuth: inForm ? "body" : "basic" } : {}) };
    if (await send("POST", choice === "login" ? "/api/account/record-login" : "/api/account/target-auth", body, "We couldn't save that. Try again.")) {
      reset();
      setOpen(false);
    }
  }

  if (status) {
    return (
      <div className="mt-1.5 text-xs text-cybermuted">
        <div className="flex flex-wrap items-center gap-x-2">
          <span>Scans sign in with a saved {SAVED_AS[status.auth_type] ?? "sign-in"}.</span>
          {status.token_expires_at && <Expiry at={status.token_expires_at} />}
          <Button variant="ghost" size="sm" disabled={busy} onClick={() => send("DELETE", "/api/account/target-auth", { monitoredTargetId }, "We couldn't remove that. Try again.")}>
            Remove sign-in
          </Button>
        </div>
        {error && <p role="alert" className="text-danger">{error}</p>}
      </div>
    );
  }

  if (!open) {
    return (
      <Button variant="secondary" size="sm" className="mt-1.5" onClick={() => setOpen(true)}>
        Add a sign-in for scans
      </Button>
    );
  }

  return (
    <form onSubmit={save} className="mt-2 space-y-4 rounded-md border border-cyberborder bg-cyberbg/50 p-4">
      <p className="text-sm text-cybermuted">
        Scheduled scans use this to check pages and API endpoints behind the login. They only read. Use a test account with as little access as you can, never your own or an administrator&apos;s. It&apos;s stored encrypted and never shown again.
      </p>
      <div className="space-y-1.5">
        <Label htmlFor={id("kind")}>How should we sign in?</Label>
        <select
          id={id("kind")}
          value={choice}
          onChange={(e) => {
            setChoice(e.target.value as Choice);
            reset();
          }}
          className={control}
        >
          {CHOICES.map((c) => (
            <option key={c.value} value={c.value}>
              {c.label}
            </option>
          ))}
        </select>
        <p className="text-xs text-cybermuted">{about}</p>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        {fields.map((f) => (
          <div key={f.key} className="space-y-1.5">
            <Label htmlFor={id(f.key)}>
              {f.label}
              {f.optional && <span className="font-normal text-cybermuted"> (optional)</span>}
            </Label>
            <Input
              id={id(f.key)}
              type={f.type ?? "text"}
              required={!f.optional}
              autoComplete={f.type === "password" ? "new-password" : "off"}
              placeholder={f.placeholder}
              value={values[f.key] ?? ""}
              aria-describedby={f.hint ? id(`${f.key}-hint`) : undefined}
              onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}
            />
            {f.hint && (
              <p id={id(`${f.key}-hint`)} className="text-xs text-cybermuted">
                {f.hint}
              </p>
            )}
          </div>
        ))}
      </div>
      {choice === "oauth2" && (
        <label className="flex min-h-11 items-center gap-3 text-sm text-cybertext sm:min-h-6">
          <input type="checkbox" checked={inForm} onChange={(e) => setInForm(e.target.checked)} className="size-5 shrink-0 accent-neon sm:size-4" />
          Send the client ID and secret in the form, not the Authorization header
        </label>
      )}
      {choice === "login" && (
        <label className="flex min-h-11 items-center gap-3 text-sm text-cybertext sm:min-h-6">
          <input type="checkbox" required checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} className="size-5 shrink-0 accent-neon sm:size-4" />
          This is a test account I&apos;m authorised to use for scanning this site, not my personal login or anyone else&apos;s.
        </label>
      )}
      {error && (
        <Alert variant="danger" role="alert">
          {error}
        </Alert>
      )}
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={busy}>
          {choice === "login" ? (busy ? "Logging in…" : "Log in and save") : choice === "oauth2" ? (busy ? "Trying…" : "Try and save") : busy ? "Saving…" : "Save"}
        </Button>
        <Button
          type="button"
          variant="secondary"
          size="sm"
          onClick={() => {
            reset();
            setOpen(false);
          }}
        >
          Cancel
        </Button>
      </div>
    </form>
  );
}
