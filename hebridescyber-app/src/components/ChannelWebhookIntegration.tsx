"use client";

// Slack / Microsoft Teams incoming-webhook settings. Saves through
// POST /api/account/notification-webhooks — the dashboard's previous inline
// forms still wrote straight to `subscriptions` from the browser, which
// 024_subscriptions_lockdown.sql made a silent no-op (no client UPDATE policy
// → zero rows updated, no error), so they reported "Saved" while persisting
// nothing.

import { useEffect, useState } from "react";
import { getSession } from "@/lib/auth";
import { useAppSession } from "@/components/app-shell/AppShell";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { isRetiredTeamsWebhookUrl, RETIRED_TEAMS_URL_MESSAGE } from "@/lib/webhookUrlValidation";

type Provider = "slack" | "teams";

const CONFIG: Record<
  Provider,
  { title: string; field: "slackWebhookUrl" | "msTeamsWebhookUrl"; placeholder: string; helpHref: string; helpLabel: string; before: string; after: string }
> = {
  slack: {
    title: "slack alerts",
    field: "slackWebhookUrl",
    placeholder: "https://hooks.slack.com/services/…",
    helpHref: "https://api.slack.com/messaging/webhooks",
    helpLabel: "incoming webhook URL",
    before: "Post scan results to a Slack channel. Paste your",
    after: "below.",
  },
  teams: {
    title: "microsoft teams alerts",
    field: "msTeamsWebhookUrl",
    placeholder: "https://….environment.api.powerplatform.com/…",
    helpHref: "https://support.microsoft.com/en-us/workflows/send-messages-in-teams-using-incoming-webhooks",
    helpLabel: "Workflows app",
    before: "Post scan results to a Teams channel. In Teams, open the",
    after:
      "and choose the template “Send webhook alerts to a channel” (not the ones limited to specific people or your organisation). Pick the channel, copy the webhook URL and paste it below. To post to more channels, add each one under Webhooks below.",
  },
};

export default function ChannelWebhookIntegration({ provider }: { provider: Provider }) {
  const cfg = CONFIG[provider];
  const { slackWebhookUrl, teamsWebhookUrl, refreshSubscription } = useAppSession();
  const savedUrl = provider === "slack" ? slackWebhookUrl : teamsWebhookUrl;
  const [url, setUrl] = useState(savedUrl);
  const [saving, setSaving] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [testing, setTesting] = useState(false);
  const [failedAt, setFailedAt] = useState<string | null>(null);
  const [waiting, setWaiting] = useState(0);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const inputId = `${provider}-webhook-url`;
  const retired = provider === "teams" && isRetiredTeamsWebhookUrl(savedUrl);

  function save(e: React.FormEvent) {
    e.preventDefault();
    void store(url.trim());
  }

  /** An empty link removes the channel. */
  async function store(trimmed: string) {
    setSaving(true);
    setConfirming(false);
    setResult(null);
    try {
      const session = await getSession();
      if (!session) throw new Error("Your session has expired — sign in again.");
      const res = await fetch("/api/account/notification-webhooks", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.access_token}` },
        // null clears it — the route's .url() validation rejects "".
        body: JSON.stringify({ [cfg.field]: trimmed || null }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? `Save failed (${res.status})`);
      setResult({
        ok: true,
        text: trimmed ? "Saved — alerts will post to this channel when scans complete." : "Removed — this channel won't receive alerts.",
      });
      setUrl(trimmed);
      setFailedAt(null);
      if (!trimmed) setWaiting(0);
      await refreshSubscription();
    } catch (err) {
      setResult({ ok: false, text: (err as Error).message });
    } finally {
      setSaving(false);
    }
  }

  useEffect(() => {
    if (!savedUrl) return;
    let cancelled = false;
    (async () => {
      const session = await getSession();
      if (!session) return;
      const res = await fetch("/api/account/notification-webhooks", { headers: { Authorization: `Bearer ${session.access_token}` } });
      if (!res.ok) throw new Error(`status ${res.status}`);
      const body = (await res.json()) as { failures?: Array<{ channel: Provider; last_failed_at: string }>; waiting?: Partial<Record<Provider, number>> };
      if (cancelled) return;
      setFailedAt(body.failures?.find((f) => f.channel === provider)?.last_failed_at ?? null);
      setWaiting(body.waiting?.[provider] ?? 0);
    })().catch((err: Error) => console.error("[integrations] could not check for failed alerts:", err.message));
    return () => {
      cancelled = true;
    };
  }, [provider, savedUrl]);

  async function sendTest() {
    setTesting(true);
    setResult(null);
    try {
      const session = await getSession();
      if (!session) throw new Error("Your session has expired — sign in again.");
      const res = await fetch("/api/account/notification-test", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.access_token}` },
        body: JSON.stringify({ provider }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? `Test failed (${res.status})`);
      setFailedAt(null);
      // Teams accepts a message before posting it, so only the channel shows that it arrived.
      setResult({ ok: true, text: "Test sent. Check that it appears in the channel." });
    } catch (err) {
      setResult({ ok: false, text: (err as Error).message });
    } finally {
      setTesting(false);
    }
  }

  return (
    <Card>
      <CardTitle>{cfg.title}</CardTitle>
      <CardDescription className="mb-3 mt-1">
        {cfg.before}{" "}
        <a href={cfg.helpHref} target="_blank" rel="noreferrer" className="text-neon underline hover:text-cybertext">
          {cfg.helpLabel}
        </a>{" "}
        {cfg.after}
      </CardDescription>
      {retired && (
        <Alert variant="warning" className="mb-3">
          Teams alerts aren&apos;t reaching you. {RETIRED_TEAMS_URL_MESSAGE}
        </Alert>
      )}
      {failedAt && !retired && (
        <Alert variant="warning" className="mb-3">
          An alert on {new Date(failedAt).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" })} wasn&apos;t accepted. Send a test. If it fails, create a new link and save it here.
        </Alert>
      )}
      {waiting > 0 && (
        <p className="mb-3 text-sm text-cybermuted">
          {waiting === 1 ? "1 alert is" : `${waiting} alerts are`} waiting. We keep trying for up to 3 days, and a new link gets {waiting === 1 ? "it" : "them"} too.
        </p>
      )}
      <form onSubmit={save} className="flex flex-col gap-2 sm:flex-row sm:items-end">
        <div className="flex-1 space-y-1.5">
          <Label htmlFor={inputId} className="sr-only">
            {provider === "slack" ? "Slack" : "Microsoft Teams"} webhook URL
          </Label>
          <Input
            id={inputId}
            type="url"
            placeholder={cfg.placeholder}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="font-mono text-xs"
          />
        </div>
        <Button type="submit" variant="secondary" disabled={saving}>
          {saving ? "Saving…" : "Save"}
        </Button>
        {savedUrl && !retired && url.trim() === savedUrl && (
          <Button type="button" variant="ghost" onClick={sendTest} disabled={testing || saving}>
            {testing ? "Sending…" : "Send test"}
          </Button>
        )}
        {savedUrl && !confirming && (
          <Button type="button" variant="ghost" onClick={() => setConfirming(true)} disabled={testing || saving}>
            Remove
          </Button>
        )}
        {savedUrl && confirming && (
          <>
            <Button type="button" variant="danger" onClick={() => void store("")} disabled={saving}>
              Yes, remove
            </Button>
            <Button type="button" variant="ghost" onClick={() => setConfirming(false)} disabled={saving}>
              Keep it
            </Button>
          </>
        )}
      </form>
      {result && (
        <Alert variant={result.ok ? "success" : "danger"} className="mt-3">
          {result.text}
        </Alert>
      )}
    </Card>
  );
}
