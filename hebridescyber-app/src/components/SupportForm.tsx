"use client";

import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { REPLY_TIME } from "@/lib/support";

/** Ask us for help from the dashboard. The reply goes to the account's own address. */
export default function SupportForm({ token, email }: { token: string; email: string | null }) {
  const [message, setMessage] = useState("");
  const [url, setUrl] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reference, setReference] = useState<string | null>(null);

  async function send(e: React.FormEvent) {
    e.preventDefault();
    setSending(true);
    setError(null);
    try {
      const res = await fetch("/api/account/support", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ message, url }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || !body.reference) throw new Error(body.error ?? "Your message couldn't be sent. Please try again.");
      setReference(body.reference);
      setMessage("");
      setUrl("");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSending(false);
    }
  }

  if (reference) {
    return (
      <div className="space-y-4">
        <Alert variant="success" title="We've got your message">
          Your reference is <strong className="font-mono">{reference}</strong>. We aim to reply {REPLY_TIME}
          {email ? <>, to {email}</> : null}.
        </Alert>
        <Button variant="secondary" onClick={() => setReference(null)}>
          Send another message
        </Button>
      </div>
    );
  }

  return (
    <form onSubmit={send} className="space-y-4">
      <div className="space-y-1.5">
        <Label htmlFor="support-message">What do you need help with?</Label>
        <Textarea id="support-message" rows={6} required minLength={10} maxLength={5000} value={message} onChange={(e) => setMessage(e.target.value)} aria-describedby="support-note" />
        <p id="support-note" className="text-xs text-cybermuted">Say what you were doing and what happened. Please don&apos;t include passwords or keys.</p>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="support-url">Website or page it&apos;s about (optional)</Label>
        <Input id="support-url" type="url" maxLength={2000} placeholder="https://" value={url} onChange={(e) => setUrl(e.target.value)} />
      </div>
      {error && <Alert variant="danger">{error}</Alert>}
      <Button type="submit" disabled={sending}>
        {sending ? "Sending…" : "Send message"}
      </Button>
    </form>
  );
}
