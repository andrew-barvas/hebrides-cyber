"use client";

// Ask for a test, on the customer's engagements page (/api/engagement-requests,
// migration 114). Shows nothing while requests are switched off.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import type { CustomerQuote } from "@/lib/engagementQuoteRules";
import { REQUEST_LABEL, type EngagementRequest } from "@/lib/engagementRequests";
import QuoteCard from "./QuoteCard";

type Data = { enabled: boolean; requests: Array<Omit<EngagementRequest, "owner"> & { quote?: CustomerQuote | null }> };
const EMPTY = { organisation: "", systems: "", goal: "", timing: "" };
const words = (text: string) => text.split(/[\s,;]+/).filter(Boolean);

export default function EngagementRequestSection({ accessToken, onBooked }: { accessToken: string; onBooked?: () => void }) {
  const [data, setData] = useState<Data | null>(null);
  const [asking, setAsking] = useState(false);
  const [form, setForm] = useState(EMPTY);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [booked, setBooked] = useState<string[] | null>(null);

  const load = useCallback(async () => {
    const r = await fetch("/api/engagement-requests", { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    if (r?.ok) setData((await r.json()) as Data);
  }, [accessToken]);
  useEffect(() => {
    void load();
  }, [load]);

  async function send(body: object): Promise<boolean> {
    setBusy(true);
    setError(null);
    setBooked(null);
    const r = await fetch("/api/engagement-requests", { method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
    const answer = r?.ok ? null : ((await r?.json().catch(() => null)) as { error?: string } | null);
    setBusy(false);
    if (r?.ok) {
      const made = (await r.json().catch(() => null)) as { engagementId?: string; notAdded?: string[] } | null;
      if (made?.engagementId) {
        setBooked(made.notAdded ?? []);
        onBooked?.();
      }
      await load();
      return true;
    }
    setError(answer?.error ?? "That didn't go through. Try again.");
    return false;
  }

  if (!data?.enabled) return null;
  const waiting = data.requests.some((r) => r.status === "open");
  const field = (key: keyof typeof EMPTY) => ({ value: form[key], onChange: (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value }) });
  return (
    <Card className="mb-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">Ask for a test</CardTitle>
          <CardDescription>Tell us what you&apos;d like tested and we&apos;ll reply with what it involves. Asking doesn&apos;t start anything: nothing is tested until you&apos;ve proved the domains are yours, signed a contract and given permission.</CardDescription>
        </div>
      </CardHeader>
      {error && (
        <Alert variant="danger" role="alert" className="mb-3">
          {error}
        </Alert>
      )}
      {booked && (
        <Alert variant="success" role="status" className="mb-3">
          Your test is booked. Nothing is tested yet.{booked.length > 0 && ` Next, prove these are yours so they can be tested: ${booked.join(", ")}.`}
        </Alert>
      )}
      {data.requests.length > 0 && (
        <ul className="mb-3 space-y-2">
          {data.requests.map((r) => (
            <li key={r.id} className="rounded-md border border-cyberborder p-3 text-sm">
              <p className="break-words font-medium">{r.systems.join(", ")}</p>
              <p className="text-cybermuted">
                {r.status === "open" && r.quote ? "Quote sent" : REQUEST_LABEL[r.status]}, asked {r.created_at.slice(0, 10)}
              </p>
              {r.answer && <p className="whitespace-pre-wrap break-words">{r.answer}</p>}
              {r.quote && <QuoteCard key={r.quote.id} quote={r.quote} open={r.status === "open"} busy={busy} accessToken={accessToken} send={send} />}
              {r.status === "open" && (
                <Button variant="ghost" size="sm" className="mt-1" disabled={busy} onClick={() => void send({ action: "cancel", requestId: r.id })}>
                  Cancel this request
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {!waiting && !asking && (
        <Button variant="secondary" onClick={() => setAsking(true)}>
          Ask for a test
        </Button>
      )}
      {!waiting && asking && (
        <form
          className="space-y-3"
          onSubmit={async (e) => {
            e.preventDefault();
            if (!(await send({ action: "send", organisation: form.organisation, systems: words(form.systems), goal: form.goal, timing: form.timing }))) return;
            setForm(EMPTY);
            setAsking(false);
          }}
        >
          <div className="space-y-1">
            <Label htmlFor="request-organisation">Organisation</Label>
            <Input id="request-organisation" maxLength={200} {...field("organisation")} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="request-systems">Websites or systems, one on each line</Label>
            <Textarea id="request-systems" placeholder="shop.example.com" {...field("systems")} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="request-goal">What do you want to find out?</Label>
            <Textarea id="request-goal" maxLength={2000} placeholder="For example: whether a customer could see another customer's orders" {...field("goal")} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="request-timing">When suits you? (optional)</Label>
            <Input id="request-timing" maxLength={500} {...field("timing")} />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy || !form.organisation.trim() || words(form.systems).length === 0 || !form.goal.trim()}>
              Send request
            </Button>
            <Button type="button" variant="ghost" disabled={busy} onClick={() => setAsking(false)}>
              Cancel
            </Button>
          </div>
        </form>
      )}
    </Card>
  );
}
