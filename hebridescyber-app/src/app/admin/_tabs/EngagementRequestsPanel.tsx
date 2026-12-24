"use client";

// Customers' open requests for a test, at the top of the admin Engagements tab
// (/api/admin/engagement-requests, migration 114). Nothing shows when there are none.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import type { EngagementRequest } from "@/lib/engagementRequests";
import { apiFetch } from "../_shared";

type Row = EngagementRequest & { owner_email: string | null };

export default function EngagementRequestsPanel({ token, onBooked }: { token: string; onBooked: (engagementId: string) => void }) {
  const [rows, setRows] = useState<Row[]>([]);
  const [notice, setNotice] = useState<{ variant: "success" | "danger" | "warning"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setRows((await apiFetch<{ requests: Row[] }>("/api/admin/engagement-requests", token)).requests);
    } catch (e) {
      setNotice({ variant: "danger", text: `Couldn't load requests for a test: ${(e as Error).message}` });
    }
  }, [token]);
  useEffect(() => {
    void load();
  }, [load]);

  async function answer(body: object) {
    setBusy(true);
    setNotice(null);
    try {
      const r = await apiFetch<{ engagementId?: string; notAdded?: string[] }>("/api/admin/engagement-requests", token, { method: "POST", body: JSON.stringify(body) });
      if (r.engagementId) {
        const missing = r.notAdded ?? [];
        setNotice(missing.length ? { variant: "warning", text: `Booked. The customer hasn't proved these are theirs yet, so they aren't in scope: ${missing.join(", ")}.` } : { variant: "success", text: "Booked, with every system in scope." });
        onBooked(r.engagementId);
      } else setNotice({ variant: "success", text: "Declined. The customer can see your reason." });
      await load();
    } catch (e) {
      setNotice({ variant: "danger", text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  }

  if (rows.length === 0) return notice ? <Alert variant={notice.variant}>{notice.text}</Alert> : null;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Requests for a test</CardTitle>
          <CardDescription>Booking one makes an engagement in the Booked state. It authorises nothing.</CardDescription>
        </div>
      </CardHeader>
      {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
      <ul className="space-y-4">
        {rows.map((r) => (
          <RequestRow key={r.id} row={r} busy={busy} answer={answer} />
        ))}
      </ul>
    </Card>
  );
}

function RequestRow({ row, busy, answer }: { row: Row; busy: boolean; answer: (body: object) => Promise<void> }) {
  const [reference, setReference] = useState("");
  const [reason, setReason] = useState("");
  return (
    <li className="space-y-2 border-t border-cyberborder pt-3 text-sm">
      <p className="font-medium">
        {row.organisation} <span className="font-mono text-xs font-normal text-cybermuted">{row.owner_email ?? row.owner}</span>
      </p>
      <p className="break-words font-mono text-xs">{row.systems.join(", ")}</p>
      <p className="whitespace-pre-wrap break-words">{row.goal}</p>
      <p className="text-cybermuted">
        Asked {row.created_at.slice(0, 10)}
        {row.timing ? `. Timing: ${row.timing}` : ""}
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1">
          <Label htmlFor={`ref-${row.id}`}>Reference</Label>
          <Input id={`ref-${row.id}`} className="w-48" placeholder="ENG-2026-001" value={reference} onChange={(e) => setReference(e.target.value)} />
        </div>
        <Button disabled={busy || !reference.trim()} onClick={() => void answer({ requestId: row.id, action: "book", reference })}>
          Book it
        </Button>
        <div className="w-full max-w-sm space-y-1">
          <Label htmlFor={`why-${row.id}`}>Reason, if declining</Label>
          <Textarea id={`why-${row.id}`} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
        </div>
        <Button variant="ghost" disabled={busy || !reason.trim()} onClick={() => void answer({ requestId: row.id, action: "decline", reason })}>
          Decline
        </Button>
      </div>
    </li>
  );
}
