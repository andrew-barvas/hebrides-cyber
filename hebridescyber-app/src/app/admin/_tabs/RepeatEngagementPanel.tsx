"use client";

// Books the same test again, usually a year on. POST /api/engagements copies
// the systems and contacts; everything signed starts empty.
import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import type { EngagementRow } from "@/lib/engagements";
import { apiFetch } from "../_shared";

type Booked = { engagement: { id: string }; notAdded: string[] | null; contactsCopied: boolean };

function outcome(r: Booked): { text: string; complete: boolean } {
  const missing = [
    r.notAdded === null ? "The systems couldn't all be copied, so check the list below and add the rest by hand." : r.notAdded.length > 0 ? `Not added, because we couldn't confirm the customer still owns them: ${r.notAdded.join(", ")}.` : "",
    r.contactsCopied ? "" : "The contacts couldn't be copied, so add them by hand.",
  ].filter(Boolean);
  return { text: ["Repeat booked.", ...missing].join(" "), complete: missing.length === 0 };
}

type Props = {
  token: string;
  engagement: Pick<EngagementRow, "id" | "owner" | "state" | "scan_profile">;
  onBooked: (id: string, text: string, complete: boolean) => void;
};

export default function RepeatEngagementPanel({ token, engagement, onBooked }: Props) {
  const [reference, setReference] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (engagement.state !== "reported" && engagement.state !== "closed") return null;

  async function book() {
    setBusy(true);
    setError(null);
    try {
      const r = await apiFetch<Booked>("/api/engagements", token, {
        method: "POST",
        body: JSON.stringify({ owner: engagement.owner, reference: reference.trim(), scanProfile: engagement.scan_profile, previousEngagementId: engagement.id }),
      });
      const { text, complete } = outcome(r);
      setReference("");
      onBooked(r.engagement.id, text, complete);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3 border-t border-cyberborder pt-4">
      <h4 className="font-semibold">Test these systems again</h4>
      <p className="text-sm text-cybermuted">Copies the systems and contacts to a new engagement. It has to be signed and authorised again, with its own dates. Once both reports are published, the customer sees what changed.</p>
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1">
          <Label htmlFor="eng-repeat-reference">New reference</Label>
          <Input id="eng-repeat-reference" value={reference} onChange={(e) => setReference(e.target.value)} className="w-48" />
        </div>
        <Button variant="secondary" onClick={book} disabled={busy || !reference.trim()}>
          Book the repeat
        </Button>
      </div>
      {error && <Alert variant="danger">{error}</Alert>}
    </div>
  );
}
