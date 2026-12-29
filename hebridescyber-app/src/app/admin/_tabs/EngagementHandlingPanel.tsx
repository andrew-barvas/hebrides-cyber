"use client";

// The Handling panel in the admin Engagements tab (/api/admin/engagement-handling,
// migration 113): who set the engagement up and who approved it, the passwords
// and keys it holds, and when its evidence is deleted.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { FoundSecretForm } from "@/components/engagements/FoundSecretForm";
import { SecretList, type OpenedSecret } from "@/components/engagements/SecretList";
import type { SecretEntry } from "@/lib/engagementHandling";
import { apiFetch } from "../_shared";

type Data = {
  secrets: SecretEntry[];
  ended: boolean;
  evidence: { days: number; deleteOn: string | null; deletedAt: string | null };
  approval: { required: boolean; createdBy: string | null; changedBy: string[]; approvedBy: string | null; approvedAt: string | null; yours: boolean };
};

export default function EngagementHandlingPanel({ engagementId, hosts, token }: { engagementId: string; hosts: string[]; token: string }) {
  const [data, setData] = useState<Data | null>(null);
  const [notice, setNotice] = useState<{ variant: "success" | "danger"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [days, setDays] = useState("");

  const load = useCallback(async () => {
    try {
      const got = await apiFetch<Data>(`/api/admin/engagement-handling?engagementId=${engagementId}`, token);
      setData(got);
      setDays(String(got.evidence.days));
    } catch (e) {
      setNotice({ variant: "danger", text: `Couldn't load passwords and evidence: ${(e as Error).message}` });
    }
  }, [engagementId, token]);
  useEffect(() => {
    void load();
  }, [load]);

  async function send<T>(body: object, done?: string): Promise<T | null> {
    setBusy(true);
    setNotice(null);
    try {
      const answer = await apiFetch<T>("/api/admin/engagement-handling", token, { method: "POST", body: JSON.stringify({ engagementId, ...body }) });
      if (done) {
        setNotice({ variant: "success", text: done });
        await load();
      }
      return answer;
    } catch (e) {
      setNotice({ variant: "danger", text: (e as Error).message });
      return null;
    } finally {
      setBusy(false);
    }
  }

  if (!data) return notice ? <Alert variant={notice.variant}>{notice.text}</Alert> : null;
  const { approval, evidence } = data;
  const n = Number(days);
  return (
    <section className="space-y-3 border-t border-cyberborder pt-4">
      <CardTitle as="h3">Approval, passwords and evidence</CardTitle>
      {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
      <p className="text-sm">
        Set up by {approval.createdBy ?? "an unknown account"}.{approval.changedBy.length > 0 ? ` Changed by ${approval.changedBy.join(", ")}.` : ""}{" "}
        {approval.approvedAt ? `Authorised by ${approval.approvedBy ?? "an unknown account"} on ${approval.approvedAt.slice(0, 10)}.` : approval.required ? "Someone else must move it to authorised." : "Not authorised yet."}
      </p>
      {approval.required && !approval.approvedAt && approval.yours && <p className="text-sm text-warning">You set or changed this, so you can&apos;t authorise it. Ask an admin who hasn&apos;t changed it to check it and move it on.</p>}
      {!approval.required && !approval.approvedAt && <p className="text-sm text-cybermuted">The two-person check is off, so whoever sets this up can also authorise it. To turn it on, set EXPLOIT_SECOND_APPROVER to true on the server.</p>}

      <h4 className="text-sm font-medium">Passwords and keys</h4>
      <p className="text-sm text-cybermuted">Never put one in a finding, a note or a message. Each time you open one, it&apos;s recorded. They&apos;re erased when the engagement ends.</p>
      <SecretList secrets={data.secrets} busy={busy} canOpen={() => true} onOpen={(id) => send<OpenedSecret>({ action: "open", secretId: id })} onErase={async (id) => void (await send({ action: "erase", secretId: id }, "Erased."))} />
      {!data.ended && (
        <FoundSecretForm hosts={hosts} busy={busy} onSave={async (f) => Boolean(await send({ action: "add", ...f }, "Saved, encrypted. The customer can open it to change it."))} />
      )}

      <h4 className="text-sm font-medium">Evidence</h4>
      <p className="text-sm text-cybermuted">
        {evidence.deletedAt ? `Deleted on ${evidence.deletedAt.slice(0, 10)}.` : evidence.deleteOn ? `Will be deleted on ${evidence.deleteOn.slice(0, 10)}.` : "Deleted this long after the engagement ends. Use what the contract says."}{" "}
        It waits for a retest that is under way, and what a retest said is kept for at least 30 days. Scan results in the customer&apos;s account are separate, and kept for 12 months.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1">
          <Label htmlFor="evidence-days">Days to keep evidence</Label>
          <Input id="evidence-days" type="number" min={30} max={730} value={days} onChange={(e) => setDays(e.target.value)} />
        </div>
        <Button variant="secondary" disabled={busy || !Number.isInteger(n) || n < 30 || n > 730 || n === evidence.days} onClick={() => void send({ action: "retention", days: n }, "Evidence date saved.")}>
          Save days
        </Button>
      </div>
    </section>
  );
}
