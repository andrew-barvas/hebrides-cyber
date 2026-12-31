"use client";

// The Retests panel in the admin Engagements tab (/api/admin/engagement-retests,
// migration 112): how many come with the engagement, the customer's open request
// with the permission they gave, and the result for each finding.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { fromLocalInput } from "@/lib/engagementAdmin";
import { RETEST_LABEL, RETEST_RESULTS } from "@/lib/engagementReportRules";
import { RETEST_REQUEST_LABEL } from "@/lib/engagementRetestRules";
import type { Retest } from "@/lib/engagementRetests";
import { formatWhen } from "@/lib/engagementStatus";
import { apiFetch } from "../_shared";

const SELECT = "h-10 rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext";
type Terms = { retests_included: number; retest_days: number };
type Act = (body: Record<string, unknown>, done: string) => Promise<void>;

export default function EngagementRetestPanel({ engagementId, token }: { engagementId: string; token: string }) {
  const [data, setData] = useState<{ terms: Terms; retests: Retest[]; unproved: string[] } | null>(null);
  const [notice, setNotice] = useState<{ variant: "success" | "danger"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setData(await apiFetch<{ terms: Terms; retests: Retest[]; unproved: string[] }>(`/api/admin/engagement-retests?engagementId=${engagementId}`, token));
    } catch (e) {
      setNotice({ variant: "danger", text: `Couldn't load the retests: ${(e as Error).message}` });
    }
  }, [engagementId, token]);
  useEffect(() => {
    void load();
  }, [load]);

  const act: Act = async (body, done) => {
    setBusy(true);
    setNotice(null);
    try {
      await apiFetch("/api/admin/engagement-retests", token, { method: "POST", body: JSON.stringify({ engagementId, ...body }) });
      setNotice({ variant: "success", text: done });
      await load();
    } catch (e) {
      setNotice({ variant: "danger", text: (e as Error).message });
      // The results can be saved even so. A row that hasn't changed keeps what was typed.
      await load();
    } finally {
      setBusy(false);
    }
  };

  if (!data) return notice ? <Alert variant={notice.variant}>{notice.text}</Alert> : null;
  return (
    <section className="space-y-3 border-t border-cyberborder pt-4">
      <CardTitle as="h3">Retests</CardTitle>
      {notice && <Alert variant={notice.variant}>{notice.text}</Alert>}
      <TermsForm key={`${data.terms.retests_included}-${data.terms.retest_days}`} terms={data.terms} busy={busy} act={act} />
      {data.unproved.length > 0 && <Alert variant="danger">Don&apos;t test {data.unproved.join(", ")}. The customer&apos;s proof that they control it has run out. Ask them to prove it again.</Alert>}
      {data.retests.length === 0 && <p className="text-sm text-cybermuted">The customer hasn&apos;t asked for a retest.</p>}
      {data.retests.map((r, n) => (
        <RetestRow key={`${r.id}-${r.status}-${r.answered_at}`} retest={r} latest={n === 0} busy={busy} act={act} />
      ))}
    </section>
  );
}

function TermsForm({ terms, busy, act }: { terms: Terms; busy: boolean; act: Act }) {
  const [included, setIncluded] = useState(String(terms.retests_included));
  const [days, setDays] = useState(String(terms.retest_days));
  const i = Number(included);
  const d = Number(days);
  const valid = included !== "" && Number.isInteger(i) && i >= 0 && i <= 20 && Number.isInteger(d) && d >= 1 && d <= 365;
  const changed = i !== terms.retests_included || d !== terms.retest_days;
  return (
    <div className="flex flex-wrap items-end gap-3">
      <div className="space-y-1">
        <Label htmlFor="retests-included">Retests included</Label>
        <Input id="retests-included" type="number" min={0} max={20} value={included} onChange={(e) => setIncluded(e.target.value)} />
      </div>
      <div className="space-y-1">
        <Label htmlFor="retest-days">Days to ask, from publishing</Label>
        <Input id="retest-days" type="number" min={1} max={365} value={days} onChange={(e) => setDays(e.target.value)} />
      </div>
      <Button variant="secondary" disabled={busy || !valid || !changed} onClick={() => void act({ action: "terms", retestsIncluded: i, retestDays: d }, "Retest terms saved.")}>
        Save terms
      </Button>
    </div>
  );
}

/** The date we plan to test again, which the customer sees. */
function PlanForm({ retest, busy, act }: { retest: Retest; busy: boolean; act: Act }) {
  const [on, setOn] = useState("");
  const when = on ? fromLocalInput(on) : null;
  return (
    <div className="flex flex-wrap items-end gap-3">
      <div className="space-y-1">
        <Label htmlFor={`planned-${retest.id}`}>Planned for{retest.planned_for ? ` ${formatWhen(retest.planned_for)}. Change it to` : ""}</Label>
        <Input id={`planned-${retest.id}`} type="datetime-local" value={on} disabled={busy} onChange={(e) => setOn(e.target.value)} />
      </div>
      <Button variant="secondary" disabled={busy || !when} onClick={() => void act({ action: "plan", retestId: retest.id, plannedFor: new Date(when!).toISOString() }, "Date set. The customer has been told.")}>
        Set the date
      </Button>
      {retest.planned_for && (
        <Button variant="ghost" disabled={busy} onClick={() => void act({ action: "plan", retestId: retest.id, plannedFor: null }, "Date removed. The customer has been told.")}>
          Remove the date
        </Button>
      )}
    </div>
  );
}

function RetestRow({ retest, latest, busy, act }: { retest: Retest; latest: boolean; busy: boolean; act: Act }) {
  const [results, setResults] = useState(() => Object.fromEntries(retest.items.map((i) => [i.item_id, { result: i.result ?? "", note: i.note }])));
  const [testedAt, setTestedAt] = useState("");
  const [answer, setAnswer] = useState(retest.answer);
  const [correcting, setCorrecting] = useState(false);
  const editable = retest.status === "requested" || correcting;
  const complete = retest.items.every((i) => results[i.item_id].result && results[i.item_id].note.trim());
  const when = testedAt ? fromLocalInput(testedAt) : retest.tested_at;
  const set = (id: string, change: Partial<{ result: string; note: string }>) => setResults({ ...results, [id]: { ...results[id], ...change } });
  return (
    <div className="space-y-3 rounded-md border border-cyberborder p-3 text-sm">
      <p className="font-medium">
        {RETEST_REQUEST_LABEL[retest.status]} · asked for {formatWhen(retest.requested_at)}
        {retest.tested_at && retest.status === "done" ? ` · tested ${formatWhen(retest.tested_at)}` : ""}
      </p>
      <p className="text-cybermuted">
        {retest.authorised_by_name}, {retest.authorised_by_role}: &ldquo;{retest.authorised_text}&rdquo;
      </p>
      {retest.status === "requested" && <p className="text-warning">Test only until {formatWhen(retest.authorised_until)}, and only the systems named.</p>}
      {retest.status === "requested" && <PlanForm retest={retest} busy={busy} act={act} />}
      {retest.customer_note && <p className="whitespace-pre-line">What they changed: {retest.customer_note}</p>}
      <ul className="space-y-2">
        {retest.items.map((i) => (
          <li key={i.item_id} className="space-y-1">
            <p>
              {i.title} <span className="text-cybermuted">({i.host})</span>
              {!editable && i.result ? `: ${RETEST_LABEL[i.result]}` : ""}
            </p>
            {editable ? (
              <div className="flex flex-wrap gap-2">
                <select className={SELECT} aria-label={`Result for ${i.title}`} value={results[i.item_id].result} disabled={busy} onChange={(e) => set(i.item_id, { result: e.target.value })}>
                  <option value="">Choose a result</option>
                  {RETEST_RESULTS.map((r) => (
                    <option key={r} value={r}>
                      {RETEST_LABEL[r]}
                    </option>
                  ))}
                </select>
                <Textarea rows={2} maxLength={4000} aria-label={`What you saw for ${i.title}`} placeholder="What you checked and what you saw (the customer reads this)" value={results[i.item_id].note} disabled={busy} onChange={(e) => set(i.item_id, { note: e.target.value })} />
              </div>
            ) : (
              i.note && <p className="whitespace-pre-line text-xs text-cybermuted">{i.note}</p>
            )}
          </li>
        ))}
      </ul>
      {editable ? (
        <>
          <p className="text-cybermuted">Only &ldquo;{RETEST_LABEL.fixed}&rdquo; counts as fixed. If you couldn&apos;t test any of them, decline it instead: that doesn&apos;t use up a retest.</p>
          <div className="space-y-1">
            <Label htmlFor={`tested-${retest.id}`}>When you tested</Label>
            <Input id={`tested-${retest.id}`} type="datetime-local" value={testedAt} disabled={busy} onChange={(e) => setTestedAt(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`answer-${retest.id}`}>Message to the customer (needed to decline)</Label>
            <Textarea id={`answer-${retest.id}`} rows={2} maxLength={2000} value={answer} disabled={busy} onChange={(e) => setAnswer(e.target.value)} />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              disabled={busy || !complete || !when}
              onClick={() => void act({ action: "record", retestId: retest.id, testedAt: new Date(when!).toISOString(), answer, results: retest.items.map((i) => ({ itemId: i.item_id, ...results[i.item_id] })) }, "Retest recorded. The customer's report now includes it.")}
            >
              Record the results
            </Button>
            {retest.status === "requested" && (
              <Button variant="secondary" disabled={busy || !answer.trim()} onClick={() => void act({ action: "decline", retestId: retest.id, answer }, "Declined. The customer sees your reason, and it doesn't use up a retest.")}>
                Decline
              </Button>
            )}
          </div>
        </>
      ) : (
        <>
          {retest.answer && <p className="whitespace-pre-line text-cybermuted">{retest.answer}</p>}
          {latest && retest.status === "done" && (
            <Button variant="ghost" onClick={() => setCorrecting(true)}>
              Correct a mistake
            </Button>
          )}
        </>
      )}
    </div>
  );
}
