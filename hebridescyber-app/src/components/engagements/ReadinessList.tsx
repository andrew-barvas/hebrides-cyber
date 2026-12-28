"use client";

// What to sort out before a penetration test, for the customer to answer and our
// team to read (/api/engagements/<id>/readiness, migration 171).
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import type { ReadinessAnswer, ReadinessStatus } from "@/lib/engagementReadiness";
import { PartStatus } from "./PartStatus";
import { useEngagementPart } from "./useEngagementPart";

const ANSWER: Record<ReadinessStatus, string> = { todo: "To do", ready: "Done", not_needed: "Doesn't apply" };
const TONE: Record<ReadinessStatus, string> = { todo: "text-warning", ready: "text-neon", not_needed: "text-cybermuted" };

export function ReadinessList({ engagementId, accessToken, asTeam = false }: { engagementId: string; accessToken: string; asTeam?: boolean }) {
  const { data, failed, busy, error, notice, act } = useEngagementPart<{ items: ReadinessAnswer[]; canAnswer: boolean }>(`/api/engagements/${engagementId}/readiness`, accessToken);
  const [skipping, setSkipping] = useState<string | null>(null);
  const [note, setNote] = useState("");

  if (!data) return failed ? <p className="text-sm text-cybermuted">This list couldn&apos;t be loaded. Refresh to try again.</p> : null;
  const done = data.items.filter((i) => i.status !== "todo").length;
  const answer = (item: ReadinessAnswer, status: ReadinessStatus, why = "") => act({ item: item.id, status, note: why }, `${item.title}: ${ANSWER[status].toLowerCase()}.`);

  return (
    <div className="space-y-4">
      <PartStatus failed={failed} error={error} notice={notice} />
      <p className="text-sm font-medium">
        {done} of {data.items.length} sorted
      </p>
      {asTeam && done < data.items.length && <p className="text-sm text-cybermuted">This doesn&apos;t stop you testing. The signed scope and window decide that. Ask the customer about what is left.</p>}
      <ul className="space-y-3">
        {data.items.map((i) => (
          <li key={i.id} className="rounded-md border border-cyberborder p-3 text-sm">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0 flex-1 basis-56 break-words">
                <p className="font-medium">{i.title}</p>
                <p className="text-cybermuted">{i.why}</p>
                {i.note && <p className="mt-1 whitespace-pre-line">{i.note}</p>}
              </div>
              <span className={TONE[i.status]}>{ANSWER[i.status]}</span>
            </div>
            {data.canAnswer && skipping !== i.id && (
              <div className="mt-2 flex flex-wrap gap-2">
                {i.status === "todo" ? (
                  <>
                    <Button size="sm" variant="secondary" disabled={busy} aria-label={`Done: ${i.title}`} onClick={() => void answer(i, "ready")}>
                      Done
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={busy}
                      aria-label={`Doesn't apply: ${i.title}`}
                      onClick={() => {
                        setNote("");
                        setSkipping(i.id);
                      }}
                    >
                      Doesn&apos;t apply
                    </Button>
                  </>
                ) : (
                  <Button size="sm" variant="ghost" disabled={busy} aria-label={`Change the answer: ${i.title}`} onClick={() => void answer(i, "todo")}>
                    Change
                  </Button>
                )}
              </div>
            )}
            {data.canAnswer && skipping === i.id && (
              <form
                className="mt-2 flex flex-wrap items-end gap-2"
                onSubmit={async (e) => {
                  e.preventDefault();
                  if (await answer(i, "not_needed", note.trim())) setSkipping(null);
                }}
              >
                <div className="min-w-56 flex-1">
                  <Label htmlFor={`why-${i.id}`}>Why doesn&apos;t it apply?</Label>
                  <Input id={`why-${i.id}`} autoFocus required maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} className="mt-1" />
                </div>
                <Button type="submit" size="sm" disabled={busy || !note.trim()}>
                  Save
                </Button>
                <Button size="sm" variant="ghost" onClick={() => setSkipping(null)}>
                  Cancel
                </Button>
              </form>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
