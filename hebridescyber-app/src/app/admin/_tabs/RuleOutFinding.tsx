"use client";

// Ruling out a finding the customer has never been shown (migration 213), beside
// confirming it: why, how it was checked, and who decided. A tester can suggest it.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { formatWhen } from "@/lib/engagementStatus";
import { RULE_OUT_LABEL, RULE_OUT_REASONS, type RuleOutReason, type RuleOutShown } from "@/lib/ruleOut";

type Props = {
  findingId: string;
  /** updated_at of the copy on screen: what is decided on. */
  seen: string;
  answer: RuleOutShown | null;
  twoPeople: boolean;
  tester: boolean;
  disabled: boolean;
  unsaved: boolean;
  act: (action: string, body: Record<string, unknown>, done: string) => Promise<boolean>;
};

export default function RuleOutFinding({ findingId, seen, answer, twoPeople, tester, disabled, unsaved, act }: Props) {
  const [reason, setReason] = useState<RuleOutReason | "">(answer?.reason ?? "");
  const [note, setNote] = useState(answer?.note ?? "");
  const stage = answer?.stage ?? null;
  const reopen = (label: string, done: string) => (
    <Button variant="ghost" disabled={disabled} onClick={() => void act("reopen_finding", { findingId }, done)}>
      {label}
    </Button>
  );
  const done = tester ? "Suggested. An admin will decide." : twoPeople ? "Saved. A second admin has to agree before it counts." : "Ruled out.";
  const name = tester ? "Suggest ruling it out" : "Rule out";

  return (
    <div className="w-full space-y-2 text-sm">
      {answer && (
        <div className="space-y-1 rounded-md border border-cyberborder p-3">
          <p className="font-medium">
            {stage === "done" ? "Ruled out" : stage === "waiting" ? "Ruled out by one admin, waiting for a second admin to agree" : "Suggested ruling out"}: {RULE_OUT_LABEL[answer.reason]}
          </p>
          {answer.note && <p className="whitespace-pre-line break-words">{answer.note}</p>}
          <p className="text-xs text-cybermuted">
            {answer.at && formatWhen(answer.at)}
            {stage === "suggested" && answer.suggestedBy && ` · ${answer.suggestedBy} suggested it`}
            {stage !== "suggested" && answer.by && ` · ${answer.by} ${stage === "done" && !answer.agreedBy ? "decided this alone" : "decided"}`}
            {answer.agreedBy && ` · ${answer.agreedBy} agreed`}
          </p>
          {!tester && (
            <div className="flex flex-wrap gap-2 pt-1">
              {stage === "waiting" && !answer.mine && (
                <Button disabled={disabled || unsaved} onClick={() => void act("agree_rule_out", { findingId, seen }, "Ruled out.")}>
                  Agree and rule out
                </Button>
              )}
              {stage === "done" ? reopen("Reopen it", "Reopened as a draft.") : reopen("Turn it down", "Turned down. It is a draft with no answer.")}
            </div>
          )}
        </div>
      )}
      {stage !== "done" && !(tester && stage === "waiting") && (
        <details>
          <summary className="cursor-pointer py-1">{tester ? "Suggest ruling it out" : stage === "suggested" ? "Decide on the suggestion" : "Rule out instead of confirming"}</summary>
          <div className="mt-2 space-y-3">
            <p className="text-cybermuted">The customer is told how many were ruled out and why, but not which, and never this note.{twoPeople && !tester ? " A second admin has to agree, because it is or has been marked high or critical." : ""}</p>
            <div className="space-y-1">
              <Label htmlFor={`rule-out-reason-${findingId}`}>Reason</Label>
              <select id={`rule-out-reason-${findingId}`} className="block h-10 max-w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext" value={reason} disabled={disabled} onChange={(e) => setReason(e.target.value as RuleOutReason | "")}>
                <option value="">Choose one</option>
                {RULE_OUT_REASONS.map((r) => (
                  <option key={r} value={r}>
                    {RULE_OUT_LABEL[r]}
                  </option>
                ))}
              </select>
            </div>
            <div className="space-y-1">
              <Label htmlFor={`rule-out-note-${findingId}`}>How it was checked (never real passwords)</Label>
              <Textarea id={`rule-out-note-${findingId}`} rows={2} maxLength={1000} value={note} disabled={disabled} onChange={(e) => setNote(e.target.value)} />
            </div>
            {unsaved && <p className="text-xs text-warning">Save your changes first.</p>}
            <Button variant="secondary" disabled={disabled || unsaved || !reason || !note.trim()} onClick={() => void act("rule_out_finding", { findingId, reason, note: note.trim(), seen }, done)}>
              {name}
            </Button>
          </div>
        </details>
      )}
    </div>
  );
}
