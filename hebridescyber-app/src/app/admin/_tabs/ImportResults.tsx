"use client";

// Brings the results of the tester's own tool into an engagement as drafts. The
// file is read here in the browser and never uploaded: only the findings ticked
// in the preview are sent.
import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import type { LiveFinding } from "@/lib/engagementProgress";
import type { ImportItem, ImportPlan } from "@/lib/toolImport/plan";
import { MAX_FILE_BYTES, TOOL_NAMES } from "@/lib/toolImport/tools";

/** The most sent at once, and the most listed on screen: the worst come first. */
const MOST = 400;
const SHOWN = 500;
const STATE_NOTE = { new: "", listed: "Already listed", similar: "One with this title is already listed" } as const;
const idOf = (i: ImportItem) => `${i.host} ${i.checkId}`;

/** Said after an import when the list had no room for everything. */
export const roomNote = (leftOut: number | undefined) => (leftOut ? ` ${leftOut} more didn't fit: imports stop at 400, so there is room to add by hand.` : "");

function added(r: Record<string, number>): string {
  const listed = r.alreadyListed ? ` ${r.alreadyListed} ${r.alreadyListed === 1 ? "was" : "were"} already listed.` : "";
  const outside = r.notInScope ? ` ${r.notInScope} left out: not in scope.` : "";
  return `${r.added} finding${r.added === 1 ? "" : "s"} brought in as drafts.${listed}${outside}${roomNote(r.leftOut)}`;
}

export default function ImportResults({
  hosts,
  listed,
  disabled,
  act,
}: {
  hosts: string[];
  listed: readonly Pick<LiveFinding, "host" | "check_id" | "title">[];
  disabled: boolean;
  act: (action: string, body: Record<string, unknown>, done: (r: Record<string, number>) => string) => Promise<boolean>;
}) {
  const [plan, setPlan] = useState<ImportPlan | null>(null);
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());
  const [problem, setProblem] = useState("");

  const choose = async (file: File | undefined) => {
    setPlan(null);
    setProblem("");
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) return setProblem("That file is over 30 MB. Export fewer systems at a time.");
    try {
      const [{ readToolResults }, { planImport }, text] = await Promise.all([import("@/lib/toolImport/read"), import("@/lib/toolImport/plan"), file.text()]);
      const read = readToolResults(text);
      if (!read.ok) return setProblem(read.error);
      const next = planImport(read.results, { scope: hosts, listed });
      setTicked(new Set(next.items.slice(0, SHOWN).filter((i) => i.ticked).slice(0, MOST).map(idOf)));
      setPlan(next);
    } catch {
      setProblem("That file couldn't be opened. Try choosing it again.");
    }
  };

  const toggle = (id: string) => {
    const next = new Set(ticked);
    if (!next.delete(id)) next.add(id);
    setTicked(next);
  };

  const chosen = plan?.items.filter((i) => ticked.has(idOf(i))) ?? [];
  const send = async () => {
    const items = chosen.map(({ host, checkId, title, severity, cvssVector, evidence, remediation }) => ({ host, checkId, title, severity, cvssVector, evidence, remediation }));
    if (await act("import_results", { items }, added)) setPlan(null);
  };
  const outside = plan?.outOfScope.reduce((n, o) => n + o.count, 0) ?? 0;

  return (
    <div className="space-y-3 rounded-md border border-cyberborder p-3">
      <div className="space-y-1">
        <Label htmlFor="import-file">Results file from Nessus, Burp Suite, OWASP ZAP or Nmap</Label>
        <Input id="import-file" type="file" accept=".nessus,.xml,.json" className="max-w-md" disabled={disabled} onChange={(e) => void choose(e.target.files?.[0])} />
        <p className="text-xs text-cybermuted">The file is read in this browser and isn&apos;t uploaded. Only the findings you tick are saved, as drafts.</p>
      </div>
      {problem && <Alert variant="danger">{problem}</Alert>}
      {plan && (
        <>
          <ul className="space-y-1 text-sm text-cybermuted">
            {outside > 0 && (
              <li>
                {outside} left out because the system isn&apos;t in scope: {plan.outOfScope.slice(0, 5).map((o) => `${o.host} (${o.count})`).join(", ")}
                {plan.outOfScope.length > 5 ? ` and ${plan.outOfScope.length - 5} more systems` : ""}.
              </li>
            )}
            {plan.unread > 0 && <li>{plan.unread} couldn&apos;t be read: no title, system or severity. Check them in {TOOL_NAMES[plan.tool]}.</li>}
            {plan.markedWrong > 0 && <li>{plan.markedWrong} marked a false positive in {TOOL_NAMES[plan.tool]}, so left out.</li>}
          </ul>
          {plan.items.length === 0 ? (
            <p className="text-sm">Nothing in that file is about a system in scope.</p>
          ) : (
            <>
              <ul className="max-h-96 space-y-2 overflow-y-auto text-sm">
                {plan.items.slice(0, SHOWN).map((i) => (
                  <li key={idOf(i)}>
                    <label className="flex items-start gap-2">
                      <input type="checkbox" className="mt-1 accent-neon" checked={ticked.has(idOf(i))} disabled={disabled || i.state === "listed"} onChange={() => toggle(idOf(i))} />
                      <span>
                        [{i.severity}] {i.title} <span className="text-cybermuted">· {i.host}</span>
                        {STATE_NOTE[i.state] && <span className="text-cybermuted"> · {STATE_NOTE[i.state]}</span>}
                      </span>
                    </label>
                    <details className="ml-6 text-xs text-cybermuted">
                      <summary className="cursor-pointer">What will be saved</summary>
                      <p className="whitespace-pre-wrap break-words">{[i.evidence, i.remediation && `How to fix it:\n${i.remediation}`].filter(Boolean).join("\n\n")}</p>
                    </details>
                  </li>
                ))}
              </ul>
              {plan.items.length > SHOWN && <p className="text-sm text-cybermuted">{plan.items.length - SHOWN} more, the least severe, aren&apos;t shown. Export fewer systems at a time to see them.</p>}
              {chosen.length > MOST && <p className="text-sm text-danger">Untick some: {MOST} can be added at once.</p>}
              <Button disabled={disabled || chosen.length === 0 || chosen.length > MOST} onClick={() => void send()}>
                Add {chosen.length} as {chosen.length === 1 ? "a draft" : "drafts"}
              </Button>
            </>
          )}
        </>
      )}
    </div>
  );
}
