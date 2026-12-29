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
const SELECT = "block h-10 w-full max-w-md rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext";
const STATE_NOTE = { new: "", listed: "Already listed", similar: "One with this title is already listed" } as const;
const idOf = (i: ImportItem) => `${i.host} ${i.checkId}`;

/** Said after an import when the list had no room for everything. */
export const roomNote = (leftOut: number | undefined) => (leftOut ? ` ${leftOut} more didn't fit: imports stop at 400, so there is room to add by hand.` : "");

function added(r: Record<string, number>): string {
  const listed = r.alreadyListed ? ` ${r.alreadyListed} ${r.alreadyListed === 1 ? "was" : "were"} already listed.` : "";
  const outside = r.notInScope ? ` ${r.notInScope} left out: not in scope.` : "";
  return `${r.added} finding${r.added === 1 ? "" : "s"} brought in as drafts.${listed}${outside}${roomNote(r.leftOut)}`;
}

/** Where to look something up again: the tool itself, or the file when it doesn't name one. */
const sourceOf = (tool: ImportPlan["tool"]) => (tool === "sarif" || tool === "csv" ? "the file" : TOOL_NAMES[tool]);

async function saveTemplate() {
  const { csvTemplate } = await import("@/lib/toolImport/csv");
  const url = URL.createObjectURL(new Blob([csvTemplate()], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "findings-template.csv";
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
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
  const [noSystemHost, setNoSystemHost] = useState("");
  const [planFor, setPlanFor] = useState<((host: string) => ImportPlan) | null>(null);

  const choose = async (file: File | undefined) => {
    setPlan(null);
    setProblem("");
    setNoSystemHost("");
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) return setProblem("That file is over 30 MB. Export fewer systems at a time.");
    try {
      const [{ readToolResults }, { planImport }, text] = await Promise.all([import("@/lib/toolImport/read"), import("@/lib/toolImport/plan"), file.text()]);
      const read = readToolResults(text);
      if (!read.ok) return setProblem(read.error);
      const plans = (host: string) => planImport(read.results, { scope: hosts, listed, noSystemHost: host || undefined });
      const next = plans("");
      setTicked(new Set(next.items.slice(0, SHOWN).filter((i) => i.ticked).slice(0, MOST).map(idOf)));
      setPlanFor(() => plans);
      setPlan(next);
    } catch {
      setProblem("That file couldn't be opened. Try choosing it again.");
    }
  };

  /** The results without a system join the list. Whatever was ticked or unticked already stays that way. */
  const chooseSystem = (host: string) => {
    if (!plan || !planFor) return;
    const seen = new Set(plan.items.map(idOf));
    const next = planFor(host);
    setNoSystemHost(host);
    setTicked(new Set(next.items.slice(0, SHOWN).filter((i) => (seen.has(idOf(i)) ? ticked.has(idOf(i)) : i.ticked)).slice(0, MOST).map(idOf)));
    setPlan(next);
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
        <Label htmlFor="import-file">Results file from Nessus, Burp Suite, OWASP ZAP, Nmap, Nuclei or Greenbone, a SARIF file, or a spreadsheet saved as CSV</Label>
        <Input id="import-file" type="file" accept=".nessus,.xml,.json,.jsonl,.ndjson,.sarif,.csv" className="max-w-md" disabled={disabled} onChange={(e) => void choose(e.target.files?.[0])} />
        <p className="text-xs text-cybermuted">The file is read in this browser and isn&apos;t uploaded. Only the findings you tick are saved, as drafts.</p>
        <details className="text-xs text-cybermuted">
          <summary className="cursor-pointer">Using another tool, or your own spreadsheet?</summary>
          <div className="mt-2 space-y-2">
            <p>Save it as CSV with these columns, in any order: System, Title, Severity, CVSS vector, Description, Fix and Evidence. Only Title and Severity are needed.</p>
            <p>Severity is critical, high, medium, low or info. The CVSS vector is version 3 or 4, starting CVSS:3.1/ or CVSS:4.0/. Rows with the same system and title become one finding.</p>
            <Button variant="secondary" size="sm" onClick={() => void saveTemplate()}>
              Download the empty template
            </Button>
          </div>
        </details>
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
            {plan.unread > 0 && <li>{plan.unread} couldn&apos;t be read: no title, system or severity we recognise. Check {plan.unread === 1 ? "it" : "them"} in {sourceOf(plan.tool)}.</li>}
            {plan.markedWrong > 0 && <li>{plan.markedWrong} marked a false positive in {sourceOf(plan.tool)}, so left out.</li>}
            {plan.notes.map((n) => (
              <li key={n} className="break-words">
                {n}
              </li>
            ))}
          </ul>
          {plan.noSystem > 0 && (
            <div className="space-y-1">
              <Label htmlFor="import-system">
                {plan.noSystem === 1 ? "1 result doesn't say which system it is about." : `${plan.noSystem} results don't say which system they are about.`} Which one is it?
              </Label>
              <select id="import-system" className={SELECT} value={noSystemHost} disabled={disabled} onChange={(e) => chooseSystem(e.target.value)}>
                <option value="">Leave {plan.noSystem === 1 ? "it" : "them"} out</option>
                {hosts.map((h) => (
                  <option key={h} value={h}>
                    {h}
                  </option>
                ))}
              </select>
              <p className="text-xs text-cybermuted">If they are about more than one system, tick the ones for this system, add them, then choose the file again for the next.</p>
            </div>
          )}
          {plan.items.length === 0 ? (
            (plan.noSystem === 0 || noSystemHost) && <p className="text-sm">Nothing in that file is about a system in scope.</p>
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
