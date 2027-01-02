"use client";

// The pages of a monitored site our scans must never visit (migration 218),
// saved through POST /api/account/never-visit. Collapsed by default, like the
// other per-site settings in MonitoredTargets.tsx.
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { getSession } from "@/lib/auth";
import { leftOutProblem, tidyLeftOut } from "@/lib/leftOutPaths";

export function NeverVisitConfig({ targetUrl, paths, onChange }: { targetUrl: string; paths: string[]; onChange: () => Promise<void> }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [text, setText] = useState("");

  function edit() {
    setText(paths.join("\n"));
    setError(null);
    setOpen(true);
  }

  async function save() {
    const list = text.split("\n").filter((l) => l.trim()).map(tidyLeftOut);
    const problem = leftOutProblem(list, [targetUrl]);
    if (problem) return setError(problem);
    setBusy(true);
    setError(null);
    try {
      const session = await getSession();
      const res = await fetch("/api/account/never-visit", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(session ? { Authorization: `Bearer ${session.access_token}` } : {}) },
        body: JSON.stringify({ targetUrl, paths: list }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { error?: string } | null;
        setError(res.status < 500 && body?.error ? body.error : "Couldn't save. Please try again.");
        return;
      }
      setOpen(false);
      await onChange();
    } catch {
      setError("Couldn't save. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return (
      <button type="button" onClick={edit} className="mt-1.5 flex min-h-6 items-center gap-1.5 text-left text-[11px] text-cybermuted transition-colors hover:text-neon max-md:min-h-11">
        <span className="rounded-full border border-cyberborder px-2 py-0.5 font-mono text-[10px]">{paths.length === 0 ? "None" : paths.length === 1 ? paths[0] : `${paths.length} entries`}</span>
        pages never to visit
      </button>
    );
  }

  return (
    <div className="mt-2 space-y-3 rounded-md border border-cyberborder bg-cyberbg/50 p-3">
      <div>
        <Label htmlFor={`${id}-paths`}>Pages never to visit, one per line</Label>
        <Textarea id={`${id}-paths`} rows={5} spellCheck={false} className="font-mono text-xs" value={text} onChange={(e) => setText(e.target.value)} placeholder={"/admin\n/basket/*/remove"} aria-describedby={`${id}-help`} aria-invalid={error !== null} />
      </div>
      <div id={`${id}-help`} className="space-y-1.5 text-xs text-cybermuted">
        <p>Every scan of this site, including &quot;Scan now&quot;, keeps away from these pages and everything under them. Use * for any text.</p>
        <p>We can&apos;t tell you about problems on these pages. Known-flaw templates and two link finders can&apos;t keep to a list, so scans of this site also leave those out, and the report says so.</p>
      </div>
      {error && (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" disabled={busy} onClick={save}>
          {busy ? "Saving…" : "Save list"}
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </div>
    </div>
  );
}
