"use client";

// The penetration-test findings other accounts have given the reader to fix
// (GET /api/work/given), above their own work list. Nothing shows when there are
// none, which is almost everyone.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { FIX_STATE_LABELS, TEST_WORK_STATUSES, type TestWorkStatus } from "@/lib/fixState";
import type { GivenFinding } from "@/lib/givenFindings";

const WORDS: Record<TestWorkStatus, string> = { open: "Not started", in_progress: "In progress", fixed: "Fixed, please check" };
const statusOf = (state: GivenFinding["state"]): TestWorkStatus => (state === "in_progress" ? "in_progress" : state === "fixed_unchecked" ? "fixed" : "open");
const dayText = (day: string) => new Date(day).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

export default function GivenToMe({ token }: { token: string | null }) {
  const [findings, setFindings] = useState<GivenFinding[] | "error">([]);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);

  const load = useCallback(async (): Promise<GivenFinding[] | "error"> => {
    const r = await fetch("/api/work/given", { headers: { Authorization: `Bearer ${token}` } }).catch(() => null);
    return r?.ok ? ((await r.json()) as { findings: GivenFinding[] }).findings : "error";
  }, [token]);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    load().then((next) => {
      if (!cancelled) setFindings(next);
    });
    return () => {
      cancelled = true;
    };
  }, [token, load]);

  async function save(f: GivenFinding, status: TestWorkStatus) {
    setBusy(true);
    setProblem(null);
    const r = await fetch("/api/work/given", { method: "PATCH", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify({ id: f.id, status }) }).catch(() => null);
    if (!r?.ok) {
      const body = (await r?.json().catch(() => null)) as { error?: string } | null | undefined;
      setProblem(`${f.title}: ${body?.error ?? "that couldn't be saved. Try again."}`);
    }
    setFindings(await load());
    setBusy(false);
  }

  if (findings === "error") {
    return (
      <p role="status" className="text-sm text-warning">
        We couldn&apos;t check whether another account has given you a penetration-test finding to fix. Refresh to try again.
      </p>
    );
  }
  if (findings.length === 0 && !problem) return null;
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle as="h2">Given to you to fix</CardTitle>
          <CardDescription>Found in penetration tests of accounts you help with. Ask the account owner if you need more detail.</CardDescription>
        </div>
      </CardHeader>
      {problem && (
        <Alert variant="danger" title="That didn't work">
          {problem}
        </Alert>
      )}
      <ul className="divide-y divide-cyberborder">
        {findings.map((f) => (
          <li key={f.id} className="space-y-3 py-4 text-sm">
            <div>
              <h3 className="break-words font-medium">{f.title}</h3>
              <p className="break-words text-xs text-cybermuted">
                <span className="uppercase">{f.severity}</span> · {f.host} · {f.account}
                {f.dueOn && ` · Due ${dayText(f.dueOn)}`}
              </p>
            </div>
            {f.meaning && (
              <div>
                <p className="font-medium">What it means</p>
                <p className="whitespace-pre-line break-words text-cybermuted">{f.meaning}</p>
              </div>
            )}
            <div>
              <p className="font-medium">How to fix it</p>
              <p className="whitespace-pre-line break-words text-cybermuted">{f.fix || "Nothing was written for this one. Ask the account owner."}</p>
            </div>
            {f.canUpdate ? (
              <label className="block max-w-xs space-y-1 text-xs text-cybermuted">
                Where it stands
                <select className="h-11 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 disabled:opacity-50" disabled={busy} value={statusOf(f.state)} onChange={(e) => void save(f, e.target.value as TestWorkStatus)}>
                  {TEST_WORK_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {WORDS[s]}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <p className="text-xs text-cybermuted">{FIX_STATE_LABELS[f.state]}. Your role on that team is read-only, so tell the account owner how far you are.</p>
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}
