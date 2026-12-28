"use client";

// One change to every selected asset (docs/ASSET-REGISTER.md §8.3). The button
// names the change and how many assets it covers, and any that were refused
// are listed with the reason.

import { useEffect, useId, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import type { AssetEditField } from "@/lib/assetRegister/access";
import { BULK_BATCH, BULK_MAX } from "@/lib/assetRegister/bulkLimits";
import { CRITICALITY_LABELS, ENVIRONMENT_LABELS } from "@/lib/assetRegister/labels";

type Options = { editable: AssetEditField[]; people: Array<{ id: string; email: string | null; role: string }> };
type Result = { id: string; ok: boolean; changed?: boolean; error?: string };
type Change = "criticality" | "environment" | "responsible" | "status";

const CHANGES: Array<[Change, string]> = [
  ["criticality", "Criticality"],
  ["environment", "Environment"],
  ["responsible", "Owner"],
  ["status", "Status"],
];
const NONE = "none";
const selectClass = "h-10 min-w-[9rem] rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:outline-solid focus-visible:outline-2 focus-visible:outline-neon";
const assets = (n: number) => `${n.toLocaleString("en-GB")} ${n === 1 ? "asset" : "assets"}`;

function choices(change: Change, people: Options["people"]): Array<[string, string]> {
  if (change === "criticality") return (["high", "normal", "low"] as const).map((v) => [v, CRITICALITY_LABELS[v]]);
  if (change === "environment") return [...(["production", "staging", "development", "test"] as const).map((v): [string, string] => [v, ENVIRONMENT_LABELS[v]]), [NONE, "Not set"]];
  if (change === "status") return [["retired", "Retired"], ["active", "In use again"]];
  return [...people.map((p): [string, string] => [p.id, p.email ?? p.role]), [NONE, "Unassigned"]];
}

function editFor(change: Change, value: string): Record<string, string | null> {
  if (change === "responsible") return value === NONE ? { responsible_user: null, responsible_name: null } : { responsible_user: value };
  return { [change]: value === NONE ? null : value };
}

export default function AssetBulkBar({ token, account, selected, onClear, onDone }: { token: string; account: string; /** Asset id to the name shown for it. */ selected: ReadonlyMap<string, string>; onClear: () => void; onDone: () => void }) {
  const id = useId();
  const [options, setOptions] = useState<Options | null>(null);
  const [change, setChange] = useState<Change | "">("");
  const [value, setValue] = useState("");
  const [done, setDone] = useState<number | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<{ text: string; failures: Array<{ id: string; label: string; error: string }> } | null>(null);
  const url = `/api/asset-register/bulk${account ? `?account=${encodeURIComponent(account)}` : ""}`;
  const count = selected.size;
  const wanted = count > 0;
  const busy = done !== null;

  useEffect(() => {
    if (!wanted || options) return;
    let live = true;
    fetch(url, { headers: { Authorization: `Bearer ${token}` } })
      .then(async (res) => {
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.error ?? "Could not load what you can change.");
        if (live) setOptions(body as Options);
      })
      .catch((err: Error) => {
        if (live) setProblem(err.message);
      });
    return () => {
      live = false;
    };
  }, [wanted, options, url, token]);

  async function run() {
    if (!change || !value) return;
    const picked = [...selected];
    const results: Result[] = [];
    let stopped: string | null = null;
    setProblem(null);
    setOutcome(null);
    setDone(0);
    for (let i = 0; i < picked.length && !stopped; i += BULK_BATCH) {
      try {
        const res = await fetch(url, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ ids: picked.slice(i, i + BULK_BATCH).map(([assetId]) => assetId), edit: editFor(change, value) }),
        });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.error ?? "Something went wrong.");
        results.push(...(body as { results: Result[] }).results);
        setDone(results.length);
      } catch (err) {
        stopped = (err as Error).message;
      }
    }
    setDone(null);
    if (stopped) setProblem(`${stopped} ${assets(picked.length - results.length)} of ${picked.length.toLocaleString("en-GB")} weren't reached. Select them and try again.`);
    if (results.length === 0) return;
    const failed = results.filter((r) => !r.ok);
    const changed = results.filter((r) => r.ok && r.changed).length;
    const same = results.length - failed.length - changed;
    setOutcome({
      text: [`${assets(changed)} changed.`, same > 0 && `${same.toLocaleString("en-GB")} needed no change.`, failed.length > 0 && `${failed.length.toLocaleString("en-GB")} couldn't be changed.`].filter(Boolean).join(" "),
      failures: failed.map((r) => ({ id: r.id, label: selected.get(r.id) ?? "An asset", error: r.error ?? "Something went wrong." })),
    });
    setChange("");
    setValue("");
    onDone();
  }

  if (!wanted && !outcome && !problem) return null;
  const list = change && options ? choices(change, options.people) : [];
  const tooMany = count > BULK_MAX;

  return (
    <section aria-label="Change selected assets" className="sticky bottom-0 z-10 space-y-3 rounded-lg border border-neon/40 bg-cyberpanel p-3 shadow-lg">
      {wanted && (
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            void run();
          }}
        >
          <p className="self-center text-sm font-medium text-cybertext" aria-live="polite">
            {count.toLocaleString("en-GB")} selected
          </p>
          <div className="flex flex-col gap-1">
            <Label htmlFor={`${id}-what`}>Change</Label>
            <select
              id={`${id}-what`}
              className={selectClass}
              value={change}
              disabled={!options || busy}
              onChange={(e) => {
                setChange(e.target.value as Change | "");
                setValue("");
              }}
            >
              <option value="">Choose what to change</option>
              {CHANGES.filter(([c]) => options?.editable.includes(c)).map(([c, label]) => (
                <option key={c} value={c}>
                  {label}
                </option>
              ))}
            </select>
          </div>
          {change && (
            <div className="flex flex-col gap-1">
              <Label htmlFor={`${id}-to`}>To</Label>
              <select id={`${id}-to`} className={selectClass} value={value} disabled={busy} onChange={(e) => setValue(e.target.value)}>
                <option value="">Choose</option>
                {list.map(([v, label]) => (
                  <option key={v} value={v}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
          )}
          <Button type="submit" disabled={busy || !value || tooMany}>
            {busy ? `${done.toLocaleString("en-GB")} of ${count.toLocaleString("en-GB")} done…` : `Change ${assets(count)}`}
          </Button>
          <Button type="button" variant="ghost" disabled={busy} onClick={onClear}>
            Clear selection
          </Button>
        </form>
      )}
      {tooMany && <p className="text-sm text-warning">Choose at most {BULK_MAX} at a time.</p>}
      <div role="status" className="text-sm text-cybertext empty:hidden">
        {outcome?.text}
      </div>
      {outcome && outcome.failures.length > 0 && (
        <ul aria-label="What couldn't be changed" className="max-h-40 space-y-1 overflow-y-auto text-sm text-cybertext">
          {outcome.failures.map((f) => (
            <li key={f.id}>
              <span className="font-medium">{f.label}:</span> {f.error}
            </li>
          ))}
        </ul>
      )}
      {problem && <Alert variant="danger">{problem}</Alert>}
      {!wanted && (
        <Button
          size="sm"
          variant="ghost"
          onClick={() => {
            setOutcome(null);
            setProblem(null);
          }}
        >
          Dismiss
        </Button>
      )}
    </section>
  );
}
