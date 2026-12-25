"use client";

// Picks an engagement's scope from the sites the customer has proved are
// theirs. The server checks each one again when it's added.
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import type { ScopeChoice } from "@/lib/engagementScopeChoices";
import { apiFetch } from "../_shared";

type Props = { engagementId: string; token: string; /** Hosts already on the scope list, in or out. */ listed: string[]; busy: boolean; onAdd: (hosts: string[]) => Promise<boolean> };

export default function ScopePicker({ engagementId, token, listed, busy, onAdd }: Props) {
  const [choices, setChoices] = useState<ScopeChoice[] | "failed" | null>(null);
  const [picked, setPicked] = useState<string[]>([]);

  useEffect(() => {
    let current = true;
    apiFetch<{ choices: ScopeChoice[] }>(`/api/engagements/${engagementId}/scope`, token).then(
      (r) => current && setChoices(r.choices),
      () => current && setChoices("failed")
    );
    return () => {
      current = false;
    };
  }, [engagementId, token]);

  if (choices === null) return null;
  if (choices === "failed") return <p className="text-sm text-warning">Couldn&apos;t load the confirmed sites. You can still type hosts below.</p>;
  const open = choices.filter((c) => !listed.includes(c.host));
  if (open.length === 0) return <p className="text-sm text-cybermuted">The customer hasn&apos;t proved it owns any other site on its asset list.</p>;
  const selected = picked.filter((h) => open.some((c) => c.host === h));

  return (
    <fieldset className="space-y-2">
      <legend className="text-sm text-cybertext">Sites the customer has proved are theirs</legend>
      <ul className="max-h-48 space-y-1 overflow-y-auto text-sm">
        {open.map((c) => (
          <li key={c.host}>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={selected.includes(c.host)} onChange={(e) => setPicked(e.target.checked ? [...selected, c.host] : selected.filter((h) => h !== c.host))} />
              <span className="font-mono">{c.host}</span>
              {c.name && <span className="text-cybermuted">{c.name}</span>}
            </label>
          </li>
        ))}
      </ul>
      <Button
        variant="secondary"
        size="sm"
        disabled={busy || selected.length === 0}
        onClick={async () => {
          if (await onAdd(selected)) setPicked([]);
        }}
      >
        Add {selected.length} selected
      </Button>
    </fieldset>
  );
}
