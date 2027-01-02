"use client";

// "Which list has this part?", across every software parts list
// (/api/threats/software?find=, softwareSearch.ts).
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { MAX_SEARCH_CHARS, MIN_SEARCH_CHARS, type PartSearch } from "@/lib/softwareSearch";

const count = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en-GB")} ${n === 1 ? one : many}`;

export function SoftwareSearch({ token, account = "" }: { token: string; account?: string }) {
  const id = useId();
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [got, setGot] = useState<{ asked: string; answer: PartSearch | null } | null>(null);

  async function search(e: React.FormEvent) {
    e.preventDefault();
    const asked = text.trim();
    setBusy(true);
    const r = await fetch(`/api/threats/software?${new URLSearchParams({ find: asked, ...(account && { account }) })}`, { headers: { Authorization: `Bearer ${token}` } }).catch(() => null);
    const body = (await r?.json().catch(() => null)) as { found?: PartSearch } | null;
    setBusy(false);
    setGot({ asked, answer: (r?.ok && body?.found) || null });
  }

  const answer = got?.answer;
  const listed = answer?.lists.reduce((n, l) => n + l.parts.length, 0) ?? 0;
  return (
    <section aria-label="Find a part" className="space-y-3">
      <form role="search" onSubmit={search} className="space-y-1">
        <Label htmlFor={id}>Find a part in every list</Label>
        <div className="flex max-w-lg flex-col gap-2 sm:flex-row">
          <Input id={id} type="search" required minLength={MIN_SEARCH_CHARS} maxLength={MAX_SEARCH_CHARS} value={text} onChange={(e) => setText(e.target.value)} placeholder="log4j-core, or lodash 4.17" />
          <Button type="submit" variant="secondary" disabled={busy} className="shrink-0">
            {busy ? "Looking…" : "Find"}
          </Button>
        </div>
      </form>
      <div role="status" className="space-y-2 text-sm">
        {answer && (
          <p className="text-cybertext">
            {answer.total === 0 ? `No list has a part called ${got.asked}.` : `${count(answer.total, "match", "matches")} for ${got.asked}, in ${count(answer.lists.length, "list")}.`}
            {answer.incomplete > 0 && ` ${count(answer.incomplete, "list")} had parts we couldn't read, so this can't rule ${answer.incomplete === 1 ? "it" : "them"} out.`}
          </p>
        )}
      </div>
      {got && !answer && (
        <p role="alert" className="text-sm text-danger">
          The search didn&apos;t work. Try again.
        </p>
      )}
      {answer?.lists.map((l) => (
        <div key={l.id} className="text-sm">
          <h2 className="break-words font-medium text-cybertext">{l.name}</h2>
          <ul className="mt-1 space-y-0.5 text-cybermuted">
            {l.parts.map((p) => (
              <li key={`${p.e} ${p.n} ${p.v}`} className="break-words">
                <span className="font-mono text-cybertext">
                  {p.n} {p.v}
                </span>{" "}
                ({p.e}): {p.flawed === null ? "not checked yet" : p.flawed ? <span className="font-medium text-danger">has known flaws</span> : "no known flaws at the last check"}
              </li>
            ))}
          </ul>
        </div>
      ))}
      {answer && answer.total > listed && <p className="text-sm text-cybermuted">{`Only the first ${listed} are listed. Add a version, or more of the name.`}</p>}
    </section>
  );
}
