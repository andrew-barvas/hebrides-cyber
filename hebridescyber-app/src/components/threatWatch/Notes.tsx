// Notes on one exposure, in the fix tracker (src/lib/threatWatch/notes.ts).
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

import type { TrackerView } from "@/lib/threatWatch/tracker";

type Props = {
  /** Missing on an answer from a server older than notes. */
  notes: TrackerView["notes"] | undefined;
  canAct: boolean;
  ids: string;
  busy: boolean;
  name: (id: string | null) => string;
  when: (iso: string) => string;
  act: (path: string, method: string, body: unknown, done: string) => Promise<boolean>;
};

export function Notes({ notes, canAct, ids, busy, name, when, act }: Props) {
  const [text, setText] = useState("");
  if (!notes?.available || (notes.items.length === 0 && !canAct)) return null;
  return (
    <div className="space-y-2">
      <h3 className="text-sm font-semibold text-cybertext">Notes</h3>
      <p className="text-xs text-cybermuted">Everyone on the account can read these. A note doesn&apos;t change the status or the deadline.</p>
      {notes.items.length > 0 && (
        <ul className="space-y-2">
          {notes.items.map((n) => (
            <li key={n.id} className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-cyberborder px-3 py-2 text-sm text-cybertext">
              <div className="min-w-0 flex-1">
                <p className="whitespace-pre-line wrap-anywhere">{n.body}</p>
                <p className="text-xs text-cybermuted">
                  {n.by ? name(n.by) : "Someone no longer on the account"}, {when(n.at)}
                </p>
              </div>
              {n.mine && canAct && (
                <Button size="sm" variant="ghost" disabled={busy} aria-label={`Delete your note: ${n.body.slice(0, 60)}`} onClick={() => void act("/notes", "DELETE", { id: n.id }, "Note deleted.")}>
                  Delete
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {canAct && (
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault();
            void act("/notes", "POST", { body: text.trim() }, "Note added.").then((ok) => {
              if (ok) setText("");
            });
          }}
        >
          <Label htmlFor={`${ids}-note`}>Add a note</Label>
          <Textarea id={`${ids}-note`} value={text} maxLength={2000} rows={2} onChange={(e) => setText(e.target.value)} placeholder="Checked with the hosting company: they patch on Tuesday" />
          <Button type="submit" size="sm" disabled={busy || text.trim() === ""}>
            Add note
          </Button>
        </form>
      )}
    </div>
  );
}
