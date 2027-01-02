"use client";

// What our test added to the customer's systems, and what became of it
// (migration 217). One list for three people: the customer, who says when they
// have removed what we asked; a tester, who records and clears; an admin, who can
// also ask the customer.
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { LEFTOVER_KINDS, LEFTOVER_KIND_IDS, MAX_HOW, MAX_WHAT, leftoverOutcome, type Leftover } from "@/lib/engagementLeftovers";
import { PartStatus } from "./PartStatus";
import { useEngagementPart } from "./useEngagementPart";

const SELECT = "mt-1 block max-w-full rounded-md border border-cyberborder bg-cyberdark px-3 py-2 text-sm text-cybertext";
const TEAM_WORDS: Record<Leftover["status"], string> = { there: "Still there.", asked: "The customer has been asked to remove it.", removed: "We removed it.", customer_removed: "The customer says they removed it." };

type Props = { engagementId: string; accessToken: string } & ({ as: "customer" } | { as: "admin" | "tester"; hosts: string[]; canAdd: boolean });

export function Leftovers(props: Props) {
  const { engagementId, accessToken, as } = props;
  const team = as !== "customer";
  const url = team ? `/api/admin/engagement-leftovers?engagementId=${engagementId}` : `/api/engagements/${engagementId}/leftovers`;
  const { data, failed, busy, error, notice, act } = useEngagementPart<{ leftovers: Leftover[] }>(url, accessToken);
  const [asking, setAsking] = useState<string | null>(null);
  const [how, setHow] = useState("");
  const uid = useId();

  if (!data) return failed ? <p className="text-sm text-cybermuted">What was added couldn&apos;t be loaded. Refresh to try again.</p> : null;
  const send = (action: string, id: string, done: string, more: object = {}) => act({ engagementId, action, id, ...more }, done);

  return (
    <div className="space-y-4">
      <PartStatus failed={failed} error={error} notice={notice} />
      {data.leftovers.length === 0 && <p className="text-sm text-cybermuted">Nothing has been recorded.</p>}
      <ul className="space-y-3">
        {data.leftovers.map((l) => {
          const name = `${l.what} on ${l.host}`;
          const settled = l.status === "removed" || l.status === "customer_removed";
          return (
            <li key={l.id} className="break-words rounded-md border border-cyberborder p-3 text-sm">
              <p className="font-medium">
                {LEFTOVER_KINDS[l.kind]}: {l.what} <span className="font-normal text-cybermuted">({l.host})</span>
              </p>
              <p className={settled ? "text-neon" : "text-warning"}>{team ? TEAM_WORDS[l.status] : leftoverOutcome(l)}</p>
              {!settled && l.how_to_remove && (
                <p className="whitespace-pre-line text-cybermuted">
                  {"To remove it: "}
                  {l.how_to_remove}
                </p>
              )}
              <div className="mt-2 flex flex-wrap gap-2">
                {as === "customer" && l.status === "asked" && (
                  <Button size="sm" variant="secondary" disabled={busy} aria-label={`I've removed it: ${name}`} onClick={() => void act({ id: l.id }, "Thank you. We've been told.")}>
                    I&apos;ve removed it
                  </Button>
                )}
                {team && !settled && (
                  <Button size="sm" variant="secondary" disabled={busy} aria-label={`We removed it: ${name}`} onClick={() => void send("removed", l.id, "Marked as removed.")}>
                    We removed it
                  </Button>
                )}
                {as === "admin" && l.status === "there" && asking !== l.id && (
                  <>
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={busy}
                      aria-label={`Ask the customer to remove it: ${name}`}
                      onClick={() => {
                        setHow(l.how_to_remove);
                        setAsking(l.id);
                      }}
                    >
                      Ask the customer to remove it
                    </Button>
                    <Button size="sm" variant="ghost" disabled={busy} aria-label={`Recorded by mistake: ${name}`} onClick={() => void send("delete", l.id, "Taken off the list.")}>
                      Recorded by mistake
                    </Button>
                  </>
                )}
                {as === "admin" && l.status !== "there" && (
                  <Button size="sm" variant="ghost" disabled={busy} aria-label={`It's still there: ${name}`} onClick={() => void send("still_there", l.id, "Marked as still there.")}>
                    It&apos;s still there
                  </Button>
                )}
              </div>
              {asking === l.id && l.status === "there" && (
                <form
                  className="mt-3 space-y-2"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (await send("ask_customer", l.id, "The customer has been asked.", { howToRemove: how })) setAsking(null);
                  }}
                >
                  <Label htmlFor={`${uid}-ask`}>How do they remove it? (the customer sees this)</Label>
                  <Textarea id={`${uid}-ask`} autoFocus required maxLength={MAX_HOW} value={how} onChange={(e) => setHow(e.target.value)} />
                  <div className="flex flex-wrap gap-2">
                    <Button type="submit" size="sm" disabled={busy || !how.trim()}>
                      Ask the customer
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setAsking(null)}>
                      Cancel
                    </Button>
                  </div>
                </form>
              )}
            </li>
          );
        })}
      </ul>
      {props.as !== "customer" && props.canAdd && props.hosts.length > 0 && <AddLeftover hosts={props.hosts} busy={busy} add={(added) => act({ engagementId, action: "add", ...added }, "Recorded. The customer can see it.")} />}
    </div>
  );
}

function AddLeftover({ hosts, busy, add }: { hosts: string[]; busy: boolean; add: (added: object) => Promise<boolean> }) {
  const empty = { host: hosts[0], kind: "account", what: "", howToRemove: "" };
  const [form, setForm] = useState(empty);
  const id = useId();
  const field = (k: keyof typeof form) => ({ id: `${id}-${k}`, value: form[k], onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) => setForm({ ...form, [k]: e.target.value }) });
  return (
    <form
      className="space-y-3"
      onSubmit={async (e) => {
        e.preventDefault();
        // The next one is usually on the same system.
        if (await add(form)) setForm({ ...empty, host: form.host, kind: form.kind });
      }}
    >
      <div className="flex flex-wrap gap-3">
        <div>
          <Label htmlFor={`${id}-kind`}>Kind</Label>
          <select className={SELECT} {...field("kind")}>
            {LEFTOVER_KIND_IDS.map((k) => (
              <option key={k} value={k}>
                {LEFTOVER_KINDS[k]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <Label htmlFor={`${id}-host`}>On</Label>
          <select className={SELECT} {...field("host")}>
            {hosts.map((h) => (
              <option key={h}>{h}</option>
            ))}
          </select>
        </div>
      </div>
      <div>
        <Label htmlFor={`${id}-what`}>What was added? (the customer sees this; no passwords)</Label>
        <Input className="mt-1" required maxLength={MAX_WHAT} placeholder="For example: the shop account test-1" {...field("what")} />
      </div>
      <div>
        <Label htmlFor={`${id}-howToRemove`}>How is it removed? (optional)</Label>
        <Textarea className="mt-1" rows={2} maxLength={MAX_HOW} {...field("howToRemove")} />
      </div>
      <Button type="submit" size="sm" variant="secondary" disabled={busy || !form.what.trim()}>
        Record it
      </Button>
    </form>
  );
}
