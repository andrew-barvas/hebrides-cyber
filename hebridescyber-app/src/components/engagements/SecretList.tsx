"use client";

// An engagement's passwords and keys, for the customer and admin screens. A value
// is fetched only when someone asks to see it, is held in this component alone,
// and is hidden again after a minute.
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import type { SecretEntry } from "@/lib/engagementHandling";

export type OpenedSecret = { username: string; secret: string };
export const SHOW_SECONDS = 60;
const KIND_LABEL: Record<SecretEntry["kind"], string> = { for_testing: "Handed over for the test", found: "Found during the test" };

export function SecretList({ secrets, busy, canOpen, onOpen, onErase }: { secrets: SecretEntry[]; busy: boolean; canOpen: (s: SecretEntry) => boolean; onOpen: (id: string) => Promise<OpenedSecret | null>; /** Left out for someone who may not erase one. */ onErase?: (id: string) => Promise<void> }) {
  const [opened, setOpened] = useState<(OpenedSecret & { id: string }) | null>(null);
  const [erasing, setErasing] = useState<string | null>(null);
  useEffect(() => {
    if (!opened) return;
    const timer = setTimeout(() => setOpened(null), SHOW_SECONDS * 1000);
    return () => clearTimeout(timer);
  }, [opened]);

  if (secrets.length === 0) return null;
  return (
    <ul className="space-y-2">
      {secrets.map((s) => (
        <li key={s.id} className="rounded-md border border-cyberborder p-3 text-sm">
          <p className="break-words font-medium">
            {s.label} <span className="font-normal text-cybermuted">({s.host})</span>
          </p>
          <p className="text-xs text-cybermuted">
            {KIND_LABEL[s.kind]}, {s.created_at.slice(0, 10)}
            {s.erased_at ? ` · erased ${s.erased_at.slice(0, 10)}` : ""}
          </p>
          {opened?.id === s.id && (
            <dl className="mt-2 break-all rounded-md bg-cyberbg p-2 font-mono text-xs">
              {opened.username && (
                <div>
                  <dt className="inline text-cybermuted">Username: </dt>
                  <dd className="inline">{opened.username}</dd>
                </div>
              )}
              <div>
                <dt className="inline text-cybermuted">Password or key: </dt>
                <dd className="inline whitespace-pre-wrap">{opened.secret}</dd>
              </div>
            </dl>
          )}
          {!s.erased_at && (
            <div className="mt-2 flex flex-wrap gap-2">
              {canOpen(s) &&
                (opened?.id === s.id ? (
                  <Button variant="secondary" size="sm" onClick={() => setOpened(null)}>
                    Hide
                  </Button>
                ) : (
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busy}
                    aria-label={`Show ${s.label}`}
                    onClick={async () => {
                      const got = await onOpen(s.id);
                      if (got) setOpened({ ...got, id: s.id });
                    }}
                  >
                    Show for a minute
                  </Button>
                ))}
              {!onErase ? null : erasing === s.id ? (
                <>
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={busy}
                    onClick={async () => {
                      await onErase(s.id);
                      setErasing(null);
                    }}
                  >
                    Yes, erase it
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => setErasing(null)}>
                    Keep it
                  </Button>
                </>
              ) : (
                <Button variant="ghost" size="sm" disabled={busy} aria-label={`Erase ${s.label}`} onClick={() => setErasing(s.id)}>
                  Erase
                </Button>
              )}
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}
