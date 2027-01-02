"use client";

// /testing — the engagements a tester is assigned to, and their work on one of them
// (/api/testing, migration 172). It uses the admin tab's own panels with what only
// an admin may do left out. The server decides what is allowed, not this page.
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { ApiError, apiFetch } from "@/app/admin/_shared";
import EngagementProgressPanel from "@/app/admin/_tabs/EngagementProgressPanel";
import TesterSecretsPanel from "@/components/engagements/TesterSecretsPanel";
import { Leftovers } from "@/components/engagements/Leftovers";
import { PauseTesting } from "@/components/engagements/PauseTesting";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { Input, Label } from "@/components/ui/input";
import { CONTACT_LABEL, STATE_LABEL, canRecordProgress, formatWhen } from "@/lib/engagementStatus";
import { isTestable } from "@/lib/engagementPauseRules";
import { speedText } from "@/lib/speedLimit";
import type { TesterEngagement, TesterView } from "@/lib/testerView";
import { useSessionToken } from "@/lib/useSessionToken";

export default function TestingPage() {
  const token = useSessionToken();
  const [list, setList] = useState<TesterEngagement[] | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const [problem, setProblem] = useState<{ text: string; twoStep: boolean } | null>(null);
  const [stopped, setStopped] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!token) return;
    try {
      setList((await apiFetch<{ engagements: TesterEngagement[] }>("/api/testing", token)).engagements);
      setProblem(null);
    } catch (e) {
      setProblem({ text: (e as Error).message, twoStep: e instanceof ApiError && e.status === 401 });
    }
  }, [token]);
  useEffect(() => {
    void load();
  }, [load]);

  return (
    <>
      <h1 className="text-2xl font-bold">Testing</h1>
      {problem && (
        <Alert variant="danger">
          {problem.text}
          {problem.twoStep && (
            <>
              {" "}
              <Link href="/login/mfa-challenge" className="underline">
                Enter your code
              </Link>
              , or{" "}
              <Link href="/account/security" className="underline">
                set it up
              </Link>{" "}
              first.
            </>
          )}
        </Alert>
      )}
      {stopped && <Alert variant="success">{stopped}</Alert>}
      {list?.length === 0 && <EmptyState as="h2" title="No engagements to test" description="You'll see an engagement here once you've been assigned to it. Access ends on the date you were given, or when the engagement ends." />}
      {list && list.length > 0 && (
        <ul className="space-y-2">
          {list.map((e) => (
            <li key={e.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-md border border-cyberborder p-3 text-sm">
              <span className="font-mono text-xs">{e.reference}</span>
              <span className="font-medium">{e.customer_name}</span>
              <span>{STATE_LABEL[e.state].title}</span>
              <span className="text-cybermuted">Your access ends {formatWhen(e.yourAccessEnds)}</span>
              <Button variant="secondary" size="sm" className="ml-auto" aria-label={`Open ${e.reference}`} onClick={() => setOpenId(e.id)}>
                Open
              </Button>
            </li>
          ))}
        </ul>
      )}
      {token && openId && (
        <Work
          key={openId}
          id={openId}
          token={token}
          onStopped={(reference) => {
            setOpenId(null);
            setStopped(`${reference} has been stopped, and we have been told. Stop anything you are still running by hand.`);
            void load();
          }}
        />
      )}
    </>
  );
}

function Work({ id, token, onStopped }: { id: string; token: string; onStopped: (reference: string) => void }) {
  const [view, setView] = useState<TesterView | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const [notice, setNotice] = useState<string | null>(null);
  const [changes, setChanges] = useState(0);

  useEffect(() => {
    let current = true;
    apiFetch<TesterView>(`/api/testing/${id}`, token)
      .then((v) => current && setView(v))
      .catch((e: Error) => current && setProblem(e.message));
    return () => {
      current = false;
    };
  }, [id, token, changes]);

  if (!view) return problem ? <Alert variant="danger">{problem}</Alert> : null;
  const { engagement: e, scope, contacts, testingWindows, pauses, notNow } = view;
  const hosts = scope.filter((h) => h.included).map((h) => h.host);
  const out = scope.filter((h) => !h.included).map((h) => (h.takenOutAt ? `${h.host} (taken out ${formatWhen(h.takenOutAt)})` : h.host));
  // What was found on one before it was taken out can still be written up.
  const wasTested = scope.filter((h) => h.included || h.takenOutAt).map((h) => h.host);
  return (
    <Card className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold">
          {e.reference}
          {e.customer_name ? `, ${e.customer_name}` : ""}
        </h2>
        <p className="text-sm text-cybermuted">{STATE_LABEL[e.state].title}</p>
      </div>
      {notNow && <Alert variant="warning">Don&apos;t test anything now. {notNow}.</Alert>}

      <dl className="space-y-3 text-sm">
        <Fact label="What you may test">{hosts.length ? <span className="break-all font-mono text-xs">{hosts.join(", ")}</span> : "Nothing yet"}</Fact>
        {out.length > 0 && (
          <Fact label="Never test">
            <span className="break-all font-mono text-xs">{out.join(", ")}</span>
          </Fact>
        )}
        <Fact label="Between">
          {formatWhen(e.window_start)} and {formatWhen(e.window_end)}
        </Fact>
        {testingWindows.length > 0 && (
          <Fact label="Only at these times">
            <ul>
              {testingWindows.map((w) => (
                <li key={w.starts_at}>
                  {formatWhen(w.starts_at)} to {formatWhen(w.ends_at)}
                </li>
              ))}
            </ul>
          </Fact>
        )}
        {e.max_requests_per_second != null && <Fact label="Speed limit">Send {speedText(e.max_requests_per_second)}, by hand as well as with tools.</Fact>}
        {contacts.map((c, i) => (
          <Fact key={i} label={CONTACT_LABEL[c.kind]}>
            {[c.name, c.role, c.phone, c.email].filter(Boolean).join(", ")}
          </Fact>
        ))}
      </dl>

      {isTestable(e.state) && (
        <section className="space-y-3 border-t border-cyberborder pt-4">
          <CardTitle as="h3">If it needs to wait</CardTitle>
          {notice && <Alert variant="success">{notice} Stop anything you are running by hand.</Alert>}
          <PauseTesting engagementId={id} accessToken={token} pauses={pauses} as="tester" onDone={(message) => { setNotice(message); setChanges((n) => n + 1); }} />
        </section>
      )}
      <Stop id={id} token={token} onStopped={() => onStopped(e.reference)} />
      <TesterSecretsPanel engagementId={id} hosts={wasTested} token={token} />
      <EngagementProgressPanel engagementId={id} state={e.state} hosts={wasTested} token={token} tester />
      <section className="space-y-3 border-t border-cyberborder pt-4">
        <CardTitle as="h3">What you added to their systems</CardTitle>
        <p className="text-sm text-cybermuted">Record every test account, file or order you leave on a system as you make it, and mark it when you remove it. The customer sees this list.</p>
        <Leftovers engagementId={id} accessToken={token} as="tester" canAdd={canRecordProgress(e.state)} hosts={wasTested} />
      </section>
    </Card>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="sm:flex">
      <dt className="w-44 shrink-0 text-cybermuted">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

function Stop({ id, token, onStopped }: { id: string; token: string; onStopped: () => void }) {
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const stop = async () => {
    setBusy(true);
    setProblem(null);
    try {
      await apiFetch(`/api/engagements/${id}/abort`, token, { method: "POST", body: JSON.stringify(reason.trim() ? { reason: reason.trim() } : {}) });
      onStopped();
    } catch (e) {
      setProblem(`It wasn't stopped: ${(e as Error).message} Call the emergency contact.`);
      setBusy(false);
    }
  };
  return (
    <section className="space-y-3 border-t border-cyberborder pt-4">
      <CardTitle as="h3">If something goes wrong</CardTitle>
      {problem && <Alert variant="danger">{problem}</Alert>}
      {!asking ? (
        <Button variant="danger" onClick={() => setAsking(true)}>
          Stop testing
        </Button>
      ) : (
        <div className="space-y-3 rounded-lg border border-danger/30 bg-danger/10 p-4">
          <p className="text-sm">This ends the whole engagement for everyone, tells the customer and us, and erases its passwords. It can&apos;t be undone, and your access ends too.</p>
          <div className="max-w-md space-y-1">
            <Label htmlFor="stop-reason">What happened (the customer sees this)</Label>
            <Input id="stop-reason" value={reason} maxLength={500} onChange={(ev) => setReason(ev.target.value)} />
          </div>
          <div className="flex gap-2">
            <Button variant="danger" disabled={busy} onClick={() => void stop()}>
              Yes, stop testing
            </Button>
            <Button variant="ghost" onClick={() => setAsking(false)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </section>
  );
}
