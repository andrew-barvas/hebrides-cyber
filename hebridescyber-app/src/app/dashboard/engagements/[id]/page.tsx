"use client";

// /dashboard/engagements/<id> — one authorised testing engagement, for the
// customer: what is in scope, when testing may run, who signed what, each
// system's authorisation, and a stop button that is always there until the
// engagement is closed. The stop calls POST /api/engagements/{id}/abort, which
// withdraws every authorisation for the engagement in one transaction; the
// worker gate then refuses any new test, and the watchdog
// (src/lib/offensiveWatchdog.ts) stops one already running within one interval.
// Routine passive scans carry on: STOP_EFFECT says so wherever we describe a stop.
import { useCallback, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { useAppSession } from "@/components/app-shell/AppShell";
import { AddToCalendar } from "@/components/engagements/AddToCalendar";
import { FixDates } from "@/components/engagements/FixDates";
import { Leftovers } from "@/components/engagements/Leftovers";
import { MessageThread } from "@/components/engagements/MessageThread";
import { ReadinessList } from "@/components/engagements/ReadinessList";
import { RiskDecisions } from "@/components/engagements/RiskDecisions";
import { WhoTests } from "@/components/engagements/WhoTests";
import { PageHeader } from "@/components/ui/page-header";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";
import { CONTACT_LABEL, STATE_LABEL, STOP_EFFECT, authorisationEndsBeforeWindow, authorisationExpiryFor, canAuthorise, canRecordProgress, canStop, canTakeOut, formatWhen, testingAllowedNow } from "@/lib/engagementStatus";
import { readinessOpen } from "@/lib/engagementReadiness";
import type { EngagementView } from "@/lib/engagements";
import EngagementProgressSection from "./EngagementProgressSection";
import EngagementComparisonSection from "./EngagementComparisonSection";
import { PauseTesting } from "@/components/engagements/PauseTesting";
import { isTestable, pausesOn } from "@/lib/engagementPauseRules";
import { ScopeRequests } from "@/components/engagements/ScopeRequests";
import { SpeedLimit } from "@/components/engagements/SpeedLimit";
import { TestTickets } from "@/components/engagements/TestTickets";
import { TakeSystemOut } from "@/components/engagements/TakeSystemOut";
import EngagementFollowUpSection from "./EngagementFollowUpSection";
import EngagementHandlingSection from "./EngagementHandlingSection";
import EngagementReportSection from "./EngagementReportSection";
import ChainMapSection from "./ChainMapSection";

export default function EngagementStatusPage() {
  const { accessToken } = useAppSession();
  const params = useParams<{ id: string }>();
  const [data, setData] = useState<EngagementView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmingStop, setConfirmingStop] = useState(false);
  const [stopReason, setStopReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [authorising, setAuthorising] = useState<string | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [reportPublished, setReportPublished] = useState(false);

  const load = useCallback(async () => {
    if (!accessToken || !params?.id) return;
    const r = await fetch(`/api/engagements/${params.id}`, { headers: { Authorization: `Bearer ${accessToken}` } });
    if (r.ok) setData((await r.json()) as EngagementView);
    else setError(r.status === 404 ? "Engagement not found." : "Couldn't load this engagement. Refresh to try again.");
  }, [accessToken, params]);

  useEffect(() => {
    void load();
  }, [load]);

  async function stop() {
    if (!accessToken || !data) return;
    setBusy(true);
    setError(null);
    // A dropped connection has to leave the button ready to press again.
    const r = await fetch(`/api/engagements/${data.engagement.id}/abort`, {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify(stopReason.trim() ? { reason: stopReason.trim() } : {}),
    }).catch(() => null);
    setBusy(false);
    if (r?.ok) {
      const body = (await r.json()) as { authorisationsRevoked: number };
      setConfirmingStop(false);
      setNotice(`Testing is stopped. ${body.authorisationsRevoked} authorisation${body.authorisationsRevoked === 1 ? " was" : "s were"} withdrawn. ${STOP_EFFECT}`);
      await load();
    } else {
      setError("The stop didn't go through. Try again, and if it still fails, email admin@hebridescyber.co.uk with this engagement's reference.");
    }
  }

  async function authorise(host: string, targetUrl: string, wording: string) {
    if (!accessToken || !data) return;
    setBusy(true);
    setError(null);
    // A dropped connection mustn't leave the page busy: the stop button would stay disabled.
    const r = await fetch("/api/account/offensive-authorization", {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ targetUrl, acknowledge: true, engagementId: data.engagement.id, scope: wording, expiresAt: authorisationExpiryFor(data.engagement.expires_at, new Date()) }),
    }).catch(() => null);
    setBusy(false);
    setAuthorising(null);
    setAcknowledged(false);
    if (r?.ok) {
      setNotice(`${host} is authorised for this engagement.`);
      await load();
    } else {
      const body = ((await r?.json().catch(() => null)) ?? {}) as { error?: string };
      setError(body.error ?? "Couldn't record the authorisation. Please try again.");
    }
  }

  if (error && !data) {
    return (
      <p role="alert" className="text-sm text-danger">
        {error}
      </p>
    );
  }
  if (!data) return <p className="text-sm text-cybermuted">Loading…</p>;

  const { engagement, scope, contacts, testingWindows } = data;
  const label = STATE_LABEL[engagement.state];
  const now = testingAllowedNow(engagement, testingWindows, new Date());
  const included = scope.filter((s) => s.included);
  const tooEarlyToAuthorise = canAuthorise(engagement.state) && authorisationEndsBeforeWindow(engagement, new Date());
  const excluded = scope.filter((s) => !s.included && !s.takenOut);
  const takenOut = scope.filter((s) => s.takenOut);

  return (
    <>
      <PageHeader title={`Engagement ${engagement.reference}`} description={engagement.customer_name ?? undefined} />

      {notice && (
        <Alert variant="success" className="mb-4">
          {notice}
        </Alert>
      )}
      {error && (
        <Alert variant="danger" role="alert" className="mb-4">
          {error}
        </Alert>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Status</CardTitle>
          </CardHeader>
          <p className="text-lg font-semibold">{label.title}</p>
          <CardDescription>{label.detail}</CardDescription>
          <p className={`mt-3 text-sm ${now.allowed ? "font-semibold text-warning" : "text-cybermuted"}`}>{now.allowed ? "Testing may be running now." : `Not testing now: ${now.why}.`}</p>
          {accessToken && engagement.state !== "aborted" && <AddToCalendar engagementId={engagement.id} accessToken={accessToken} />}
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>{isTestable(engagement.state) ? "Pause or stop testing" : "Stop testing"}</CardTitle>
          </CardHeader>
          <CardDescription>
            {canStop(engagement.state)
              ? `If anything looks wrong, stop the engagement. Every authorisation for it is withdrawn at once. ${STOP_EFFECT} Testing again needs a new engagement.`
              : engagement.state === "closed"
                ? "This engagement can no longer run any test, except a retest you ask for. You can cancel one of those at any time before it is done."
                : "This engagement can no longer run any test."}
          </CardDescription>
          {accessToken && isTestable(engagement.state) && (
            <div className="mt-4 border-b border-cyberborder pb-4">
              <p className="mb-3 text-sm text-cybermuted">Need it to wait for a while instead? Pause it, and restart it when you&apos;re ready.</p>
              <PauseTesting
                engagementId={engagement.id}
                accessToken={accessToken}
                pauses={pausesOn(engagement)}
                as="customer"
                onDone={async (message) => {
                  setNotice(message);
                  await load();
                }}
              />
            </div>
          )}
          {canStop(engagement.state) && (
            <div className="mt-4 space-y-3">
              {!confirmingStop ? (
                <Button variant="danger" size="lg" onClick={() => setConfirmingStop(true)}>
                  Stop testing now
                </Button>
              ) : (
                <>
                  <label className="block text-sm" htmlFor="stop-reason">
                    Reason (optional)
                  </label>
                  <Textarea id="stop-reason" maxLength={500} value={stopReason} onChange={(e) => setStopReason(e.target.value)} placeholder="For example: the site is slow" />
                  <div className="flex flex-wrap gap-2">
                    <Button variant="danger" disabled={busy} onClick={stop}>
                      {busy ? "Stopping…" : "Yes, stop testing"}
                    </Button>
                    <Button variant="ghost" disabled={busy} onClick={() => setConfirmingStop(false)}>
                      Cancel
                    </Button>
                  </div>
                </>
              )}
            </div>
          )}
        </Card>
      </div>

      {accessToken && readinessOpen(engagement.state) && (
        <Card className="mt-6">
          <CardHeader>
            <div>
              <CardTitle as="h2">Getting ready</CardTitle>
              <CardDescription>What to sort out before testing starts. It&apos;s advice: it doesn&apos;t authorise a test, or hold one up.</CardDescription>
            </div>
          </CardHeader>
          <ReadinessList engagementId={engagement.id} accessToken={accessToken} />
        </Card>
      )}

      {accessToken && <EngagementReportSection engagementId={engagement.id} accessToken={accessToken} onLoaded={setReportPublished} />}
      {accessToken && reportPublished && <EngagementComparisonSection engagementId={engagement.id} accessToken={accessToken} />}
      {accessToken && <EngagementProgressSection engagementId={engagement.id} accessToken={accessToken} hideFindings={reportPublished} />}
      {accessToken && reportPublished && <EngagementFollowUpSection key={engagement.state} engagementId={engagement.id} accessToken={accessToken} />}
      {accessToken && (
        <Card className="mt-6">
          <CardHeader>
            <div>
              <CardTitle as="h2">Fix dates</CardTitle>
              <CardDescription>Agree with us when each finding will be fixed. Choose one or more to suggest a date. Once agreed, it&apos;s on your work list too.</CardDescription>
            </div>
          </CardHeader>
          <FixDates key={String(reportPublished)} engagementId={engagement.id} accessToken={accessToken} />
        </Card>
      )}
      {accessToken && (
        <Card className="mt-6">
          <CardHeader>
            <div>
              <CardTitle as="h2">Tickets</CardTitle>
              <CardDescription>Send each confirmed finding to your developers&apos; own tracker, and follow it until a retest.</CardDescription>
            </div>
          </CardHeader>
          <TestTickets key={String(reportPublished)} engagementId={engagement.id} accessToken={accessToken} />
        </Card>
      )}
      {accessToken && (
        <Card className="mt-6">
          <CardHeader>
            <div>
              <CardTitle as="h2">Accepted risks</CardTitle>
              <CardDescription>If you can&apos;t fix something yet, record who decided to live with it, why, and when you&apos;ll look again. It leaves your work list until then. The problem is still there.</CardDescription>
            </div>
          </CardHeader>
          <RiskDecisions key={String(reportPublished)} engagementId={engagement.id} accessToken={accessToken} />
        </Card>
      )}
      {accessToken && (canRecordProgress(engagement.state) || engagement.state === "closed") && (
        <Card className="mt-6">
          <CardHeader>
            <div>
              <CardTitle as="h2">Added to your systems</CardTitle>
              <CardDescription>Anything our test recorded adding, such as a test account, and whether it has been removed. If we can&apos;t remove something ourselves, we ask you to.</CardDescription>
            </div>
          </CardHeader>
          <Leftovers key={`${engagement.state}-${reportPublished}`} engagementId={engagement.id} accessToken={accessToken} as="customer" />
        </Card>
      )}
      {accessToken && (
        <Card className="mt-6">
          <CardHeader>
            <div>
              <CardTitle as="h2">Messages and alerts</CardTitle>
              <CardDescription>Talk to the people testing your systems. We email you when testing starts, pauses or stops, when we confirm a critical finding, and when your report is ready. If something looks wrong now, use the stop button.</CardDescription>
            </div>
          </CardHeader>
          <MessageThread key={`${engagement.state}-${reportPublished}`} engagementId={engagement.id} accessToken={accessToken} />
        </Card>
      )}
      {accessToken && (
        <Card className="mt-6">
          <CardHeader>
            <CardTitle as="h2">Who is testing</CardTitle>
          </CardHeader>
          <WhoTests engagementId={engagement.id} accessToken={accessToken} />
        </Card>
      )}
      {accessToken && <EngagementHandlingSection key={engagement.state} engagementId={engagement.id} accessToken={accessToken} />}

      <section className="mt-6 space-y-2">
        <h2 className="text-lg font-semibold">When testing may run</h2>
        <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[max-content_1fr]">
          <dt className="text-cybermuted">Window</dt>
          <dd>
            {formatWhen(engagement.window_start)} to {formatWhen(engagement.window_end)}
          </dd>
          <dt className="text-cybermuted">Authorisation ends</dt>
          <dd>{formatWhen(engagement.expires_at)}</dd>
        </dl>
        {testingWindows.length > 0 ? (
          <ul className="list-disc pl-5 text-sm">
            {testingWindows.map((w) => (
              <li key={w.id}>
                {formatWhen(w.starts_at)} to {formatWhen(w.ends_at)}
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-sm text-cybermuted">Testing may run at any time inside the window.</p>
        )}
      </section>

      {accessToken && (
        <section className="mt-6 space-y-2">
          <h2 className="text-lg font-semibold">How fast testing may go</h2>
          <SpeedLimit
            engagementId={engagement.id}
            state={engagement.state}
            perSecond={engagement.max_requests_per_second ?? null}
            accessToken={accessToken}
            onDone={async (message) => {
              setNotice(message);
              await load();
            }}
          />
        </section>
      )}

      <section className="mt-6 space-y-2">
        <h2 className="text-lg font-semibold">In scope</h2>
        <p className="text-sm text-cybermuted">Only these systems are tested. Anything not listed is left out of the test. Routine scans of your sites are separate.</p>
        {tooEarlyToAuthorise && (
          <Alert variant="warning">An authorisation lasts at most 30 days, and one signed today would end before the testing window does. Sign within 30 days of the window&apos;s end.</Alert>
        )}
        {included.length === 0 && <p className="text-sm text-cybermuted">No systems are in scope yet.</p>}
        <ul className="divide-y divide-cyberborder">
          {included.map((s) => (
            <li key={s.host} className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm">
              <span className="font-mono">{s.host}</span>
              {s.authorization && !s.authorization.coversTerms && canAuthorise(engagement.state) && (
                <p className="w-full text-xs text-warning">The terms have changed since you authorised this: testing may now run at other times, or a system that was left out no longer is. Read the new terms and authorise it again.</p>
              )}
              {s.authorization && (s.authorization.coversTerms || !canAuthorise(engagement.state)) ? (
                <span className="text-neon">Authorised until {formatWhen(s.authorization.expires_at)}</span>
              ) : canAuthorise(engagement.state) ? (
                s.targetUrls.length === 0 ? (
                  <span className="text-cybermuted">Add {s.host} as a monitored site first, then authorise it here.</span>
                ) : !s.consentWording ? (
                  <span className="text-cybermuted">You can authorise this once the testing window is set.</span>
                ) : authorising === s.host ? (
                  <span className="flex flex-col items-end gap-2">
                    <label className="flex max-w-md items-start gap-2 text-xs">
                      <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                      <span className="min-w-0 break-words">{s.consentWording}</span>
                    </label>
                    <span className="flex gap-2">
                      <Button size="sm" disabled={!acknowledged || busy} onClick={() => authorise(s.host, s.targetUrls[0], s.consentWording ?? "")}>
                        Authorise
                      </Button>
                      <Button size="sm" variant="ghost" onClick={() => setAuthorising(null)}>
                        Cancel
                      </Button>
                    </span>
                  </span>
                ) : (
                  <Button size="sm" variant="secondary" onClick={() => setAuthorising(s.host)}>
                    Authorise testing
                  </Button>
                )
              ) : (
                <span className="text-cybermuted">Not authorised</span>
              )}
              {accessToken && canTakeOut(engagement.state) && (
                <TakeSystemOut
                  engagementId={engagement.id}
                  host={s.host}
                  accessToken={accessToken}
                  onDone={async (message) => {
                    setNotice(message);
                    await load();
                  }}
                />
              )}
            </li>
          ))}
        </ul>
        {takenOut.length > 0 && (
          <>
            <h3 className="pt-2 font-semibold">Taken out part-way</h3>
            <p className="text-sm text-cybermuted">Tested only until the time shown. Anything found before then stays in your report.</p>
            <ul className="space-y-1 text-sm">
              {takenOut.map((s) => (
                <li key={s.host}>
                  <span className="break-all font-mono">{s.host}</span>, {formatWhen(s.takenOut!.at)}
                  {s.takenOut!.reason ? `: ${s.takenOut!.reason}` : ""}
                </li>
              ))}
            </ul>
          </>
        )}
        {excluded.length > 0 && (
          <>
            <h3 className="pt-2 font-semibold">Explicitly out of scope</h3>
            <ul className="list-disc pl-5 font-mono text-sm">
              {excluded.map((s) => (
                <li key={s.host}>{s.host}</li>
              ))}
            </ul>
          </>
        )}
        {accessToken && !canAuthorise(engagement.state) && (
          <ScopeRequests
            key={`${engagement.state} ${included.map((s) => s.host).join()}`}
            engagementId={engagement.id}
            accessToken={accessToken}
            onAdded={async (message) => {
              setNotice(message);
              await load();
            }}
          />
        )}
      </section>

      {accessToken && <ChainMapSection engagementId={engagement.id} accessToken={accessToken} state={engagement.state} />}

      <section className="mt-6 space-y-2">
        <h2 className="text-lg font-semibold">Signed documents</h2>
        <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-[max-content_1fr]">
          <dt className="text-cybermuted">Engagement contract</dt>
          <dd>
            {engagement.contract_signed_at
              ? `Signed ${formatWhen(engagement.contract_signed_at)} by ${engagement.contract_signed_by_name ?? "unknown"} (${engagement.contract_signed_by_role ?? "role not recorded"})${engagement.contract_document_ref ? `, ${engagement.contract_document_ref}` : ""}`
              : "Not signed yet"}
          </dd>
          <dt className="text-cybermuted">Rules of engagement</dt>
          <dd>
            {engagement.roe_signed_at
              ? `Signed ${formatWhen(engagement.roe_signed_at)} by ${engagement.roe_signed_by_name ?? "unknown"} (${engagement.roe_signed_by_role ?? "role not recorded"}), ${engagement.roe_document_ref ?? ""}`
              : "Not signed yet"}
          </dd>
        </dl>
      </section>

      <section className="mt-6 space-y-2">
        <h2 className="text-lg font-semibold">Contacts</h2>
        {contacts.length === 0 ? (
          <p className="text-sm text-cybermuted">No contacts recorded yet.</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {contacts.map((c) => (
              <li key={c.id}>
                <span className="text-cybermuted">{CONTACT_LABEL[c.kind] ?? c.kind}:</span> {c.name}
                {c.role ? `, ${c.role}` : ""}
                {c.email ? ` · ${c.email}` : ""}
                {c.phone ? ` · ${c.phone}` : ""}
              </li>
            ))}
          </ul>
        )}
      </section>

      {engagement.state === "aborted" && engagement.aborted_at && (
        <p className="mt-6 text-sm text-cybermuted">
          Stopped {formatWhen(engagement.aborted_at)}
          {engagement.abort_reason ? `: ${engagement.abort_reason}` : "."}
        </p>
      )}
    </>
  );
}
