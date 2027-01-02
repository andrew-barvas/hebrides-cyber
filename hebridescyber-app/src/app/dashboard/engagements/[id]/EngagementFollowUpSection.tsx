"use client";

// After the report: ask for fixed findings to be tested again, and get a letter
// to show an insurer or a client (/api/engagements/<id>/retests and /letters,
// migration 112). Shown once the report is published.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { downloadFile } from "@/lib/downloadFile";
import type { Letter } from "@/lib/engagementLetters";
import { RETEST_LABEL } from "@/lib/engagementReportRules";
import { RETEST_REQUEST_LABEL, retestPermission, type RetestTerms } from "@/lib/engagementRetestRules";
import type { Retest } from "@/lib/engagementRetests";

type Choice = { id: string; host: string; severity: string; title: string; marked_fixed?: boolean; returned?: boolean };
type Retests = { terms: RetestTerms; retests: Retest[]; items: Choice[]; work_read?: boolean; until: string };
type Letters = { enabled: boolean; problem: string | null; letters: Array<Letter & { url: string }> };
/** Sends one action; null when it went through, or why it didn't. */
type Send = (path: "retests" | "letters", body: object) => Promise<string | null>;

const day = (iso: string) => iso.slice(0, 10);

export default function EngagementFollowUpSection({ engagementId, accessToken }: { engagementId: string; accessToken: string }) {
  const [retests, setRetests] = useState<Retests | null>(null);
  const [letters, setLetters] = useState<Letters | null>(null);
  const [failed, setFailed] = useState(false);

  const load = useCallback(async () => {
    const get = async <T,>(path: string): Promise<T | null> => {
      const r = await fetch(`/api/engagements/${engagementId}/${path}`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
      return r?.ok ? ((await r.json()) as T) : null;
    };
    const [a, b] = await Promise.all([get<Retests>("retests"), get<Letters>("letters")]);
    setRetests(a);
    setLetters(b);
    setFailed(!a || !b);
  }, [engagementId, accessToken]);

  useEffect(() => {
    void load();
  }, [load]);

  const send: Send = async (path, body) => {
    const r = await fetch(`/api/engagements/${engagementId}/${path}`, { method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
    if (!r?.ok) return ((await r?.json().catch(() => null)) as { error?: string } | null)?.error ?? "That didn't go through. Try again.";
    await load();
    return null;
  };

  return (
    <>
      {failed && <p className="mt-6 text-sm text-cybermuted">Retests or letters couldn&apos;t be loaded. Refresh to try again.</p>}
      {retests && (retests.retests.length > 0 || retests.items.length > 0) && <RetestCard data={retests} send={send} />}
      {letters && (letters.enabled || letters.letters.length > 0) && <LetterCard engagementId={engagementId} accessToken={accessToken} data={letters} send={send} />}
    </>
  );
}

function RetestCard({ data, send }: { data: Retests; send: Send }) {
  const { terms, retests, items } = data;
  const [asking, setAsking] = useState(false);
  const [chosen, setChosen] = useState<string[]>([]);
  const [name, setName] = useState("");
  const [role, setRole] = useState("");
  const [note, setNote] = useState("");
  const [agree, setAgree] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The work list links here, and this card only appears once it has loaded.
  useEffect(() => {
    if (window.location.hash === "#retests") document.getElementById("retests")?.scrollIntoView({ block: "start" });
  }, []);
  const marked = items.filter((i) => i.marked_fixed).map((i) => i.id);
  const others = items.length - marked.length;
  const hosts = [...new Set(items.filter((i) => chosen.includes(i.id)).map((i) => i.host))].sort();
  // Any change to what is being agreed to needs agreeing to again.
  const choose = (id: string, on: boolean) => {
    setChosen(on ? [...chosen, id] : chosen.filter((c) => c !== id));
    setAgree(false);
  };

  async function run(body: object) {
    setBusy(true);
    const problem = await send("retests", body);
    setBusy(false);
    setError(problem);
    if (!problem) {
      setAsking(false);
      setChosen([]);
      setAgree(false);
      setNote("");
    }
  }

  return (
    <Card id="retests" className="mt-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">Retests</CardTitle>
          <CardDescription>
            Fixed something? We&apos;ll test it again and update your report. {terms.left} of {terms.included} left
            {terms.askBefore ? `, to ask for by ${day(terms.askBefore)}` : ""}.
          </CardDescription>
        </div>
      </CardHeader>
      {error && (
        <Alert variant="danger" role="alert" className="mb-3">
          {error}
        </Alert>
      )}

      {retests.length > 0 && (
        <ul className="space-y-3">
          {retests.map((r) => (
            <li key={r.id} className="rounded-md border border-cyberborder p-3 text-sm">
              <p className="font-medium">
                {RETEST_REQUEST_LABEL[r.status]} <span className="font-normal text-cybermuted">· asked for {day(r.requested_at)}{r.status === "done" && r.tested_at ? ` · tested ${day(r.tested_at)}` : ""}</span>
              </p>
              <ul className="mt-1 space-y-1">
                {r.items.map((i) => (
                  <li key={i.item_id} className="break-words">
                    {i.title} <span className="text-cybermuted">({i.host})</span>
                    {r.status === "done" && i.result && (
                      <>
                        : <span className={i.result === "fixed" ? "text-neon" : "text-warning"}>{RETEST_LABEL[i.result]}</span>
                        {i.note && <span className="block whitespace-pre-line text-xs text-cybermuted">{i.note}</span>}
                      </>
                    )}
                  </li>
                ))}
              </ul>
              {(r.status === "done" || r.status === "declined") && r.answer && <p className="mt-2 whitespace-pre-line text-xs">{r.answer}</p>}
              {r.status === "requested" && (
                <div className="mt-2 space-y-2">
                  <p>{r.planned_for ? `We plan to test on ${day(r.planned_for)}.` : "We'll set a date and tell you."}</p>
                  <p className="text-xs text-cybermuted">
                    {r.authorised_by_name} ({r.authorised_by_role}) gave permission until {day(r.authorised_until)}.
                  </p>
                  <Button variant="secondary" disabled={busy} onClick={() => void run({ action: "cancel", retestId: r.id })}>
                    Cancel this retest
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}

      {terms.problem ? (
        <p className="mt-3 text-sm text-cybermuted">{terms.problem}</p>
      ) : items.length === 0 ? (
        <p className="mt-3 text-sm text-cybermuted">Every finding that can be tested again has been shown to be fixed.</p>
      ) : !asking ? (
        <>
          {marked.length > 0 && (
            <p className="mt-3 text-sm">
              {marked.length === 1 ? "1 finding is marked as fixed on your work list, and nobody has checked it yet." : `${marked.length} findings are marked as fixed on your work list, and nobody has checked them yet.`}
              {others > 0 && ` ${others} more ${others === 1 ? "isn't" : "aren't"} marked as fixed. Each request uses one retest, so you may want to fix ${others === 1 ? "it" : "them"} first.`}
            </p>
          )}
          <Button
            className="mt-3"
            onClick={() => {
              // A start only: they can change it, and still have to agree to it.
              setChosen(marked);
              setAgree(false);
              setAsking(true);
            }}
          >
            Ask for a retest
          </Button>
        </>
      ) : (
        <form
          className="mt-3 space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            void run({ action: "request", itemIds: chosen, name, role, note, agree });
          }}
        >
          <fieldset className="space-y-1">
            <legend className="text-sm font-medium">Which findings have you fixed?</legend>
            {marked.length > 0 && <p className="text-xs text-cybermuted">We&apos;ve ticked the ones marked as fixed on your work list.</p>}
            {data.work_read === false && <p className="text-xs text-warning">We couldn&apos;t read your work list, so none are ticked for you, and one that has come back since a retest may be missing. Reload to try again.</p>}
            {items.map((i) => (
              <label key={i.id} className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-1" checked={chosen.includes(i.id)} onChange={(e) => choose(i.id, e.target.checked)} />
                <span className="min-w-0 break-words">
                  {i.title} <span className="text-cybermuted">({i.severity}, {i.host})</span>
                  {i.returned && <span className="block text-xs text-warning">A retest showed this was fixed, and a scan has seen it since.</span>}
                </span>
              </label>
            ))}
          </fieldset>
          <div className="space-y-1">
            <Label htmlFor="retest-note">What did you change? (optional)</Label>
            <Textarea id="retest-note" rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="retest-name">Your full name</Label>
              <Input id="retest-name" maxLength={200} autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="retest-role">Your role</Label>
              <Input id="retest-role" maxLength={200} value={role} onChange={(e) => setRole(e.target.value)} />
            </div>
          </div>
          {chosen.length > 0 && (
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-1" checked={agree} onChange={(e) => setAgree(e.target.checked)} />
              <span className="min-w-0 break-words">{retestPermission(hosts, new Date(data.until))}</span>
            </label>
          )}
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy || !agree || !name.trim() || !role.trim()}>
              Give permission and ask
            </Button>
            <Button type="button" variant="ghost" disabled={busy} onClick={() => setAsking(false)}>
              Not now
            </Button>
          </div>
        </form>
      )}
    </Card>
  );
}

function LetterCard({ engagementId, accessToken, data, send }: { engagementId: string; accessToken: string; data: Letters; send: Send }) {
  const [showSystems, setShowSystems] = useState(true);
  const [showFindings, setShowFindings] = useState(true);
  const [withdrawing, setWithdrawing] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(body: object) {
    setBusy(true);
    const problem = await send("letters", body);
    setBusy(false);
    setError(problem);
    if (!problem) setWithdrawing(null);
  }
  async function download(l: Letter) {
    setBusy(true);
    const ok = await downloadFile(`/api/engagements/${engagementId}/letters?pdf=${l.id}`, accessToken, "security-testing-letter.pdf");
    setBusy(false);
    setError(ok ? null : "The PDF couldn't be produced. Try again in a minute.");
  }

  return (
    <Card className="mt-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">Testing letter</CardTitle>
          <CardDescription>One page to show an insurer or a client that this test took place, with a link they can use to check it. It isn&apos;t a certificate, and it doesn&apos;t say your systems are secure.</CardDescription>
        </div>
      </CardHeader>
      {error && (
        <Alert variant="danger" role="alert" className="mb-3">
          {error}
        </Alert>
      )}
      {data.letters.length > 0 && (
        <ul className="mb-4 space-y-3">
          {data.letters.map((l) => (
            <li key={l.id} className="rounded-md border border-cyberborder p-3 text-sm">
              <p>
                Issued {day(l.issued_at)} <span className="font-mono text-xs text-cybermuted">{l.code}</span>
              </p>
              {l.withdrawn_at ? (
                <p className="text-warning">Withdrawn {day(l.withdrawn_at)}</p>
              ) : (
                <>
                  <a className="break-all text-xs text-neon underline" href={l.url}>
                    {l.url}
                  </a>
                  <div className="mt-2 flex flex-wrap gap-2">
                    <Button variant="secondary" disabled={busy} onClick={() => void download(l)}>
                      Download PDF
                    </Button>
                    {withdrawing === l.id ? (
                      <>
                        <Button variant="danger" disabled={busy} onClick={() => void run({ action: "withdraw", letterId: l.id })}>
                          Yes, withdraw it for good
                        </Button>
                        <Button variant="ghost" disabled={busy} onClick={() => setWithdrawing(null)}>
                          Keep it
                        </Button>
                      </>
                    ) : (
                      <Button variant="ghost" disabled={busy} onClick={() => setWithdrawing(l.id)}>
                        Withdraw
                      </Button>
                    )}
                  </div>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      {!data.enabled ? null : data.problem ? (
        <p className="text-sm text-cybermuted">{data.problem}</p>
      ) : (
        <div className="space-y-2">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={showSystems} onChange={(e) => setShowSystems(e.target.checked)} />
            Name the systems that were tested
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={showFindings} onChange={(e) => setShowFindings(e.target.checked)} />
            Say how many problems were found, and how many are fixed
          </label>
          <p className="text-xs text-cybermuted">If you leave something out, the letter says so. Anyone with the link can read what the letter says.</p>
          <Button disabled={busy} onClick={() => void run({ action: "issue", showSystems, showFindings })}>
            Create a letter
          </Button>
        </div>
      )}
    </Card>
  );
}
