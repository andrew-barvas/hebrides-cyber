"use client";

// The Cyber Essentials self-assessment assistant. Three parts stitched into one
// readiness view:
//   (a) the scan-derived evidence — the latest completed scan's findings run
//       through assessCeReadiness (the same pure function the scan report uses);
//   (b) the customer's saved answers to the human-only questions, from
//       /api/account/ce-assessment;
//   (c) combineReadiness() merging the two into a per-control status, rendered
//       alongside the questionnaire the customer edits (autosaved on change).
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { supabase } from "@/lib/supabaseClient";
import { getSession } from "@/lib/auth";
import { CloudServicesCard, RenewalCard } from "@/components/CeScopeCards";
import { Alert } from "@/components/ui/alert";
import { Card, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import { assessCeReadiness } from "@/lib/cyberEssentialsReadiness";
import { cloudNotes } from "@/lib/ceCloudServices";
import type { CeProfile } from "@/lib/ceProfile";
import { deviceLines, type DeviceCeEvidence } from "@/lib/deviceAgent/ceEvidence";
import type { KitWatchEvidence } from "@/lib/kitWatch/patchEvidence";
import type { ThreatFixInput } from "@/lib/threatWatch/fixEvidence";
import {
  CE_QUESTIONS,
  combineReadiness,
  type CeAnswer,
  type CeAnswerValue,
  type CombinedControl,
} from "@/lib/ceSelfAssessment";
import { cn } from "@/lib/utils";
import type { Finding } from "@/lib/scanners";

const ANSWER_OPTIONS: { value: CeAnswerValue; label: string }[] = [
  { value: "yes", label: "Yes" },
  { value: "partial", label: "Partial" },
  { value: "no", label: "No" },
  { value: "na", label: "N/A" },
];

const STATUS_STYLE: Record<CombinedControl["status"], { badge: string; label: string }> = {
  pass: { badge: "bg-emerald-500/20 text-emerald-400 border-emerald-500/30", label: "Pass" },
  partial: { badge: "bg-amber-500/20 text-amber-400 border-amber-500/30", label: "Partial" },
  fail: { badge: "bg-red-500/20 text-red-400 border-red-500/30", label: "Fail" },
  "not-assessed": { badge: "bg-cybertext/10 text-cybermuted border-cyberborder", label: "N/A" },
};

const LINE_TONE = { ok: "text-neon", problem: "text-danger", unknown: "text-cybertext" } as const;

const OVERALL_STYLE = {
  ready: { color: "text-emerald-400", bar: "bg-emerald-500", label: "Ready" },
  partial: { color: "text-amber-400", bar: "bg-amber-500", label: "Partially ready" },
  "not-ready": { color: "text-red-400", bar: "bg-red-500", label: "Not ready" },
} as const;

export default function CeAssessment({ token }: { token: string | null }) {
  const [scanFindings, setScanFindings] = useState<Finding[] | null>(null);
  // Kit Watch's patch evidence (Pro and up): merged into "Security update management".
  const [kitWatch, setKitWatch] = useState<KitWatchEvidence | null>(null);
  // Threat Watch's 14-day fix record (Pro and up), merged into the same control.
  const [threatWatch, setThreatWatch] = useState<ThreatFixInput | null>(null);
  // What the account's devices report (Pro and up), shown beside each answer.
  const [devices, setDevices] = useState<DeviceCeEvidence | "unread" | null>(null);
  // The cloud services and renewal date. Null leaves both out (before migration 208).
  const [profile, setProfile] = useState<CeProfile | "unread" | null>(null);
  const [answers, setAnswers] = useState<Map<string, CeAnswer>>(new Map());
  const [loading, setLoading] = useState(true);
  const [available, setAvailable] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [saveState, setSaveState] = useState<"idle" | "saving" | "saved" | "error">("idle");
  const savedTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  // (a) Latest completed scan's findings → scan-derived readiness. Only this
  // account's own: a team member also sees the team owner's scans, which say
  // nothing about this company. No scan yet just leaves the scan half empty.
  const loadScan = useCallback(async () => {
    const session = await getSession();
    if (!session) throw new Error("Your session has expired. Sign in again.");
    const { data, error } = await supabase
      .from("scans")
      .select("id, created_at, scan_results(results)")
      .eq("status", "completed")
      .eq("owner", session.user.id)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();
    if (error) throw new Error("We couldn't load your latest scan. Reload the page to try again.");
    const results = (data as { scan_results?: { results?: { findings?: Finding[] } }[] } | null)?.scan_results?.[0]?.results;
    if (results?.findings) setScanFindings(results.findings);
  }, []);

  // (c) Kit Watch evidence. Optional: a plan without Kit Watch, or a failed
  // read, just leaves it out of the view rather than failing the page.
  const loadKitWatch = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch("/api/kit-watch", { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) return;
      const body = (await res.json()) as { enabled?: boolean; evidence?: KitWatchEvidence };
      if (body.enabled && body.evidence && body.evidence.itemsTracked > 0) setKitWatch(body.evidence);
    } catch {
      // Not part of the page's own load: ignore.
    }
  }, [token]);
  // (d) Threat Watch fixes. A plan without it (403) or a server with it
  // switched off (404, 503) leaves it out; a failed read says so, because
  // leaving out an open threat would make this control look better than it is.
  const loadThreatWatch = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch("/api/threats/ce-evidence", { headers: { Authorization: `Bearer ${token}` } });
      if (res.ok) setThreatWatch(((await res.json()) as { evidence?: ThreatFixInput | null }).evidence ?? null);
      else if (res.status === 500) setThreatWatch("unread");
    } catch {
      setThreatWatch("unread");
    }
  }, [token]);
  // (e) Device settings. As above: a plan without them leaves them out, and a
  // failed read says so, because it could be hiding a contradiction.
  const loadDevices = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch("/api/account/ce-devices", { headers: { Authorization: `Bearer ${token}` } });
      if (res.ok) setDevices(((await res.json()) as { evidence?: DeviceCeEvidence | null }).evidence ?? null);
      else if (res.status === 500) setDevices("unread");
    } catch {
      setDevices("unread");
    }
  }, [token]);
  // (f) Cloud services and renewal date. A failed read says so: it could be
  // hiding a service that would fail the assessment.
  const loadProfile = useCallback(async () => {
    if (!token) return;
    try {
      const res = await fetch("/api/account/ce-profile", { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) return setProfile("unread");
      const body = (await res.json()) as Partial<CeProfile> & { available?: boolean };
      setProfile(body.available && body.cloudServices ? { cloudServices: body.cloudServices, certificateExpiresOn: body.certificateExpiresOn ?? null } : null);
    } catch {
      setProfile("unread");
    }
  }, [token]);
  const saveProfile = useCallback(
    async (change: Partial<CeProfile>): Promise<string | null> => {
      const failed = "Couldn't save that. Check your connection and try again.";
      try {
        const res = await fetch("/api/account/ce-profile", { method: "PUT", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify(change) });
        if (!res.ok) return failed;
        setProfile((was) => (was && was !== "unread" ? { ...was, ...change } : was));
        return null;
      } catch {
        return failed;
      }
    },
    [token],
  );
  const onProfile = profile === "unread" ? null : profile;
  const onDevices = devices === "unread" ? null : devices;
  const scanReport = useMemo(() => (scanFindings ? assessCeReadiness(scanFindings, { kitWatch, threatWatch }) : null), [scanFindings, kitWatch, threatWatch]);

  // (b) Saved answers from the API.
  const loadAnswers = useCallback(async () => {
    if (!token) return;
    const res = await fetch("/api/account/ce-assessment", { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error("Could not load your saved answers.");
    const body = (await res.json()) as { available: boolean; answers: CeAnswer[] };
    setAvailable(body.available);
    setAnswers(new Map(body.answers.map((a) => [a.questionKey, a])));
  }, [token]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    void loadKitWatch();
    void loadThreatWatch();
    void loadDevices();
    void loadProfile();
    Promise.all([loadScan(), loadAnswers()])
      .catch((err: Error) => {
        if (!cancelled) setLoadError(err.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [loadScan, loadAnswers, loadKitWatch, loadThreatWatch, loadDevices, loadProfile]);

  const combined = useMemo(() => combineReadiness(scanReport, [...answers.values()], onDevices, onProfile?.cloudServices ?? null), [scanReport, answers, onDevices, onProfile]);

  const persist = useCallback(
    async (next: Map<string, CeAnswer>) => {
      if (!token) return;
      setSaveState("saving");
      try {
        const res = await fetch("/api/account/ce-assessment", {
          method: "PUT",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ answers: [...next.values()] }),
        });
        if (!res.ok) throw new Error("save failed");
        setSaveState("saved");
        if (savedTimer.current) clearTimeout(savedTimer.current);
        savedTimer.current = setTimeout(() => setSaveState("idle"), 2000);
      } catch {
        setSaveState("error");
      }
    },
    [token]
  );

  const onAnswer = useCallback(
    (questionKey: string, answer: CeAnswerValue) => {
      setAnswers((prev) => {
        const next = new Map(prev);
        next.set(questionKey, { ...next.get(questionKey), questionKey, answer });
        void persist(next);
        return next;
      });
    },
    [persist]
  );

  if (loading) return <Skeleton className="h-96 w-full rounded-lg" />;
  if (loadError) return <Alert variant="danger">{loadError}</Alert>;
  if (!available) {
    return (
      <EmptyState
        title="Self-assessment not enabled yet"
        description="The server needs database migration 061 applied before answers can be saved. This happens automatically on the next deploy."
      />
    );
  }

  const overall = OVERALL_STYLE[combined.overall_status];

  return (
    <div className="space-y-6">
      {/* Combined readiness summary */}
      <Card>
        <div className="flex items-center justify-between">
          <CardTitle>Combined readiness</CardTitle>
          <div className="flex items-center gap-2">
            <span className="font-mono text-2xl font-bold text-neon">{combined.score}%</span>
            <span className={`font-mono text-xs font-semibold ${overall.color}`}>{overall.label}</span>
          </div>
        </div>
        <div className="mt-3 h-2 overflow-hidden rounded-full bg-cyberborder">
          <div className={`h-full rounded-full transition-all ${overall.bar}`} style={{ width: `${combined.score}%` }} />
        </div>
        <p className="mt-3 text-xs text-cybermuted">{combined.recommendation}</p>
        <p className="mt-2 text-[11px] text-cybermuted">
          {combined.answered} of {combined.total_questions} questions answered.
          {scanReport ? " Scan evidence is from your latest completed scan." : " Run a scan to add the external-evidence half."}
        </p>
      </Card>

      {combined.automaticFails.length > 0 && (
        <Alert variant="danger">
          <p className="font-medium">{combined.automaticFails.length === 1 ? "This would fail the whole assessment by itself:" : "Each of these would fail the whole assessment by itself:"}</p>
          <ul className="mt-1 list-disc space-y-1 pl-5">
            {combined.automaticFails.map((prompt) => <li key={prompt}>{prompt}</li>)}
          </ul>
        </Alert>
      )}

      {profile === "unread" && <Alert variant="warning">We couldn&apos;t read your cloud services and renewal date, so they aren&apos;t counted below. Reload the page to try again.</Alert>}
      {onProfile && (
        <>
          <CloudServicesCard profile={onProfile} save={saveProfile} />
          <RenewalCard profile={onProfile} save={saveProfile} />
        </>
      )}

      {threatWatch === "unread" && <Alert variant="warning">We couldn&apos;t read your Threat Watch fixes, so they aren&apos;t counted below. Reload the page to try again.</Alert>}
      {devices === "unread" && <Alert variant="warning">We couldn&apos;t read your devices, so what they report isn&apos;t shown below. Reload the page to try again.</Alert>}
      {onDevices && (
        <p className="text-xs text-cybermuted">
          {onDevices.reporting} of {onDevices.total} device{onDevices.total === 1 ? "" : "s"} with our agent sent a report in the last week. What they say is shown beside your answers, but doesn&apos;t answer for you: devices without the agent aren&apos;t counted.{" "}
          <Link href="/dashboard/cyber-essentials/devices" className="text-neon hover:underline">See your devices</Link>
        </p>
      )}
      {saveState === "error" && <Alert variant="danger">Couldn&apos;t save your last answer. Change it again to retry.</Alert>}

      {/* Per-control questionnaire + merged status */}
      {combined.controls.map((control) => {
        const style = STATUS_STYLE[control.status];
        return (
          <Card key={control.control}>
            <div className="flex items-center justify-between gap-3">
              <CardTitle className="text-sm">{control.control}</CardTitle>
              <span className={`inline-block rounded-sm border px-2 py-0.5 font-mono text-xs font-semibold ${style.badge}`}>{style.label}</span>
            </div>
            {control.scanStatus && (
              <p className="mt-1 text-[11px] text-cybermuted">
                Scan evidence for this control: <span className="font-mono">{control.scanStatus}</span>
              </p>
            )}
            <ul className="mt-3 space-y-4">
              {control.questions.map((q) => (
                <li key={q.key}>
                  <p className="text-sm text-cybertext">{q.prompt}</p>
                  <p className="mt-0.5 text-[11px] text-cybermuted">{q.help}</p>
                  {q.failsAlone && <p className="mt-0.5 text-[11px] font-medium text-warning">Anything but &ldquo;Yes&rdquo; on this question fails the whole assessment, unless it doesn&apos;t apply to you.</p>}
                  {q.cloudGap && <p className="mt-1 break-words text-xs text-danger">{q.cloudGap}.</p>}
                  {cloudNotes(onProfile?.cloudServices, q.key).map((note) => <p key={note} className="mt-1 break-words text-xs text-cybermuted">{note}</p>)}
                  {onDevices &&
                    deviceLines(onDevices, q.key).map((line) => (
                      <p key={line.text} className="mt-1 break-words text-xs text-cybermuted">
                        <span className={cn("font-medium", LINE_TONE[line.state])}>Your devices</span> · {line.text}
                      </p>
                    ))}
                  {q.conflict && <p className="mt-1 text-xs text-warning">This doesn&apos;t match your answer. Fix it, change your answer, or check the device is in scope.</p>}
                  <div className="mt-2 flex flex-wrap gap-2" role="group" aria-label={q.prompt}>
                    {ANSWER_OPTIONS.map((opt) => {
                      const selected = q.answer === opt.value;
                      return (
                        <button
                          key={opt.value}
                          type="button"
                          aria-pressed={selected}
                          onClick={() => onAnswer(q.key, opt.value)}
                          className={`rounded-full border px-3 py-1 text-xs font-medium transition-colors ${
                            selected ? "border-neon/50 bg-neon/10 text-neon" : "border-cyberborder text-cybermuted hover:text-cybertext"
                          }`}
                        >
                          {opt.label}
                        </button>
                      );
                    })}
                  </div>
                </li>
              ))}
            </ul>
            {control.gaps.length > 0 && (
              <div className="mt-4 border-t border-cyberborder pt-3">
                <p className="mb-1 font-mono text-[10px] uppercase tracking-wider text-red-400/70">Gaps</p>
                <ul className="space-y-1">
                  {control.gaps.map((g, i) => (
                    <li key={i} className="border-l-2 border-red-500/30 pl-3 text-xs text-cybermuted">{g}</li>
                  ))}
                </ul>
              </div>
            )}
          </Card>
        );
      })}

      <p className="text-[10px] leading-relaxed text-cybermuted">
        This combines automated external scanning with your own answers to the questions a scan can&apos;t see. It is a readiness
        aid, not a certification, and the questions are our own wording of the April 2026 requirements. Submit the formal self-assessment to your certification body at{" "}
        <a href="https://www.ncsc.gov.uk/cyberessentials/overview" target="_blank" rel="noopener noreferrer" className="text-neon/60 hover:text-neon">
          ncsc.gov.uk/cyberessentials
        </a>
        .
      </p>
    </div>
  );
}
