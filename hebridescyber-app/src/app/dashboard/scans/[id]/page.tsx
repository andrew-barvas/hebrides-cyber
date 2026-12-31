"use client";

import { useEffect, useRef, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import { supabase } from "@/lib/supabaseClient";
import { useSessionToken } from "@/lib/useSessionToken";
import { diffFindings, type FindingsDiff } from "@/lib/findingsDiff";
import { canDetectFromResults } from "@/lib/findingLifecycle";
import { SEVERITY_META, ScoreGauge, FindingCard, CheckRow, ComplianceSummary, CriticalPaths, ExecutiveSummary, TriagedFindings, ScriptInventorySection, SignedInCrawlSection, PageScreenshotSection, buildFindingsView, type ViewFinding, type ViewTriage } from "@/components/ScanReportView";
import { viewTriageFrom } from "@/components/FindingTriage";
import type { TriageRecord } from "@/lib/findingTriage";
import ShareLinks from "@/components/ShareLinks";
import { ApiCoverageSection, SignedInApiSection } from "@/components/ApiCoverageSection";
import type { ApiSignedInResult } from "@/lib/scanners/apiSignedIn";
import type { ApiSpecResult } from "@/lib/scanners/apiSpec";
import EstateScreenshots from "@/components/EstateScreenshots";
import SecurityProfileToggle from "@/components/SecurityProfileToggle";
import { FixPlanShare } from "@/components/FixPlanShare";
import { ScoreBenchmark } from "@/components/ScoreBenchmark";
import { TrustDocumentsManager } from "@/components/TrustDocumentsManager";
import ScoreTrend, { type ScorePoint } from "@/components/ScoreTrend";
import { ScorePlanner } from "@/components/ScorePlanner";
import FixWizard from "@/components/FixWizard";
import CeReadinessPanel from "@/components/CeReadinessPanel";
import { RecheckNotice } from "@/components/RecheckNotice";
import { ScanFailedNotice } from "@/components/ScanFailedNotice";
import { CancelScan } from "@/components/CancelScan";
import { assessCeReadiness } from "@/lib/cyberEssentialsReadiness";
import { findPreviousFindingsClient, findScoreHistoryClient, findSpeedHistoryClient } from "@/lib/clientScanHistory";
import { TICKET_PROVIDERS } from "@/lib/ticketProviderList";
import { checkBreakdown } from "@/lib/checkBreakdown";
import { fetchExecutiveReport } from "@/lib/executiveReportClient";
import { signedInCrawlStatus } from "@/lib/signedInCrawlStatus";
import { checkGaps } from "@/lib/checkGaps";
import { SiteHealthSection } from "@/components/SiteHealthSection";
import type { SiteHealth, SpeedPoint } from "@/lib/siteHealth";
import { CheckGaps } from "@/components/CheckGaps";
import { pickRepoForTarget, type RepoConnectionRow } from "@/lib/repoTargets";
import { useAppSession } from "@/components/app-shell/AppShell";
import { SharedAccountNote } from "@/components/SharedAccountNote";
import { useAccountRights } from "@/lib/useAccountRights";
import { ScanThreatWatchSection } from "@/components/threatWatch/ScanThreatWatchSection";
import type { DnsResult, ExposureResult, HeadersResult, ScriptInventoryResult, TlsResult } from "@/lib/scanners";

type Finding = ViewFinding;

type ScanRunStatus = {
  id: string;
  status: string;
  target_url: string;
  progress: {
    phase: "base" | "extended" | "enrichment" | "complete";
    checks_completed: string[];
    checks_total: number;
    current_check: string | null;
    elapsed_ms: number;
  } | null;
  started_at: string | null;
};

function formatElapsed(ms: number): string {
  const s = Math.floor(ms / 1000);
  const m = Math.floor(s / 60);
  const h = Math.floor(m / 60);
  if (h > 0) return `${h}:${String(m % 60).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
  return `${m}:${String(s % 60).padStart(2, "0")}`;
}

function hostOfUrl(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function ScanProgressPanel({ scanId, onComplete }: { scanId: string; onComplete: () => void }) {
  const [status, setStatus] = useState<ScanRunStatus | null>(null);
  const [elapsedMs, setElapsedMs] = useState(0);
  const [lastUpdated, setLastUpdated] = useState(0);
  const [sinceSeconds, setSinceSeconds] = useState<number | null>(null);
  const onCompleteRef = useRef(onComplete);
  useEffect(() => { onCompleteRef.current = onComplete; });

  useEffect(() => {
    let cancelled = false;

    async function poll() {
      const { data } = await supabase
        .from("scans")
        .select("id, status, target_url, progress, started_at")
        .eq("id", scanId)
        .maybeSingle();
      if (cancelled) return;
      if (data) {
        setStatus(data as ScanRunStatus);
        setLastUpdated(Date.now());
        if (data.status === "completed" || data.status === "failed" || data.status === "rechecked") {
          onCompleteRef.current();
          return;
        }
      }
    }

    poll();
    const interval = setInterval(poll, 3000);
    return () => { cancelled = true; clearInterval(interval); };
  }, [scanId]);

  // Tick the elapsed counter and "since last update" display every second.
  useEffect(() => {
    const tick = setInterval(() => {
      const now = Date.now();
      if (status?.started_at) setElapsedMs(now - new Date(status.started_at).getTime());
      setSinceSeconds(lastUpdated ? Math.round((now - lastUpdated) / 1000) : null);
    }, 1000);
    return () => clearInterval(tick);
  }, [status?.started_at, lastUpdated]);

  if (!status) {
    return (
      <div className="rounded-xl border border-cyberborder bg-cyberpanel p-6 animate-pulse">
        <div className="h-4 w-48 rounded-sm bg-cyberborder/50 mb-3" />
        <div className="h-3 w-32 rounded-sm bg-cyberborder/30" />
      </div>
    );
  }

  const progress = status.progress;
  const completed = progress?.checks_completed ?? [];
  const total = progress?.checks_total ?? 1;
  const pct = Math.round((completed.length / total) * 100);
  const filledBars = Math.round(pct / 5);
  const bar = "█".repeat(filledBars) + "░".repeat(20 - filledBars);
  const phase = progress?.phase ?? "base";
  const currentCheck = progress?.current_check ?? "Initialising…";

  const isFailed = status.status === "failed";

  return (
    <div className={`rounded-xl border font-mono text-xs ${isFailed ? "border-red-500/30 bg-red-500/5" : "border-neon/20 bg-cyberpanel"} p-6`}>
      <div className="flex items-center justify-between mb-4">
        <p className="text-neon/60 uppercase tracking-widest text-[10px]">
          {isFailed ? "// scan failed" : "// active scan"}
        </p>
        {sinceSeconds !== null && (
          <p className="text-cybermuted text-[10px]">
            {sinceSeconds < 5 ? "live" : `updated ${sinceSeconds}s ago`}
          </p>
        )}
      </div>

      <p className={`text-sm font-bold mb-4 ${isFailed ? "text-red-400" : "text-cybertext"} break-all`}>
        {status.target_url}
      </p>

      {isFailed ? (
        <div className="space-y-3">
          <p className="text-red-400">Scan failed — this can happen when the worker was interrupted or timed out.</p>
          <Link
            href="/dashboard/scans"
            className="inline-block text-neon hover:underline"
          >
            ← Back to scans
          </Link>
        </div>
      ) : (
        <div className="space-y-3 text-cybertext/70">
          <div className="grid grid-cols-2 gap-x-8 gap-y-1.5">
            <div>
              <span className="text-cybermuted">phase    </span>
              <span className="text-neon">
                {phase === "base" ? "base checks" : phase === "extended" ? "extended tools" : phase === "enrichment" ? "enrichment" : "complete"}
              </span>
            </div>
            <div>
              <span className="text-cybermuted">elapsed  </span>
              <span>{status.started_at ? formatElapsed(elapsedMs) : "—"}</span>
            </div>
          </div>

          {progress && (
            <div>
              <span className="text-cybermuted">progress </span>
              <span className="text-neon">{bar}</span>
              <span className="ml-2 text-cybertext/50">{completed.length}/{total}</span>
            </div>
          )}

          <div className="truncate">
            <span className="text-cybermuted">current  </span>
            <span>{currentCheck}</span>
          </div>

          {completed.length > 0 && (
            <div className="mt-4 pt-4 border-t border-cyberborder/50">
              <p className="text-cybermuted mb-2">completed checks</p>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-x-4 gap-y-0.5">
                {completed.map((c) => (
                  <span key={c} className="text-neon/70">✓ {c}</span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

type ScanResult = {
  id: string;
  scan_id: string;
  results: {
    summary_by_ai?: true;
    target_url?: string;
    checked_at?: string;
    // The scanner's real result types (see src/lib/checkBreakdown.ts for the
    // hand-written guess these replaced, which made every breakdown row
    // green). Optional because a stored scan can predate a module.
    tls?: TlsResult;
    headers?: HeadersResult;
    dns?: DnsResult;
    exposure?: ExposureResult;
    scriptInventory?: ScriptInventoryResult;
    apiSpec?: ApiSpecResult;
    /** Only the fields the report reads (playwright.ts). */
    playwright?: { finalUrl?: string; screenshot?: unknown; siteHealth?: SiteHealth };
    crawl?: unknown;
    extended?: { apiSignedIn?: ApiSignedInResult };
    findings?: Finding[];
    /** Threat Watch snapshot (threatWatch/scanSnapshot.ts); read with readScanThreatWatch. */
    threat_watch?: unknown;
  };
  summary: string | null;
  score: number | null;
  created_at: string;
};

// findPreviousFindings / findScoreHistory now live in
// src/lib/clientScanHistory.ts (findPreviousFindingsClient /
// findScoreHistoryClient) — extracted so the dashboard overview
// (src/app/dashboard/page.tsx) can reuse the exact same hostname-matching
// logic rather than a second, drifting copy.

// Dashboard-only, same reasoning as AiTailoredFix in ScanReportView.tsx not
// appearing on the public share page: this needs the owner's session token
// (GET /api/v1/scans/{id}/export and /compliance require Authorization), which
// a public share-link viewer never has and shouldn't need for a reduced view.
// Fetches with an explicit Authorization header rather than a plain <a href> —
// a browser GET from a link click can't attach that header itself.
const EXPORTS = {
  export: { suffix: "findings", label: (format: string) => `Export ${format.toUpperCase()}` },
  compliance: { suffix: "compliance", label: () => "Compliance report" },
  "remediation-pack": { suffix: "remediation-pack", label: () => "Remediation pack" },
} as const;

function ExecutivePdfButton({ scanId, token, targetUrl }: { scanId: string; token: string | null; targetUrl: string }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function download() {
    if (!token) return;
    setBusy(true);
    setError(null);
    try {
      const out = await fetchExecutiveReport(scanId, token);
      if (out.kind === "url") {
        window.open(out.url, "_blank", "noopener,noreferrer");
        return;
      }
      const url = URL.createObjectURL(out.blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${targetUrl.replace(/^https?:\/\//, "").replace(/[^a-z0-9.-]/gi, "-")}-security-report.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <span className="inline-flex flex-col items-start gap-1">
      <button
        onClick={download}
        disabled={!token || busy}
        className="rounded-md border border-cyberborder px-4 py-2 text-sm font-medium text-cybertext/60 hover:border-neon hover:text-neon transition-colors disabled:opacity-50"
      >
        {busy ? "Preparing…" : "↓ Executive PDF"}
      </button>
      {error && <span role="alert" className="text-xs text-danger">{error}</span>}
    </span>
  );
}

function ExportButton({
  scanId,
  token,
  kind = "export",
  format,
  targetUrl,
}: {
  scanId: string;
  token: string | null;
  kind?: keyof typeof EXPORTS;
  format: "csv" | "json" | "sarif" | "md";
  targetUrl: string;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function download() {
    if (!token) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/v1/scans/${scanId}/${kind}?format=${format}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error(`Export failed (${res.status})`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const safeHost = targetUrl.replace(/^https?:\/\//, "").replace(/[^a-z0-9.-]/gi, "-");
      a.href = url;
      a.download = `${safeHost}-${EXPORTS[kind].suffix}.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch {
      setError("The download failed. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <span className="inline-flex flex-col items-start gap-1">
      <button
        onClick={download}
        disabled={!token || busy}
        className="rounded-md border border-cyberborder px-4 py-2 text-sm font-medium text-cybertext/60 hover:border-neon hover:text-neon transition-colors disabled:opacity-40"
      >
        {busy ? "Exporting…" : `↓ ${EXPORTS[kind].label(format)}`}
      </button>
      {error && <span role="alert" className="text-xs text-danger">{error}</span>}
    </span>
  );
}

// E-15: "Generate fix PR" — opens a real GitHub pull request with
// remediation recommendations (see src/pages/api/generate-fix-pr.ts).
// Only rendered when the user has a connected repo (repo_connections).
function GenerateFixPrButton({ scanId, token, githubRepo }: { scanId: string; token: string | null; githubRepo: string }) {
  const [state, setState] = useState<"idle" | "loading" | "done" | "error">("idle");
  const [prs, setPrs] = useState<Array<{ label: string; url: string }>>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function generate() {
    if (!token || state === "loading") return;
    setState("loading");
    setErrorMsg(null);
    try {
      const res = await fetch("/api/generate-fix-pr", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ scanId, githubRepo }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not generate fix PR");
      // The main recommendations PR always opens; the dependency-bump and
      // config-header PRs open only when there's something to change, so show
      // whichever ones came back.
      const opened: Array<{ label: string; url: string }> = [{ label: "Recommendations", url: body.prUrl }];
      if (body.dependencyBumpPrUrl) opened.push({ label: "Dependency bumps", url: body.dependencyBumpPrUrl });
      if (body.configFixPrUrl) opened.push({ label: "Security headers", url: body.configFixPrUrl });
      setPrs(opened);
      setState("done");
    } catch (err) {
      setErrorMsg((err as Error).message);
      setState("error");
    }
  }

  if (state === "done" && prs.length > 0) {
    return (
      <div className="inline-flex flex-wrap items-center gap-2">
        {prs.map((pr) => (
          <a
            key={pr.url}
            href={pr.url}
            target="_blank"
            rel="noopener noreferrer"
            className="rounded-md border border-neon/40 bg-neon/10 px-4 py-2 text-sm font-medium text-neon hover:bg-neon/20 transition-colors"
          >
            {pr.label} PR ↗
          </a>
        ))}
      </div>
    );
  }

  return (
    <div className="inline-flex items-center gap-2">
      <button
        onClick={generate}
        disabled={!token || state === "loading"}
        title={`Opens a pull request on ${githubRepo}`}
        className="rounded-md border border-cyberborder px-4 py-2 text-sm font-medium text-cybertext/60 hover:border-neon hover:text-neon transition-colors disabled:opacity-40"
      >
        {state === "loading" ? "Creating PR…" : "Generate fix PR"}
      </button>
      {/* Owners can connect several repos; the most recently connected is used. */}
      <span className="font-mono text-xs text-cybertext/50">{githubRepo}</span>
      {state === "error" && errorMsg && (
        <span className="text-xs text-red-400">{errorMsg}</span>
      )}
    </div>
  );
}

// "Replay this scan" — POSTs to /api/scans/{id}/replay (which resolves the
// target's *current* scan_profile, not whatever the original scan ran
// with) and lands on the new scan's own report page, which already has its
// own "may still be running" fallback for the queued/running window — no
// polling needed here.
function ReplayButton({ scanId, token }: { scanId: string; token: string | null }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function replay() {
    if (!token || busy) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/scans/${scanId}/replay`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error ?? `Replay failed (${res.status})`);
      window.location.href = `/dashboard/scans/${data.scanId}`;
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <div className="relative">
      <button
        onClick={replay}
        disabled={!token || busy}
        className="rounded-md border border-cyberborder px-4 py-2 text-sm font-medium text-cybertext/60 hover:border-neon hover:text-neon transition-colors disabled:opacity-40"
      >
        {busy ? "Queuing replay…" : "↻ Replay scan"}
      </button>
      {error && <p className="absolute right-0 top-full mt-1 w-56 text-right text-xs text-red-400">{error}</p>}
    </div>
  );
}

export default function ScanDetailPage() {
  const params = useParams<{ id: string }>();
  const [result, setResult] = useState<ScanResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  /** The site, when this id is a recheck: those keep no report. */
  const [recheckOf, setRecheckOf] = useState<string | null>(null);
  /** The site and stored reason, when this scan failed. */
  const [failed, setFailed] = useState<{ targetUrl: string; code: string | null } | null>(null);
  const [diff, setDiff] = useState<FindingsDiff | null>(null);
  const [filter, setFilter] = useState<"all" | "new" | "fixed">("all");
  const [scoreHistory, setScoreHistory] = useState<ScorePoint[]>([]);
  const [speedHistory, setSpeedHistory] = useState<SpeedPoint[]>([]);
  const [hasTicketIntegration, setHasTicketIntegration] = useState(false);
  const [connectedRepo, setConnectedRepo] = useState<string | null>(null);
  const [wizardMode, setWizardMode] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  // Active triage for this scan's site, by checkId (E-64). triageAvailable
  // stays false until the API confirms migration 046 is applied, so the
  // "Mark as…" control never appears where saving would fail.
  const [triage, setTriage] = useState<Map<string, ViewTriage>>(new Map());
  const [triageAvailable, setTriageAvailable] = useState(false);
  // Kept fresh via onAuthStateChange — reading it once on mount left this page
  // holding an expired token after a few hours idle, which silently 401'd the
  // share-link and AI-fix buttons while the page still looked signed in.
  const sessionToken = useSessionToken();
  const { plan, userId } = useAppSession();
  // Whose scan it is: a team's scan offers only what this person may do on it.
  const [scanOwner, setScanOwner] = useState<string | null>(null);
  const access = useAccountRights(scanOwner, userId, sessionToken);
  const { can } = access;
  // On a team's scan a ticket goes to the owner's tracker, not this person's own.
  const canTicket = access.state === "own" ? hasTicketIntegration : access.ticketing;

  // ?wizard=1 opens the Fix Wizard directly — read via window.location
  // rather than next/navigation's useSearchParams() to avoid that hook's
  // Suspense-boundary requirement for a single query param this page only
  // needs to read once on mount.
  useEffect(() => {
    if (typeof window !== "undefined" && new URLSearchParams(window.location.search).get("wizard") === "1") {
      setWizardMode(true);
    }
  }, []);

  function setWizardModeAndUrl(next: boolean) {
    setWizardMode(next);
    const url = new URL(window.location.href);
    if (next) url.searchParams.set("wizard", "1");
    else url.searchParams.delete("wizard");
    window.history.replaceState({}, "", url.toString());
  }

  useEffect(() => {
    if (!params?.id) return;
    setLoading(true);
    (async () => {
      const { data, error: fetchError } = await supabase
        .from("scan_results")
        .select("id, scan_id, results, summary, score, created_at, scans(owner)")
        .eq("scan_id", params.id)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle();
      if (fetchError) setError(fetchError.message);
      if (data) setScanOwner((data.scans as unknown as { owner?: string } | null)?.owner ?? null);
      setResult(data as unknown as ScanResult | null);
      if (!data && !fetchError) {
        // A recheck keeps no report (versionRecheck.ts), so say so rather than wait for one.
        const { data: scan, error: scanError } = await supabase.from("scans").select("status, target_url, owner").eq("id", params.id).maybeSingle();
        if (scanError) throw new Error(scanError.message);
        setScanOwner((scan?.owner as string | undefined) ?? null);
        setRecheckOf(scan?.status === "rechecked" ? (scan.target_url as string) : null);
        if (scan?.status === "failed") {
          // No reason (an older scan, or one shared by someone else) reads as a general sentence.
          const { data: job } = await supabase.from("scan_jobs").select("failure_code").eq("scan_id", params.id).order("created_at", { ascending: false }).limit(1).maybeSingle();
          setFailed({ targetUrl: scan.target_url as string, code: (job?.failure_code as string | null | undefined) ?? null });
        } else setFailed(null);
      }
      setLoading(false);
    })().catch((err) => {
      setError((err as Error).message);
      setLoading(false);
    });
  }, [params?.id, refreshKey]);

  // Runs after the current scan loads, not alongside it — the previous-scan
  // lookup needs this scan's target_url and created_at first, and failing to
  // find a previous scan should never block rendering the current report.
  useEffect(() => {
    if (!result?.results?.target_url) return;
    const currentFindings = (result.results.findings as Finding[] | undefined) ?? [];

    findPreviousFindingsClient(result.scan_id, result.results.target_url, result.created_at)
      .then((previousFindings) => {
        if (previousFindings) setDiff(diffFindings(currentFindings, previousFindings, { canDetect: canDetectFromResults(result.results as Record<string, unknown>) }));
      })
      .catch(() => {
        // Non-fatal — the report still renders fully without the New/Fixed filter.
      });
  }, [result]);

  useEffect(() => {
    if (!result?.results?.target_url) return;
    findScoreHistoryClient(result.scan_id, result.results.target_url, result.score, result.created_at)
      .then(setScoreHistory)
      .catch(() => {
        // Non-fatal — the report still renders fully without the trend chart.
      });
    const mainContentMs = result.results.playwright?.siteHealth?.speed?.largestPaintMs;
    if (mainContentMs == null) return;
    findSpeedHistoryClient(result.scan_id, result.results.target_url, mainContentMs, result.created_at)
      .then(setSpeedHistory)
      .catch(() => {
        // Non-fatal, like the score trend.
      });
  }, [result]);

  // Gates the "Create ticket" button (ScanReportView.tsx's FindingCard) —
  // read straight through the browser's own session, same as
  // TicketIntegration.tsx's own status check, rather than a second API
  // route just to answer "does one exist."
  // Existence check over tracker rows only: .maybeSingle() used to error for
  // any owner with two rows (two trackers, or a tracker plus an on-call
  // provider in the same table), hiding the button from exactly the accounts
  // with the most integrations — and a PagerDuty-only account showed it.
  useEffect(() => {
    if (!result) return;
    supabase
      .from("ticket_integrations")
      .select("provider")
      .in("provider", [...TICKET_PROVIDERS])
      .limit(1)
      .then(
        ({ data }) => setHasTicketIntegration((data?.length ?? 0) > 0),
        () => {
          // Non-fatal — findings just render without the "Create ticket" button.
        }
      );
  }, [result]);

  // Triage decisions are per site, not per scan, so they come from the API
  // rather than this scan's stored results. Non-fatal: without them the
  // report renders as before, minus "Mark as…".
  useEffect(() => {
    if (!result || !sessionToken) return;
    let cancelled = false;
    fetch(`/api/findings/triage?scanId=${encodeURIComponent(result.scan_id)}`, { headers: { Authorization: `Bearer ${sessionToken}` } })
      .then((res) => (res.ok ? res.json() : null))
      .then((body: { available: boolean; items: TriageRecord[] } | null) => {
        if (cancelled || !body) return;
        setTriageAvailable(body.available);
        setTriage(new Map(body.items.filter((t) => t.active).map((t) => [t.checkId, viewTriageFrom(t)])));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [result, sessionToken]);

  function handleTriaged(checkId: string, next: ViewTriage | null) {
    setTriage((prev) => {
      const updated = new Map(prev);
      if (next) updated.set(checkId, next);
      else updated.delete(checkId);
      return updated;
    });
  }

  // Gates the "Generate fix PR" button — same pattern as hasTicketIntegration.
  useEffect(() => {
    if (!result) return;
    supabase
      .from("repo_connections")
      .select("github_repo, target_host, connected_at")
      // Same repo the scan used (scanExecution.ts): the one linked to this
      // scan's site (repoTargets.ts), never another site's repository.
      .then(
        ({ data }) => setConnectedRepo(pickRepoForTarget((data ?? []) as RepoConnectionRow[], result.results?.target_url ?? "")),
        () => {},
      );
  }, [result]);

  // Rendered inside the dashboard AppShell, which owns the page background
  // and container — these states only need to fill the content column.
  if (loading) {
    return (
      <div className="flex min-h-[40vh] items-center justify-center" role="status">
        <p className="font-mono text-sm text-cybermuted">// loading scan report…</p>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex min-h-[40vh] items-center justify-center">
        <p className="text-sm text-danger" role="alert">{error}</p>
      </div>
    );
  }

  if (!result && recheckOf) return <RecheckNotice targetUrl={recheckOf} />;
  if (!result && failed) return <ScanFailedNotice targetUrl={failed.targetUrl} code={failed.code} />;

  if (!result) {
    return (
      <div className="max-w-2xl space-y-4">
        <div>
          <Link
            href="/dashboard/scans"
            className="inline-block mb-3 font-mono text-xs text-cybermuted hover:text-neon transition-colors"
          >
            ← All scans
          </Link>
          <p className="font-mono text-xs text-neon/50" aria-hidden="true">$ ./scan --live</p>
          <h1 className="text-xl font-bold text-cybertext">Scan in progress</h1>
          <p className="mt-1 text-sm text-cybermuted">Results will appear here automatically when the scan completes.</p>
        </div>
        {params?.id && (
          <ScanProgressPanel
            scanId={params.id}
            onComplete={() => setRefreshKey((k) => k + 1)}
          />
        )}
        <SharedAccountNote access={access} />
        {params?.id && can.cancel && <CancelScan scanId={params.id} token={sessionToken} />}
      </div>
    );
  }

  const findings: Finding[] = (result.results?.findings as Finding[] | undefined) ?? [];
  const taggedOrdered = buildFindingsView(findings, diff, "all", triage);
  const newOrdered = buildFindingsView(findings, diff, "new", triage);
  const fixedOrdered = buildFindingsView(findings, diff, "fixed", triage);
  const visibleFindings = buildFindingsView(findings, diff, filter, triage);
  // Triaged findings leave the open list (they're grouped below it). A false
  // positive also leaves the compliance, readiness and attack-chain views —
  // it isn't real; an accepted or snoozed risk still is, so it stays in them.
  const untriagedOrdered = taggedOrdered.filter((f) => !f.triage);
  const realOrdered = taggedOrdered.filter((f) => f.triage?.state !== "false_positive");
  const visibleOpen = visibleFindings.filter((f) => !f.triage);
  const triagedCount = taggedOrdered.length - untriagedOrdered.length;
  const criticalOrHighCount = untriagedOrdered.filter((f) => f.severity === "critical" || f.severity === "high").length;

  const targetUrl = result.results?.target_url ?? `Scan ${result.scan_id.slice(0, 8)}`;
  const checkedAt = result.results?.checked_at
    ? new Date(result.results.checked_at).toLocaleString()
    : new Date(result.created_at).toLocaleString();

  const tls = result.results?.tls;
  const dns = result.results?.dns;
  const headers = result.results?.headers;
  const exposure = result.results?.exposure;

  return (
    <>
      {/* Print styles — keep PDF light-on-white */}
      <style>{`
        @media print {
          body { font-family: system-ui, sans-serif; color: #1e293b; background: #fff; }
          .no-print { display: none !important; }
          .page-break-before { page-break-before: always; }
          a { color: inherit; text-decoration: none; }
        }
        @page { margin: 1.5cm; }
      `}</style>

      <div className="text-cybertext print:bg-white print:text-slate-800">
        <div className="max-w-3xl space-y-8 print:max-w-none print:space-y-6">
          {/* Header */}
          <div>
            <Link
              href="/dashboard/scans"
              className="no-print inline-block mb-3 font-mono text-xs text-cybermuted hover:text-neon transition-colors"
            >
              ← All scans
            </Link>
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <p className="font-mono text-xs text-neon/50" aria-hidden="true">$ ./report</p>
                <h1 className="text-2xl font-bold text-cybertext break-all print:text-slate-800">{targetUrl}</h1>
                <p className="mt-1 text-sm text-cybermuted print:text-slate-500">Security scan report · {checkedAt}</p>
              </div>
              <div className="no-print flex flex-wrap gap-2">
                {can.rescan && <ReplayButton scanId={result.scan_id} token={sessionToken} />}
                {can.export && (
                  <>
                    <ExportButton scanId={result.scan_id} token={sessionToken} format="csv" targetUrl={targetUrl} />
                    <ExportButton scanId={result.scan_id} token={sessionToken} format="json" targetUrl={targetUrl} />
                    <ExportButton scanId={result.scan_id} token={sessionToken} format="sarif" targetUrl={targetUrl} />
                    <ExportButton scanId={result.scan_id} token={sessionToken} kind="compliance" format="md" targetUrl={targetUrl} />
                    <ExportButton scanId={result.scan_id} token={sessionToken} kind="remediation-pack" format="md" targetUrl={targetUrl} />
                    <ExecutivePdfButton scanId={result.scan_id} token={sessionToken} targetUrl={targetUrl} />
                  </>
                )}
                <button
                  onClick={() => window.print()}
                  className="rounded-md border border-cyberborder px-4 py-2 text-sm font-medium text-cybertext/60 hover:border-neon hover:text-neon transition-colors"
                >
                  ↓ Download PDF
                </button>
                <Link
                  href={`/dashboard/scans/${result.scan_id}/diff`}
                  className="rounded-md border border-cyberborder px-4 py-2 text-sm font-medium text-cybertext/60 hover:border-neon hover:text-neon transition-colors"
                >
                  Compare scans →
                </Link>
                {untriagedOrdered.some((f) => f.status !== "fixed") && (
                  <button
                    onClick={() => setWizardModeAndUrl(true)}
                    className="rounded-md border border-cyberborder px-4 py-2 text-sm font-medium text-cybertext/60 hover:border-neon hover:text-neon transition-colors"
                  >
                    Fix wizard →
                  </button>
                )}
                {connectedRepo && can.fixPr && (
                  <GenerateFixPrButton scanId={result.scan_id} token={sessionToken} githubRepo={connectedRepo} />
                )}
              </div>
            </div>
          </div>

          <SharedAccountNote access={access} />

          {/* Score + summary */}
          <div className="flex flex-col items-start gap-6 rounded-xl border border-cyberborder bg-cyberpanel p-6 sm:flex-row sm:items-center print:border-slate-200 print:bg-white">
            {result.score !== null && <ScoreGauge score={result.score} />}
            <div>
              <p className="text-sm font-semibold text-neon mb-1 print:text-slate-800">Executive summary</p>
              <p className="text-sm text-cybertext/70 leading-relaxed print:text-slate-600">
                {result.summary ?? "Scan complete. Review findings below."}
              </p>
              {result.summary && result.results?.summary_by_ai && <p className="mt-1 text-xs text-cybermuted">Written by AI from this scan&apos;s findings.</p>}
              {result.score !== null && (
                <Link href="/how-scoring-works" className="mt-2 inline-block text-xs text-neon underline hover:no-underline print:hidden">
                  How this score is worked out
                </Link>
              )}
              {result.score !== null && sessionToken && (
                <div className="mt-2 print:hidden">
                  <ScoreBenchmark scanId={result.scan_id} token={sessionToken} />
                </div>
              )}
              {findings.length > 0 && (
                <div className="mt-3 flex flex-wrap gap-2 text-xs">
                  {(["critical", "high", "medium", "low", "info"] as const).map((sev) => {
                    const count = untriagedOrdered.filter((f) => f.severity === sev).length;
                    if (count === 0) return null;
                    const meta = SEVERITY_META[sev];
                    return (
                      <span key={sev} className={`rounded-full ${meta.bg} border ${meta.border} px-2 py-0.5 ${meta.text} font-medium`}>
                        {count} {sev}
                      </span>
                    );
                  })}
                  {triagedCount > 0 && (
                    <span className="rounded-full border border-cyberborder px-2 py-0.5 font-medium text-cybermuted">
                      {triagedCount} triaged
                    </span>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Score trend */}
          {scoreHistory.length >= 2 && (
            <div className="no-print rounded-xl border border-cyberborder bg-cyberpanel p-5">
              <ScoreTrend points={scoreHistory} />
            </div>
          )}

          {/* Executive summary */}
          {result.score !== null && <ExecutiveSummary findings={taggedOrdered} score={result.score} />}

          {/* Score planner: what fixing these would do to the rating */}
          {result.score !== null && <ScorePlanner findings={taggedOrdered} score={result.score} />}

          {/* Compliance mapping */}
          <ComplianceSummary findings={realOrdered} />

          {/* Cyber Essentials readiness assessment */}
          <CeReadinessPanel report={assessCeReadiness(realOrdered)} />

          {/* Attack chains */}
          <CriticalPaths findings={realOrdered} />

          {/* Threat Watch: published threats this scan's evidence matched */}
          <ScanThreatWatchSection value={result.results?.threat_watch} plan={plan} findings={realOrdered} />

          {/* Check breakdown */}
          <div>
            <h2 className="mb-3 font-mono text-xs text-cybermuted uppercase tracking-wide">// check breakdown</h2>
            <div className="grid gap-2 sm:grid-cols-2">
              {checkBreakdown({ tls, headers, dns, exposure }).map((row) => (
                <CheckRow key={row.label} label={row.label} pass={row.pass} detail={row.detail} />
              ))}
            </div>
          </div>

          {/* Third-party script inventory (PCI DSS 6.4.3) */}
          <ScriptInventorySection inventory={result.results?.scriptInventory} />
          <SiteHealthSection health={result.results?.playwright?.siteHealth} crawl={result.results?.crawl} history={speedHistory.at(-1)?.date === result.created_at ? speedHistory : []} />
          {sessionToken && <EstateScreenshots scanId={result.scan_id} token={sessionToken} />}
          <PageScreenshotSection
            screenshot={result.results?.playwright?.screenshot}
            url={result.results?.playwright?.finalUrl}
          />

          <CheckGaps gaps={checkGaps(result.results as Record<string, unknown> | null)} />

          {/* Signed-in crawl: said out loud when the saved login was rejected */}
          <SignedInCrawlSection status={signedInCrawlStatus(result.results)} />

          <ApiCoverageSection result={result.results?.apiSpec} />
          <SignedInApiSection result={result.results?.extended?.apiSignedIn} />

          {/* Fix Wizard — one finding at a time, easiest-first */}
          {wizardMode && (
            <FixWizard
              findings={untriagedOrdered}
              scanId={result.scan_id}
              token={sessionToken ?? undefined}
              hasTicketIntegration={canTicket}
              can={can}
              onClose={() => setWizardModeAndUrl(false)}
            />
          )}

          {/* Findings */}
          {!wizardMode && (taggedOrdered.length > 0 || (diff && diff.fixed.length > 0) ? (
            <div>
              <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                <h2 className="font-mono text-xs text-cybermuted uppercase tracking-wide">// findings</h2>
                {diff && (
                  <div className="no-print flex gap-2 text-xs">
                    {([
                      ["all", `All (${taggedOrdered.length})`],
                      ["new", `New (${newOrdered.length})`],
                      ["fixed", `Fixed (${fixedOrdered.length})`],
                    ] as const).map(([key, label]) => (
                      <button
                        key={key}
                        onClick={() => setFilter(key)}
                        className={`rounded-full border px-3 py-1 font-medium transition-colors ${
                          filter === key
                            ? "border-neon/40 bg-neon/10 text-neon"
                            : "border-cyberborder text-cybertext/50 hover:border-cybertext/30 hover:text-cybertext/70"
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              {visibleOpen.length > 0 ? (
                <div className="space-y-3">
                  {visibleOpen.map((f, i) => (
                    <FindingCard
                      key={f.checkId ?? i}
                      finding={f}
                      scanId={result.scan_id}
                      token={sessionToken ?? undefined}
                      hasTicketIntegration={canTicket}
                      onTriaged={triageAvailable ? handleTriaged : undefined}
                      can={can}
                    />
                  ))}
                </div>
              ) : (
                <p className="text-sm text-cybermuted">
                  {filter === "new"
                    ? "No new open findings since your last scan of this target."
                    : filter === "fixed"
                      ? "No findings were fixed since your last scan of this target."
                      : "Every finding on this scan has been triaged."}
                </p>
              )}
              <TriagedFindings
                findings={visibleFindings}
                scanId={result.scan_id}
                token={sessionToken ?? undefined}
                onTriaged={triageAvailable ? handleTriaged : undefined}
                can={can}
              />
            </div>
          ) : (
            <div className="rounded-lg border border-neon/20 bg-neon/5 p-5 text-sm text-neon">
              No significant findings detected. TLS, headers, DNS authentication, and common exposure paths all checked out.
            </div>
          ))}

          {/* Remediation prompt */}
          {criticalOrHighCount > 0 && (
            <div className="no-print rounded-lg border border-orange-400/30 bg-orange-400/10 p-4 text-sm text-orange-400">
              <p>
                <strong>{criticalOrHighCount} critical/high finding{criticalOrHighCount !== 1 ? "s" : ""} found.</strong>{" "}
                Hebrides Cyber can open remediation PRs directly in your repository — contact us or{" "}
                <Link href="/services" className="underline hover:text-cybertext">see how it works</Link>.
              </p>
            </div>
          )}

          {/* Share this report */}
          {sessionToken && can.share && <ShareLinks scanId={result.scan_id} token={sessionToken} />}
          {sessionToken && result.results?.target_url && can.siteSettings && <SecurityProfileToggle targetUrl={result.results.target_url} token={sessionToken} />}
          {sessionToken && can.fixPlan && result.results?.target_url && hostOfUrl(result.results.target_url) && (
            <FixPlanShare scanId={result.scan_id} host={hostOfUrl(result.results.target_url) as string} token={sessionToken} findings={taggedOrdered} />
          )}
          {sessionToken && result.results?.target_url && can.siteSettings && <TrustDocumentsManager targetUrl={result.results.target_url} token={sessionToken} />}

          {/* Score badge embed */}
          <div className="no-print rounded-xl border border-cyberborder bg-cyberpanel p-5">
            <p className="font-mono text-xs text-cybermuted uppercase tracking-wide mb-3">// embed your score badge</p>
            <code className="block break-all rounded-sm border border-cyberborder bg-cyberbg p-3 text-xs text-neon">
              {/* The www host: the bare domain only forwards its homepage, so
                  an embedded badge pointing there was a broken image. */}
              {`<img src="${process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk"}/api/badge/${result.scan_id}.svg" alt="Security Score ${result.score ?? '?'}/100" />`}
            </code>
          </div>

          {/* Print footer */}
          <div className="hidden print:block mt-8 pt-4 border-t border-slate-200 text-xs text-slate-600 text-center">
            <p>Generated by Hebrides Cyber Security Score · hebridescyber.co.uk · {checkedAt}</p>
            <p className="mt-1">This report is confidential. Findings represent a point-in-time snapshot and should be verified before remediation.</p>
          </div>
        </div>
      </div>
    </>
  );
}
