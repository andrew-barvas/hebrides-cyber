"use client";

import { activeTestingEnabled } from "@/lib/activeTesting";
import { useEffect, useState } from "react";
import { supabase } from "@/lib/supabaseClient";
import { getSession } from "@/lib/auth";
import { rightsFor } from "@/lib/accountRights";
import { loadSharedAccounts } from "@/lib/useAccountRights";
import { SCAN_INTERVAL_DAYS, type Plan } from "@/lib/scanCadence";
import { uptimeStatusLabel, type UptimeLabel } from "@/lib/uptimeLabels";
import { normaliseMonitorUrl, type UptimeStatus } from "@/lib/uptimeProvider";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { CRITICALITIES, ENVIRONMENTS, type Criticality, type Environment } from "@/lib/targetCriticality";
import type { SiteClients } from "@/lib/clients";
import { AddManySites } from "./AddManySites";
import { NeverVisitConfig } from "./NeverVisitConfig";
import { ScanWindowConfig } from "./ScanWindowConfig";
import { PausedSites } from "./PausedSites";
import { SiteSignIn, type SignInStatus } from "./SiteSignIn";
import { ScanFrequencyConfig } from "./ScanFrequencyConfig";
import { loadSiteClients, saveSiteClient, SiteClient } from "./SiteClient";
import { MONITORED_TARGETS_CHANGED } from "./TenantDomainSuggestions";

type Target = { id: string; owner?: string; target_url: string; created_at: string; scan_profile: string; scan_window_start?: string | null; scan_window_end?: string | null; scan_window_tz?: string | null };
type Importance = { criticality: Criticality; environment: Environment | null };

/**
 * Uptime badges, keyed by normalised URL, from the same GET /api/uptime/status
 * the Integrations card reads (so it is Pro-gated and never refreshes faster
 * than that route allows). Optional decoration: any failure, or no UptimeRobot
 * connection, means no badges rather than a guessed status; the Integrations
 * card is where uptime errors are explained.
 */
/**
 * Tells the asset register a site was added or removed (POST
 * /api/asset-register/site). Fire-and-forget: the daily reconcile job picks up
 * anything this misses, so a failure here never blocks the site list.
 */
async function notifyRegister(targetUrl: string): Promise<void> {
  try {
    const session = await getSession();
    if (!session) return;
    await fetch("/api/asset-register/site", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.access_token}` },
      body: JSON.stringify({ targetUrl }),
    });
  } catch {
    // best effort
  }
}

async function loadUptimeBadges(): Promise<Record<string, UptimeLabel>> {
  try {
    const session = await getSession();
    if (!session) return {};
    const res = await fetch("/api/uptime/status", { headers: { Authorization: `Bearer ${session.access_token}` } });
    if (!res.ok) return {};
    const body = (await res.json()) as { connected?: boolean; monitors?: Array<{ target_url: string; last_status: UptimeStatus | null; missing?: boolean }> };
    if (!body.connected) return {};
    const badges: Record<string, UptimeLabel> = {};
    for (const m of body.monitors ?? []) {
      const key = normaliseMonitorUrl(m.target_url);
      if (key) badges[key] = uptimeStatusLabel(m.last_status, m.missing);
    }
    return badges;
  } catch {
    return {};
  }
}

/** `clients`: the account is on the plan that has them, so each site can be given to one. */
export default function MonitoredTargets({ clients = false }: { clients?: boolean }) {
  const [siteClients, setSiteClients] = useState<SiteClients | null | undefined>(undefined);
  const loadClients = async () => setSiteClients(await loadSiteClients());
  useEffect(() => {
    if (clients) void loadSiteClients().then(setSiteClients);
  }, [clients]);
  const choices = siteClients?.clients.filter((c) => !c.archived) ?? [];

  const [targets, setTargets] = useState<Target[]>([]);
  const [authStatus, setAuthStatus] = useState<Record<string, SignInStatus | null>>({});
  const [uptime, setUptime] = useState<Record<string, UptimeLabel>>({});
  // null = migration 067 not applied (or the read failed): the control is hidden
  // rather than offering a setting that can't be saved.
  const [importance, setImportance] = useState<Record<string, Importance> | null>(null);
  /** Each site's pages never to visit (migration 213). null hides the control: the list couldn't be read, so it can't be safely replaced. */
  const [neverVisit, setNeverVisit] = useState<Record<string, string[]> | null>(null);
  const [newUrl, setNewUrl] = useState("");
  const [loading, setLoading] = useState(true);
  const [listUnread, setListUnread] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // null while loading — the cap is read from monitored_targets_cap()
  // (sql/migrations/018_monitored_targets_plan_cap.sql) rather than
  // duplicated here, so the displayed number can never drift from what
  // the RLS policy actually enforces.
  const [cap, setCap] = useState<number | null>(null);
  /** Sites the plan no longer covers (migration 145). */
  const [paused, setPaused] = useState<ReadonlySet<string>>(new Set());
  const [pausesUnread, setPausesUnread] = useState(false);
  /** A team member can also see the sites of the account they belong to, which aren't theirs to choose between. */
  const [own, setOwn] = useState<ReadonlySet<string>>(new Set());

  /** How often each of your own sites is scanned (migration 147). null hides the control: it couldn't be read, or a weekly plan has nothing to choose. */
  const [frequency, setFrequency] = useState<Record<string, number | null> | null>(null);

  /** Sites on a team's account, by id, with this person's role there (null: not known). They only see these: the settings are the owner's. */
  const [theirs, setTheirs] = useState<ReadonlyMap<string, string | null>>(new Map());

  async function load() {
    const {
      data: { user },
    } = await supabase.auth.getUser();

    const { data, error: fetchError } = await supabase
      .from("monitored_targets")
      .select("id, owner, target_url, created_at, scan_profile, scan_window_start, scan_window_end, scan_window_tz")
      .order("created_at", { ascending: false });
    if (fetchError) setError(fetchError.message);
    setListUnread(Boolean(fetchError));
    const list = (data ?? []) as Target[];
    // Not knowing who this is (a failed lookup) mustn't turn their own sites into someone else's.
    const shared = user ? list.filter((t) => t.owner && t.owner !== user.id) : [];
    const session = shared.length > 0 ? await getSession() : null;
    const accounts = session ? await loadSharedAccounts(session.access_token) : null;
    setTheirs(new Map(shared.map((t) => [t.id, accounts?.get(t.owner as string)?.role ?? null])));
    setTargets(list);

    const { data: lists, error: listsError } = await supabase.from("monitored_targets").select("id, never_visit");
    setNeverVisit(listsError ? null : Object.fromEntries(((lists ?? []) as { id: string; never_visit: string[] | null }[]).map((l) => [l.id, l.never_visit ?? []])));

    // Separate from the main select so a database without migration 067
    // still lists its targets.
    const { data: imp, error: impError } = await supabase.from("monitored_targets").select("id, criticality, environment");
    if (impError) {
      setImportance(null);
    } else {
      const map: Record<string, Importance> = {};
      for (const r of (imp ?? []) as Array<{ id: string } & Importance>) map[r.id] = { criticality: r.criticality, environment: r.environment };
      setImportance(map);
    }

    // Separate too, for a database without migration 145, where none can be paused.
    const { data: pauses, error: pausesError } = await supabase.from("monitored_targets").select("id, owner, paused_at");
    const mine = ((pauses ?? []) as Array<{ id: string; owner: string; paused_at: string | null }>).filter((r) => r.owner === user?.id);
    setPausesUnread(Boolean(pausesError) && !isMissingSchemaError(pausesError));
    setOwn(new Set(mine.map((r) => r.id)));
    setPaused(new Set(mine.filter((r) => r.paused_at).map((r) => r.id)));

    if (user) {
      const [{ data: often, error: oftenError }, { data: sub, error: subError }] = await Promise.all([
        supabase.from("monitored_targets").select("id, scan_every_days").eq("owner", user.id),
        supabase.from("subscriptions").select("plan").eq("owner", user.id).maybeSingle(),
      ]);
      const plan = (sub as { plan: Plan } | null)?.plan;
      const choice = !oftenError && !subError && plan && SCAN_INTERVAL_DAYS[plan] < 7;
      setFrequency(choice ? Object.fromEntries(((often ?? []) as Array<{ id: string; scan_every_days: number | null }>).map((r) => [r.id, r.scan_every_days])) : null);

      // On error (e.g. migration 018 not yet applied to this database —
      // the function doesn't exist), leave cap as null ("unknown") rather
      // than defaulting to 0, which would wrongly disable the add-site
      // form for every account regardless of their real usage.
      const { data: capValue, error: capError } = await supabase.rpc("monitored_targets_cap", { p_owner: user.id });
      if (!capError && typeof capValue === "number") setCap(capValue);
    }

    // Only what says how it signs in and when a token ends: the rest of the
    // row is never asked for once saved (sql/migrations/014 and 189).
    if (list.length > 0) {
      const { data: creds } = await supabase
        .from("target_auth_credentials")
        .select("monitored_target_id, auth_type, token_expires_at")
        .in("monitored_target_id", list.map((t) => t.id));
      const map: Record<string, SignInStatus | null> = {};
      for (const c of (creds ?? []) as Array<{ monitored_target_id: string } & SignInStatus>) {
        map[c.monitored_target_id] = { auth_type: c.auth_type, token_expires_at: c.token_expires_at };
      }
      setAuthStatus(map);
    }
    setLoading(false);
  }

  useEffect(() => {
    load();
    loadUptimeBadges().then(setUptime);
    // TenantDomainSuggestions adds sites from elsewhere on the Assets page.
    const reload = () => void load();
    window.addEventListener(MONITORED_TARGETS_CHANGED, reload);
    return () => window.removeEventListener(MONITORED_TARGETS_CHANGED, reload);
  }, []);

  async function addTarget(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const {
      data: { user },
    } = await supabase.auth.getUser();
    if (!user) return;

    const { error: insertError } = await supabase.from("monitored_targets").insert({ owner: user.id, target_url: newUrl });
    if (insertError) {
      // A cap rejection surfaces as a bare RLS policy-violation message
      // (Postgres code 42501) — translate it rather than showing raw SQL
      // wording to a customer. Any other insert error (bad URL, duplicate,
      // etc.) is shown as-is.
      setError(
        insertError.code === "42501"
          ? `You've reached your plan's limit of ${cap} monitored site${cap === 1 ? "" : "s"}. Upgrade your plan to add more.`
          : insertError.message
      );
      return;
    }
    void notifyRegister(newUrl);
    setNewUrl("");
    await load();
  }

  const atCap = cap !== null && targets.length - theirs.size >= cap;

  async function removeTarget(id: string) {
    const removed = targets.find((t) => t.id === id);
    setError(null);
    // A delete the database refuses isn't an error: it just removes no rows.
    const { data: gone, error: removeError } = await supabase.from("monitored_targets").delete().eq("id", id).select("id");
    if (removeError || !gone?.length) setError("We couldn't remove that site. Please try again.");
    else if (removed) void notifyRegister(removed.target_url);
    await load();
  }

  return (
    <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <h2 className="mb-0.5 font-mono text-xs text-cybermuted uppercase tracking-wide">// monitored sites</h2>
      <p className="mb-4 text-xs text-cybertext/50">
        Scanned automatically on your plan&apos;s schedule (weekly on Basic, daily on every other plan)
        {cap !== null && (
          <>
            {" "}
            — {targets.length - theirs.size - paused.size} of {cap} site{cap === 1 ? "" : "s"} used.
          </>
        )}
      </p>

      {pausesUnread && <p className="mb-4 text-sm text-warning">We couldn&apos;t check whether any of your sites are paused. Reload the page to try again.</p>}
      {paused.size > 0 && cap !== null && cap > 0 && (
        <PausedSites
          key={[...paused].sort().join()}
          sites={targets.filter((t) => own.has(t.id)).map((t) => ({ id: t.id, target_url: t.target_url, paused: paused.has(t.id) }))}
          places={Math.min(cap, own.size)}
          onSaved={load}
        />
      )}

      <form onSubmit={addTarget} className="mb-4 flex flex-col gap-2 sm:flex-row">
        <input
          type="url"
          required
          disabled={atCap}
          placeholder={atCap ? "Upgrade your plan to add more sites" : "https://client-site.com"}
          value={newUrl}
          onChange={(e) => setNewUrl(e.target.value)}
          className="flex-1 rounded-md border border-cyberborder bg-cyberbg px-3 py-2.5 text-sm text-cybertext placeholder-cybertext/30 focus:border-neon focus:outline-hidden transition-colors disabled:opacity-50"
        />
        <button
          type="submit"
          disabled={atCap}
          className="rounded-md bg-neon px-4 py-2.5 text-sm font-semibold text-cyberbg hover:opacity-90 shadow-glowsm transition-opacity disabled:opacity-50"
        >
          Add site
        </button>
      </form>
      {!loading && !listUnread && <AddManySites existing={targets.filter((t) => !theirs.has(t.id)).map((t) => t.target_url)} room={cap === null ? null : cap - (targets.length - theirs.size)} onAdded={(url) => void notifyRegister(url)} onDone={async () => void (await Promise.all([load(), clients && loadClients()]))} clients={choices} chooseClient={saveSiteClient} />}

      {error && <p className="mb-2 text-sm text-red-400">{error}</p>}
      {siteClients === null && (
        <p role="alert" className="mb-2 text-sm text-danger">
          Couldn&apos;t load your clients, so you can&apos;t choose whose each site is. Refresh the page to try again.
        </p>
      )}

      {loading ? (
        <p className="text-sm text-cybermuted">Loading…</p>
      ) : targets.length === 0 ? (
        <p className="text-sm text-cybermuted">No monitored sites yet — add one above.</p>
      ) : (
        <ul className="divide-y divide-cyberborder text-sm">
          {targets.map((t) => {
            const badge = uptime[normaliseMonitorUrl(t.target_url) ?? ""];
            return (
              <li key={t.id} className="py-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs text-neon/80">{t.target_url}</span>
                    {paused.has(t.id) && <span className="rounded-sm border border-cyberborder px-1.5 py-0.5 text-[11px] font-semibold text-warning">Paused</span>}
                    {badge && (
                      <span
                        className={`rounded-sm border border-cyberborder px-1.5 py-0.5 text-[11px] font-semibold ${badge.className}`}
                        title="From your UptimeRobot account (Integrations → Uptime monitoring)"
                      >
                        Uptime: {badge.text}
                      </span>
                    )}
                  </span>
                  {!theirs.has(t.id) && (
                    <button
                      onClick={() => removeTarget(t.id)}
                      className="text-xs text-cybermuted hover:text-red-400 transition-colors"
                    >
                      Remove
                    </button>
                  )}
                </div>
                {theirs.has(t.id) ? (
                  <p className="mt-1 text-[11px] text-cybermuted">Shared by a team you&apos;re on. Its owner looks after its settings.</p>
                ) : (
                  <>
                    {siteClients && siteClients.clients.length > 0 && <SiteClient targetUrl={t.target_url} known={siteClients} onChange={loadClients} />}
                    <SiteSignIn
                      monitoredTargetId={t.id}
                      status={authStatus[t.id] ?? null}
                      onChange={load}
                    />
                    <ScanProfileConfig
                      monitoredTargetId={t.id}
                      currentProfile={t.scan_profile ?? "full"}
                      onChange={load}
                    />
                    {frequency && t.id in frequency && <ScanFrequencyConfig targetUrl={t.target_url} everyDays={frequency[t.id]} onChange={load} />}
                    <ScanWindowConfig
                      targetUrl={t.target_url}
                      current={{ start: t.scan_window_start ?? null, end: t.scan_window_end ?? null, tz: t.scan_window_tz ?? null }}
                      onChange={load}
                    />
                    {neverVisit?.[t.id] && <NeverVisitConfig targetUrl={t.target_url} paths={neverVisit[t.id]} onChange={load} />}
                  </>
                )}
                {importance && (!theirs.has(t.id) || rightsFor(theirs.get(t.id) ?? null).siteImportance) && (
                  <CriticalityConfig
                    monitoredTargetId={t.id}
                    targetUrl={t.target_url}
                    current={importance[t.id] ?? { criticality: "normal", environment: null }}
                    onChange={load}
                  />
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

const ACTIVE = activeTestingEnabled();
const PROFILE_OPTIONS: Array<{ value: string; label: string; hint: string }> = [
  { value: "full", label: "Full", hint: ACTIVE ? "All extended tools" : "Every check that sends no attack input" },
  { value: "api", label: "API", hint: ACTIVE ? "Injection + active scanning + authenticated headers" : "Known flaws, exposed tokens and authenticated headers; no attack input" },
  { value: "cms", label: "CMS", hint: ACTIVE ? "WPScan/CMSmap + active scan + XSS" : "Known flaws and authenticated headers; no attack input" },
  { value: "osint", label: "OSINT", hint: "Subfinder, testssl.sh, Trivy, dependency/secret scanning" },
  { value: "exposure", label: "Exposure", hint: "Open ports, services and known misconfigurations; no test payloads" },
  { value: "safe", label: "Safe", hint: "Base passive checks only, no active tools" },
];

/**
 * Per-target scan profile selector (src/lib/scanProfiles.ts) — which of the
 * extended-tool suite's tools run on this target's scheduled scans.
 * Collapsed by default, same pattern as SiteSignIn.
 */
function ScanProfileConfig({
  monitoredTargetId,
  currentProfile,
  onChange,
}: {
  monitoredTargetId: string;
  currentProfile: string;
  onChange: () => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);

  async function setProfile(profile: string) {
    setBusy(true);
    setFailed(false);
    const { error } = await supabase.from("monitored_targets").update({ scan_profile: profile }).eq("id", monitoredTargetId);
    setBusy(false);
    if (error) {
      setFailed(true);
      return;
    }
    setOpen(false);
    await onChange();
  }

  const label = PROFILE_OPTIONS.find((p) => p.value === currentProfile)?.label ?? currentProfile;

  if (!open) {
    return (
      <button onClick={() => setOpen(true)} className="mt-1.5 flex items-center gap-1.5 text-[11px] text-cybermuted hover:text-neon transition-colors">
        <span className="rounded-full border border-cyberborder px-2 py-0.5 font-mono text-[10px]">{label}</span>
        scan profile
      </button>
    );
  }

  return (
    <div className="mt-2 space-y-2 rounded-md border border-cyberborder bg-cyberbg/50 p-3">
      <p className="text-[11px] text-cybertext/50">
        Choose which extended tools run on this target&apos;s scheduled scans.
      </p>
      {failed && (
        <p role="alert" className="text-xs text-danger">
          That didn&apos;t save, so scans still use the {label} profile. Please try again.
        </p>
      )}
      <div className="flex flex-wrap gap-1.5">
        {PROFILE_OPTIONS.map((p) => (
          <button
            key={p.value}
            disabled={busy}
            onClick={() => setProfile(p.value)}
            title={p.hint}
            className={`rounded-full px-2.5 py-0.5 text-[11px] font-mono border transition-colors disabled:opacity-50 ${
              currentProfile === p.value
                ? "bg-neon text-cyberbg border-neon"
                : "border-cyberborder text-cybertext/60 hover:border-neon hover:text-neon"
            }`}
          >
            {p.label}
          </button>
        ))}
      </div>
      <button
        type="button"
        onClick={() => setOpen(false)}
        className="rounded-md border border-cyberborder px-3 py-1.5 text-xs text-cybertext/60 hover:border-neon hover:text-neon transition-colors"
      >
        Cancel
      </button>
    </div>
  );
}

const CRITICALITY_LABEL: Record<Criticality, string> = { low: "Low", normal: "Normal", high: "High" };
const ENVIRONMENT_LABEL: Record<Environment, string> = { production: "Production", staging: "Staging", development: "Development", test: "Test" };

/**
 * Per-target criticality and environment (migration 067), which weight this
 * site's findings in the estate "fix this first" ranking (estatePriority.ts).
 * Saved through PUT /api/asset-register/site, the same write as the asset
 * register's own edit: it updates the host's asset and every monitored target
 * for that host, so both places show the same value. The account owner and
 * team admins may change it. Collapsed by default, same pattern as
 * ScanProfileConfig above.
 */
function CriticalityConfig({
  monitoredTargetId,
  targetUrl,
  current,
  onChange,
}: {
  monitoredTargetId: string;
  targetUrl: string;
  current: Importance;
  onChange: () => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [criticality, setCriticality] = useState<Criticality>(current.criticality);
  const [environment, setEnvironment] = useState<Environment | "">(current.environment ?? "");

  async function save() {
    setBusy(true);
    setError(null);
    let status = 0;
    try {
      const session = await getSession();
      const res = await fetch("/api/asset-register/site", {
        method: "PUT",
        headers: { "Content-Type": "application/json", ...(session ? { Authorization: `Bearer ${session.access_token}` } : {}) },
        body: JSON.stringify({ monitoredTargetId, criticality, environment: environment || null }),
      });
      status = res.status;
    } catch {
      status = 0;
    }
    setBusy(false);
    if (status !== 200) {
      setError(status === 403 ? "Only the account owner or a team admin can change this." : "Couldn't save. Please try again.");
      return;
    }
    setOpen(false);
    await onChange();
  }

  if (!open) {
    return (
      <button
        type="button"
        onClick={() => {
          setCriticality(current.criticality);
          setEnvironment(current.environment ?? "");
          setOpen(true);
        }}
        className="mt-1.5 flex items-center gap-1.5 text-[11px] text-cybermuted hover:text-neon transition-colors"
      >
        <span className="rounded-full border border-cyberborder px-2 py-0.5 font-mono text-[10px]">
          {CRITICALITY_LABEL[current.criticality]}
          {current.environment && ` · ${ENVIRONMENT_LABEL[current.environment]}`}
        </span>
        criticality
      </button>
    );
  }

  const selectClass = "h-8 rounded-md border border-cyberborder bg-cyberbg px-2 text-xs text-cybertext focus-visible:border-neon focus-visible:outline-hidden";
  const critId = `crit-${monitoredTargetId}`;
  const envId = `env-${monitoredTargetId}`;
  return (
    <div className="mt-2 space-y-2 rounded-md border border-cyberborder bg-cyberbg/50 p-3">
      <p className="text-[11px] text-cybermuted">
        How much this site matters. Findings on a high-criticality site rank higher in your &quot;fix this first&quot; list, and a
        non-production site ranks a little lower.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <label htmlFor={critId} className="flex flex-col gap-1 text-[11px] text-cybermuted">
          Criticality<span className="sr-only"> of {targetUrl}</span>
          <select id={critId} value={criticality} onChange={(e) => setCriticality(e.target.value as Criticality)} className={selectClass}>
            {CRITICALITIES.map((c) => (
              <option key={c} value={c}>
                {CRITICALITY_LABEL[c]}
              </option>
            ))}
          </select>
        </label>
        <label htmlFor={envId} className="flex flex-col gap-1 text-[11px] text-cybermuted">
          Environment<span className="sr-only"> of {targetUrl}</span>
          <select id={envId} value={environment} onChange={(e) => setEnvironment(e.target.value as Environment | "")} className={selectClass}>
            <option value="">Not set</option>
            {ENVIRONMENTS.map((env) => (
              <option key={env} value={env}>
                {ENVIRONMENT_LABEL[env]}
              </option>
            ))}
          </select>
        </label>
        <button
          type="button"
          disabled={busy}
          onClick={save}
          className="rounded-md bg-neon px-3 py-1.5 text-xs font-semibold text-cyberbg disabled:opacity-50"
        >
          {busy ? "Saving…" : "Save"}
        </button>
        <button
          type="button"
          onClick={() => setOpen(false)}
          className="rounded-md border border-cyberborder px-3 py-1.5 text-xs text-cybertext/60 hover:border-neon hover:text-neon transition-colors"
        >
          Cancel
        </button>
      </div>
      {error && (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
