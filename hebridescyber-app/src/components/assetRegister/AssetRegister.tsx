"use client";

// The asset register page (docs/ASSET-REGISTER.md §8.1, §8.5): one list of
// everything the account owns that we can see or that it told us about.
// Filters on indexed fields only, cursor pages of 50, a summary strip whose
// counts are links to their filter, and the mobile card pattern under md.
// Status and internet-facing are an icon plus words, never colour alone.
// Every value is rendered as text.

import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import { CircleHelp, CircleCheck, Archive, Globe, GlobeLock, TriangleAlert, ShieldCheck, Users, Ban } from "lucide-react";
import { SavedViews, savedKey, type ViewKey } from "@/components/SavedViews";
import { callApi, withAccount } from "@/components/threatWatch/api";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { Input, Label } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { CRITICALITY_LABELS, ENVIRONMENT_LABELS, KIND_LABELS, SOURCE_LABELS, STATUS_LABELS } from "@/lib/assetRegister/labels";
import type { AssetKind } from "@/lib/assetRegister/keys";
import { OWNERSHIP_LABELS, OWNERSHIP_STATES, type OwnershipState } from "@/lib/assetRegister/ownershipState";
import type { AssetStatus, SourceKind, StatusReason } from "@/lib/assetRegister/sync";
import type { EffectiveInternetFacing } from "@/lib/assetRegister/internetFacing";
import { DEFAULT_REGISTER_FILTERS, REGISTER_COLUMNS, STARTER_REGISTER_VIEWS, type RegisterColumn, type RegisterFilters, type RegisterViewSpec, type SavedRegisterView } from "@/lib/assetRegister/viewSpec";
import { AGENT_AVAILABLE } from "@/lib/deviceAgent/agentRelease";
import { downloadFile } from "@/lib/downloadFile";
import { cn } from "@/lib/utils";
import AssetBulkBar from "./AssetBulkBar";
import ImportAssets from "./ImportAssets";

export const REGISTER_PATH = "/dashboard/assets/register";

export type RegisterRow = {
  id: string;
  kind: AssetKind;
  asset_key: string;
  label: string;
  display_name: string | null;
  criticality: "low" | "normal" | "high";
  environment: "production" | "staging" | "development" | "test" | null;
  status: AssetStatus;
  status_reason: StatusReason | null;
  reappeared_at: string | null;
  responsible_label: string | null;
  last_seen_at: string | null;
  context_updated_at: string | null;
  seen_by: SourceKind[];
  internet_facing: EffectiveInternetFacing;
  /** Null for anything but a website. */
  ownership: OwnershipState | null;
  last_test: { on: string; retestedOn: string | null } | "unread" | null;
};

/** Only our own tests are known here, so "none" never means the site hasn't been tested. */
export const lastTestText = (test: RegisterRow["last_test"]): string => (test === "unread" ? "Couldn't be read" : test ? shortDate(test.on) : "None with us");

type Summary = { byKind: Partial<Record<AssetKind, number>>; unknown: number; unassigned: number; noCriticality: number };
type ListResponse = { assets: RegisterRow[]; nextCursor: string | null; summary: Summary | null; kinds: AssetKind[]; role: string; readOnly: boolean; kindsComplete: boolean };
type Account = { ownerId: string; email: string | null; role: string; own: boolean };

/** The list route's query string: ids and fixed values only (§14). */
export function registerQuery(f: RegisterFilters, account: string, cursor: string | null): string {
  const p = new URLSearchParams();
  if (account) p.set("account", account);
  for (const key of ["kind", "status", "criticality", "environment", "internet_facing", "ownership", "responsible", "seen_by", "last_seen_before"] as const) {
    if (f[key]) p.set(key, f[key]);
  }
  if (f.q.trim()) p.set("q", f.q.trim());
  if (f.sort !== "name") p.set("sort", f.sort);
  if (cursor) p.set("cursor", cursor);
  return p.toString();
}

const dateFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
export const shortDate = (iso: string | null): string => (iso ? dateFormat.format(new Date(iso)) : "Never");

const STATUS_ICON: Record<AssetStatus, typeof CircleCheck> = { active: CircleCheck, unknown: CircleHelp, retired: Archive };

/** Status as an icon plus a word (WCAG 1.4.1). */
export function StatusBadge({ status, reappeared }: { status: AssetStatus; reappeared?: boolean }) {
  const Icon = STATUS_ICON[status];
  return (
    <span className="inline-flex items-center gap-1.5 text-xs">
      <Icon className={cn("size-3.5", status === "unknown" ? "text-warning" : status === "retired" ? "text-cybermuted" : "text-neon")} aria-hidden="true" />
      <span className="text-cybertext">{STATUS_LABELS[status]}</span>
      {reappeared && (
        <span className="inline-flex items-center gap-1 rounded-full border border-warning/40 px-1.5 text-[11px] text-warning">
          <TriangleAlert className="size-3" aria-hidden="true" />
          Seen again
        </span>
      )}
    </span>
  );
}

/** Internet-facing as an icon plus Yes / No / Unknown, with the conflict marker. */
export function InternetFacingBadge({ value }: { value: EffectiveInternetFacing }) {
  const Icon = value.value === "yes" ? Globe : value.value === "no" ? GlobeLock : CircleHelp;
  const word = value.value === "yes" ? "Yes" : value.value === "no" ? "No" : "Unknown";
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-cybertext">
      <Icon className="size-3.5 text-cybermuted" aria-hidden="true" />
      {word}
      {value.conflict && (
        <span className="inline-flex items-center gap-1 text-warning" title="You marked this as not internet-facing, but a recent scan reached it from the internet.">
          <TriangleAlert className="size-3" aria-hidden="true" />
          <span>Conflict</span>
        </span>
      )}
    </span>
  );
}

const OWNERSHIP_ICON: Record<OwnershipState, typeof CircleCheck> = { confirmed: ShieldCheck, ours: CircleCheck, third_party: Users, excluded: Ban, undecided: CircleHelp };

/** Whose a website is, as an icon plus words. */
export function OwnershipBadge({ state }: { state: OwnershipState }) {
  const Icon = OWNERSHIP_ICON[state];
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-cybertext">
      <Icon className={cn("size-3.5", state === "confirmed" ? "text-neon" : state === "undecided" ? "text-warning" : "text-cybermuted")} aria-hidden="true" />
      {OWNERSHIP_LABELS[state]}
    </span>
  );
}

const COLUMNS: ReadonlyArray<{ key: RegisterColumn; label: string }> = [
  { key: "kind", label: "Kind" },
  { key: "responsible", label: "Owner" },
  { key: "criticality", label: "Criticality" },
  { key: "environment", label: "Environment" },
  { key: "internet", label: "Internet-facing" },
  { key: "ownership", label: "Whose it is" },
  { key: "status", label: "Status" },
  { key: "findings", label: "Open findings" },
  { key: "last_seen", label: "Last seen" },
  { key: "last_test", label: "Last penetration test" },
  { key: "seen_by", label: "Seen by" },
];

const selectClass =
  "h-10 min-w-[9rem] rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-solid focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-neon";

function FilterSelect<T extends string>({ id, label, value, onChange, options }: { id: string; label: string; value: T; onChange: (v: T) => void; options: Array<[T, string]> }) {
  return (
    <div className="flex flex-col gap-1">
      <Label htmlFor={id}>{label}</Label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value as T)} className={selectClass}>
        {options.map(([v, l]) => (
          <option key={v} value={v}>
            {l}
          </option>
        ))}
      </select>
    </div>
  );
}

const NO_SELECTION: ReadonlyMap<string, string> = new Map();

const detailHref = (id: string, account: string) => `${REGISTER_PATH}/${id}${account ? `?account=${encodeURIComponent(account)}` : ""}`;

export default function AssetRegister({ token, initialAccount = "", initialSeenBy = "", agentAvailable = AGENT_AVAILABLE }: { token: string | null; initialAccount?: string; /** From a link: starts the list filtered to one source. */ initialSeenBy?: string; agentAvailable?: boolean }) {
  const [filters, setFilters] = useState<RegisterFilters>(() => {
    const known = Object.hasOwn(SOURCE_LABELS, initialSeenBy);
    return known ? { ...DEFAULT_REGISTER_FILTERS, seen_by: initialSeenBy as SourceKind } : DEFAULT_REGISTER_FILTERS;
  });
  const [search, setSearch] = useState("");
  const [account, setAccount] = useState(initialAccount);
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [rows, setRows] = useState<RegisterRow[]>([]);
  const [meta, setMeta] = useState<Omit<ListResponse, "assets"> | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hidden, setHidden] = useState<ReadonlySet<RegisterColumn>>(new Set());
  const [counts, setCounts] = useState<Record<string, number> | null>(null);
  const [announce, setAnnounce] = useState("");
  const [exporting, setExporting] = useState(false);
  const [exportFailed, setExportFailed] = useState(false);
  const [importing, setImporting] = useState(false);
  /** Counts imports and bulk changes, so the list loads again after one. */
  const [saves, setSaves] = useState(0);
  /** Selected asset ids, with the name shown for each. */
  const [selected, setSelected] = useState(NO_SELECTION);

  // The view the list was opened from. Null views = they couldn't be read.
  const [views, setViews] = useState<SavedRegisterView[] | null>([]);
  const [viewKey, setViewKey] = useState<ViewKey>("");
  const spec: RegisterViewSpec = { filters, columns: REGISTER_COLUMNS.filter((c) => !hidden.has(c)) };
  const [opened, setOpened] = useState<RegisterViewSpec>(spec);
  /** Their default view opens once, and never over something they chose or were linked to. */
  const mayOpenDefault = useRef(filters.seen_by === "");

  const set = <K extends keyof RegisterFilters>(key: K, value: RegisterFilters[K]) => {
    mayOpenDefault.current = false;
    setFilters((f) => ({ ...f, [key]: value }));
  };

  function openView(key: ViewKey, next: RegisterViewSpec) {
    mayOpenDefault.current = false;
    setViewKey(key);
    setOpened(next);
    setFilters(next.filters);
    setSearch(next.filters.q);
    setHidden(new Set(REGISTER_COLUMNS.filter((c) => !next.columns.includes(c))));
  }

  function switchAccount(value: string) {
    mayOpenDefault.current = false;
    setAccount(value);
    // The filters stay as they are, but another account's views don't.
    setViews([]);
    setViewKey("");
    setOpened(spec);
  }

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    callApi<{ views?: SavedRegisterView[] }>(token, withAccount("/api/asset-register/views", account || undefined)).then((r) => {
      if (cancelled) return;
      const list = r.ok && Array.isArray(r.body.views) ? r.body.views : null;
      setViews(list);
      const first = list?.find((v) => v.isDefault && v.broken === null);
      if (first && mayOpenDefault.current) openView(savedKey(first.id), { filters: first.filters, columns: first.columns });
    });
    return () => {
      cancelled = true;
    };
  }, [token, account]);

  // Accounts this person can read: their own, then any team they're on.
  useEffect(() => {
    if (!token) return;
    fetch("/api/findings/accounts", { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => (res.ok ? res.json() : null))
      .then((body: { accounts?: Account[] } | null) => {
        if (Array.isArray(body?.accounts)) setAccounts(body.accounts);
      })
      .catch(() => {});
  }, [token]);

  // Open findings per host, from the estate map (the caller's own account only).
  useEffect(() => {
    if (!token || account) return;
    fetch("/api/estate/map", { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => (res.ok ? res.json() : null))
      .then((body: { domains?: Array<{ hosts: Array<{ host: string; openFindings: Record<string, number> }> }> } | null) => {
        if (!body?.domains) return;
        const map: Record<string, number> = {};
        for (const d of body.domains) for (const h of d.hosts) map[h.host] = Object.values(h.openFindings).reduce((a, b) => a + b, 0);
        setCounts(map);
      })
      .catch(() => {});
  }, [token, account]);

  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    // A hidden asset must never be changed: a new list starts with nothing selected.
    setSelected(NO_SELECTION);
    fetch(`/api/asset-register?${registerQuery(filters, account, null)}`, { headers: { Authorization: `Bearer ${token}` }, signal: controller.signal })
      .then(async (res) => {
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.error ?? "Could not load your asset register.");
        const { assets, ...rest } = body as ListResponse;
        setRows(assets);
        setMeta(rest);
        setAnnounce(`${assets.length}${rest.nextCursor ? "+" : ""} asset${assets.length === 1 ? "" : "s"} shown.`);
      })
      .catch((err: Error) => {
        if (err.name !== "AbortError") setError(err.message);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [token, filters, account, saves]);

  async function loadMore() {
    if (!token || !meta?.nextCursor) return;
    setLoadingMore(true);
    try {
      const res = await fetch(`/api/asset-register?${registerQuery(filters, account, meta.nextCursor)}`, { headers: { Authorization: `Bearer ${token}` } });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? "Could not load more.");
      const next = body as ListResponse;
      setRows((r) => [...r, ...next.assets]);
      setMeta((m) => (m ? { ...m, nextCursor: next.nextCursor } : m));
      setAnnounce(`${next.assets.length} more loaded.`);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoadingMore(false);
    }
  }

  async function exportCsv() {
    if (!token) return;
    setExporting(true);
    setExportFailed(false);
    const query = registerQuery(filters, account, null);
    const ok = await downloadFile(`/api/asset-register?${query ? `${query}&` : ""}format=csv`, token, "asset-register.csv");
    setExporting(false);
    setExportFailed(!ok);
  }

  const kinds = meta?.kinds ?? ["web_host"];
  // A shared view can filter on a kind its reader can't see: say so rather than show "All kinds" over an empty list.
  const kindOptions = filters.kind && !kinds.includes(filters.kind) ? [...kinds, filters.kind] : kinds;
  const show = (c: RegisterColumn) => !hidden.has(c);
  const summary = meta?.summary ?? null;
  const canEdit = Boolean(token && meta && !meta.readOnly);
  const nameOf = (r: RegisterRow) => r.display_name ?? r.label;
  const toggle = (r: RegisterRow) =>
    setSelected((s) => {
      const next = new Map(s);
      if (!next.delete(r.id)) next.set(r.id, nameOf(r));
      return next;
    });
  const allSelected = rows.length > 0 && rows.every((r) => selected.has(r.id));
  const selectBox = (r: RegisterRow) => (
    <label className="inline-flex size-6 items-center justify-center">
      <input type="checkbox" className="size-4 accent-neon" aria-label={`Select ${nameOf(r)}`} checked={selected.has(r.id)} onChange={() => toggle(r)} />
    </label>
  );
  const filtered = useMemo(() => JSON.stringify(filters) !== JSON.stringify(DEFAULT_REGISTER_FILTERS), [filters]);

  return (
    <div className="space-y-4">
      <p className="sr-only" role="status" aria-live="polite">
        {announce}
      </p>

      {accounts.length > 1 && (
        <div className="flex flex-col gap-1 sm:max-w-xs">
          <Label htmlFor="register-account">Account</Label>
          <select id="register-account" value={account} onChange={(e) => switchAccount(e.target.value)} className={selectClass}>
            {accounts.map((a) => (
              <option key={a.ownerId} value={a.own ? "" : a.ownerId}>
                {a.own ? "Your account" : `${a.email ?? "Team account"} (${a.role})`}
              </option>
            ))}
          </select>
        </div>
      )}

      {token && (
        <SavedViews<RegisterViewSpec, SavedRegisterView>
          key={`views:${account}`}
          api="/api/asset-register/views"
          allLabel="All assets"
          starters={STARTER_REGISTER_VIEWS}
          specOf={(s) => ({ filters: s.filters, columns: s.columns })}
          cleared={(s) => ({ ...s, filters: DEFAULT_REGISTER_FILTERS })}
          token={token}
          account={account || undefined}
          views={views}
          current={viewKey}
          changed={JSON.stringify(spec) !== JSON.stringify(opened)}
          spec={spec}
          canShare={!account || ["owner", "admin", "developer"].includes(accounts.find((a) => a.ownerId === account)?.role ?? "")}
          onOpen={openView}
          onViews={setViews}
        />
      )}

      {summary && (
        <nav aria-label="Register summary" className="flex flex-wrap gap-2">
          {kinds.map((k) => (
            <Button key={k} size="sm" variant="secondary" aria-pressed={filters.kind === k} onClick={() => set("kind", filters.kind === k ? "" : k)}>
              {KIND_LABELS[k]}: {summary.byKind[k] ?? 0}
            </Button>
          ))}
          <Button size="sm" variant="secondary" aria-pressed={filters.status === "unknown"} onClick={() => set("status", filters.status === "unknown" ? "" : "unknown")}>
            Unknown: {summary.unknown}
          </Button>
          <Button size="sm" variant="secondary" aria-pressed={filters.responsible === "unassigned"} onClick={() => set("responsible", filters.responsible === "unassigned" ? "" : "unassigned")}>
            Unassigned: {summary.unassigned}
          </Button>
          <span className="inline-flex h-8 items-center px-1 text-xs text-cybermuted">No criticality set: {summary.noCriticality}</span>
        </nav>
      )}

      <Card className="space-y-3 p-4">
        <form
          role="search"
          aria-label="Search the register"
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            set("q", search);
          }}
        >
          <div className="flex flex-col gap-1">
            <Label htmlFor="register-q">Name starts with</Label>
            <Input id="register-q" value={search} maxLength={100} onChange={(e) => setSearch(e.target.value)} className="w-56" />
          </div>
          <Button type="submit" size="md" variant="secondary">
            Search
          </Button>
          {filtered && (
            <Button
              type="button"
              variant="ghost"
              onClick={() => {
                mayOpenDefault.current = false;
                setSearch("");
                setFilters(DEFAULT_REGISTER_FILTERS);
              }}
            >
              Clear filters
            </Button>
          )}
        </form>
        <div className="flex flex-wrap gap-3">
          <FilterSelect id="f-kind" label="Kind" value={filters.kind} onChange={(v) => set("kind", v)} options={[["", "All kinds"], ...kindOptions.map((k) => [k, KIND_LABELS[k]] as [AssetKind, string])]} />
          <FilterSelect id="f-status" label="Status" value={filters.status} onChange={(v) => set("status", v)} options={[["", "Active and unknown"], ["active", "Active"], ["unknown", "Unknown"], ["retired", "Retired"]]} />
          <FilterSelect id="f-crit" label="Criticality" value={filters.criticality} onChange={(v) => set("criticality", v)} options={[["", "Any"], ["high", "High"], ["normal", "Normal"], ["low", "Low"]]} />
          <FilterSelect
            id="f-env"
            label="Environment"
            value={filters.environment}
            onChange={(v) => set("environment", v)}
            options={[["", "Any"], ["production", "Production"], ["staging", "Staging"], ["development", "Development"], ["test", "Test"], ["none", "Not set"]]}
          />
          <FilterSelect id="f-net" label="Internet-facing" value={filters.internet_facing} onChange={(v) => set("internet_facing", v)} options={[["", "Any"], ["yes", "Yes"], ["no", "No"], ["unknown", "Unknown"]]} />
          <FilterSelect id="f-whose" label="Whose it is" value={filters.ownership} onChange={(v) => set("ownership", v)} options={[["", "Any"], ...OWNERSHIP_STATES.map((s) => [s, OWNERSHIP_LABELS[s]] as [OwnershipState, string])]} />
          <FilterSelect id="f-owner" label="Owner" value={filters.responsible} onChange={(v) => set("responsible", v)} options={[["", "Anyone"], ["me", "Mine"], ["unassigned", "Unassigned"]]} />
          <FilterSelect
            id="f-seen"
            label="Seen by"
            value={filters.seen_by}
            onChange={(v) => set("seen_by", v)}
            options={[["", "Any source"], ["monitored_target", "Monitored sites"], ["scan_inventory", "Scans"], ["easm", "Certificate transparency"], ["agent_device", "Device agent"], ["kit_item", "Office kit list"], ["cloud_account", "Cloud accounts"]]}
          />
          <div className="flex flex-col gap-1">
            <Label htmlFor="f-before">Last seen before</Label>
            <Input id="f-before" type="date" value={filters.last_seen_before} onChange={(e) => set("last_seen_before", e.target.value)} className="w-40" />
          </div>
          <FilterSelect id="f-sort" label="Sort by" value={filters.sort} onChange={(v) => set("sort", v)} options={[["name", "Name"], ["criticality", "Criticality"], ["last_seen", "Last seen"]]} />
        </div>
        <details className="text-sm">
          <summary className="cursor-pointer text-cybermuted hover:text-cybertext">Show or hide columns</summary>
          <fieldset className="mt-2 flex flex-wrap gap-x-4 gap-y-2">
            <legend className="sr-only">Columns</legend>
            {COLUMNS.map((c) => (
              <label key={c.key} className="inline-flex min-h-6 items-center gap-2 text-cybertext">
                <input
                  type="checkbox"
                  className="size-4 accent-neon"
                  checked={show(c.key)}
                  onChange={() => {
                    mayOpenDefault.current = false;
                    setHidden((h) => {
                      const next = new Set(h);
                      if (next.has(c.key)) next.delete(c.key);
                      else next.add(c.key);
                      return next;
                    });
                  }}
                />
                {c.label}
              </label>
            ))}
          </fieldset>
        </details>
      </Card>

      {meta && !meta.kindsComplete && <Alert variant="warning">We couldn&apos;t check your plan for devices and office kit, so they aren&apos;t shown. Please try again shortly.</Alert>}
      {error && <Alert variant="danger">{error}</Alert>}

      {token && meta && !meta.readOnly && (importing ? (
        <ImportAssets key={`import:${account}`} token={token} account={account} onSaved={() => setSaves((n) => n + 1)} onClose={() => setImporting(false)} />
      ) : (
        <Button size="sm" variant="secondary" onClick={() => setImporting(true)}>
          Import a list
        </Button>
      ))}

      {loading ? (
        <div className="space-y-2" aria-busy="true">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
        </div>
      ) : !error && rows.length === 0 ? (
        filtered ? (
          <EmptyState title="No assets match these filters" description="Try clearing a filter." />
        ) : (
          <EmptyState
            title="Nothing here yet"
            description={
              <>
                Add a site to monitor on the <Link className="text-neon underline" href="/dashboard/assets">Assets page</Link>{agentAvailable ? ", list your " : " or list your "}
                <Link className="text-neon underline" href="/dashboard/cyber-essentials/kit">office kit</Link>
                {agentAvailable && (
                  <>
                    , or install the <Link className="text-neon underline" href="/dashboard/cyber-essentials/devices">device agent</Link>
                  </>
                )}
                .
              </>
            }
          />
        )
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-end gap-3">
            {canEdit && (
              <label className="mr-auto inline-flex min-h-6 items-center gap-2 text-sm text-cybertext">
                <input type="checkbox" className="size-4 accent-neon" checked={allSelected} onChange={() => setSelected(allSelected ? NO_SELECTION : new Map(rows.map((r) => [r.id, nameOf(r)])))} />
                Select all {rows.length} shown
              </label>
            )}
            {exportFailed && (
              <p role="alert" className="text-sm text-danger">
                The list couldn&apos;t be downloaded. Try again in a minute.
              </p>
            )}
            <Button size="sm" variant="secondary" onClick={() => void exportCsv()} disabled={exporting}>
              {exporting ? "Preparing…" : filtered ? "Download these as CSV" : "Download CSV"}
            </Button>
          </div>

          {/* Desktop: a table. */}
          <div className="hidden overflow-x-auto rounded-xl border border-cyberborder md:block">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Your assets</caption>
              <thead className="border-b border-cyberborder bg-cyberpanel text-xs text-cybermuted">
                <tr>
                  {canEdit && (
                    <th scope="col" className="py-2 pl-3">
                      <span className="sr-only">Select</span>
                    </th>
                  )}
                  <th scope="col" className="px-3 py-2 font-medium">
                    Name
                  </th>
                  {COLUMNS.filter((c) => show(c.key)).map((c) => (
                    <th key={c.key} scope="col" className="px-3 py-2 font-medium">
                      {c.label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-cyberborder">
                {rows.map((r) => (
                  <tr key={r.id} className="align-top">
                    {canEdit && <td className="py-2 pl-3">{selectBox(r)}</td>}
                    <th scope="row" className="px-3 py-2 font-normal">
                      <Link href={detailHref(r.id, account)} className="inline-flex min-h-6 items-center font-mono text-xs text-neon hover:underline">
                        {r.display_name ?? r.label}
                      </Link>
                      {r.display_name && <span className="block font-mono text-[11px] text-cybermuted">{r.label}</span>}
                    </th>
                    {show("kind") && <td className="px-3 py-2 text-xs text-cybertext">{KIND_LABELS[r.kind]}</td>}
                    {show("responsible") && <td className="px-3 py-2 text-xs text-cybertext">{r.responsible_label ?? <span className="text-cybermuted">Unassigned</span>}</td>}
                    {show("criticality") && <td className="px-3 py-2 text-xs text-cybertext">{CRITICALITY_LABELS[r.criticality]}</td>}
                    {show("environment") && <td className="px-3 py-2 text-xs text-cybertext">{r.environment ? ENVIRONMENT_LABELS[r.environment] : <span className="text-cybermuted">Not set</span>}</td>}
                    {show("internet") && (
                      <td className="px-3 py-2">
                        <InternetFacingBadge value={r.internet_facing} />
                      </td>
                    )}
                    {show("ownership") && <td className="px-3 py-2">{r.ownership ? <OwnershipBadge state={r.ownership} /> : <span className="text-cybermuted">—</span>}</td>}
                    {show("status") && (
                      <td className="px-3 py-2">
                        <StatusBadge status={r.status} reappeared={Boolean(r.reappeared_at)} />
                      </td>
                    )}
                    {show("findings") && (
                      <td className="px-3 py-2 text-xs text-cybertext">{r.kind === "web_host" && counts && r.asset_key in counts ? counts[r.asset_key] : <span className="text-cybermuted">—</span>}</td>
                    )}
                    {show("last_seen") && <td className="px-3 py-2 text-xs text-cybertext">{shortDate(r.last_seen_at)}</td>}
                    {show("last_test") && <td className="px-3 py-2 text-xs text-cybertext">{r.kind === "web_host" ? lastTestText(r.last_test) : <span className="text-cybermuted">—</span>}</td>}
                    {show("seen_by") && <td className="px-3 py-2 text-xs text-cybermuted">{r.seen_by.map((s) => SOURCE_LABELS[s]).join(", ") || "—"}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Phone: cards, name, kind and status first. */}
          <ul className="space-y-2 md:hidden">
            {rows.map((r) => (
              <li key={r.id} className="rounded-xl border border-cyberborder bg-cyberpanel p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  {canEdit && selectBox(r)}
                  <Link href={detailHref(r.id, account)} className="inline-flex min-h-6 items-center font-mono text-sm text-neon hover:underline">
                    {r.display_name ?? r.label}
                  </Link>
                  <span className="text-xs text-cybermuted">{KIND_LABELS[r.kind]}</span>
                  <StatusBadge status={r.status} reappeared={Boolean(r.reappeared_at)} />
                </div>
                <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
                  <dt className="text-cybermuted">Owner</dt>
                  <dd className="text-cybertext">{r.responsible_label ?? "Unassigned"}</dd>
                  <dt className="text-cybermuted">Criticality</dt>
                  <dd className="text-cybertext">{CRITICALITY_LABELS[r.criticality]}</dd>
                  <dt className="text-cybermuted">Internet-facing</dt>
                  <dd>
                    <InternetFacingBadge value={r.internet_facing} />
                  </dd>
                  {r.ownership && (
                    <>
                      <dt className="text-cybermuted">Whose it is</dt>
                      <dd>
                        <OwnershipBadge state={r.ownership} />
                      </dd>
                    </>
                  )}
                  <dt className="text-cybermuted">Last seen</dt>
                  <dd className="text-cybertext">{shortDate(r.last_seen_at)}</dd>
                  {r.kind === "web_host" && (
                    <>
                      <dt className="text-cybermuted">Last penetration test</dt>
                      <dd className="text-cybertext">{lastTestText(r.last_test)}</dd>
                    </>
                  )}
                </dl>
              </li>
            ))}
          </ul>

          {meta?.nextCursor && (
            <Button variant="secondary" onClick={loadMore} disabled={loadingMore}>
              {loadingMore ? "Loading…" : "Load 50 more"}
            </Button>
          )}
        </>
      )}

      {token && canEdit && <AssetBulkBar key={`bulk:${account}`} token={token} account={account} selected={selected} onClear={() => setSelected(NO_SELECTION)} onDone={() => setSaves((n) => n + 1)} />}
    </div>
  );
}
