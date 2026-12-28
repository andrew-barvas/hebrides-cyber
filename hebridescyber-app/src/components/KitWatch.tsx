"use client";

// Kit Watch: the office kit a customer runs (routers, firewalls, NAS, CCTV,
// operating systems, business software), checked against CISA's
// known-exploited list and end-of-life dates. Alerts only for those two;
// "no known actively exploited issues" is the strongest thing it ever says.
import Link from "next/link";
import { useCallback, useEffect, useId, useMemo, useState } from "react";
import { Router } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { Input, Label } from "@/components/ui/input";
import { StatCard } from "@/components/ui/stat-card";
import { AGENT_AVAILABLE } from "@/lib/deviceAgent/agentRelease";
import { cn } from "@/lib/utils";

type CatalogueEntry = {
  id: string;
  name: string;
  vendor: string;
  category: string;
  checks: { kev: boolean; eol: boolean };
  model: { label: string; placeholder: string } | null;
  version: { label: string; placeholder: string; hint: string };
  notChecked: string | null;
  cloud: boolean;
};

export type KitAlert = {
  id: string;
  cveId: string;
  confidence: "affected" | "possibly_affected";
  vulnerabilityName: string | null;
  ransomware: boolean;
  kevDateAdded: string | null;
  matchedAt: string;
  detectedVersion: string | null;
  state: "open" | "overdue" | "patched" | "patched_late";
  daysOpen: number;
  daysToPatch: number | null;
  patchedOn: string | null;
  note: string | null;
  clearedAt: string | null;
  why: string;
  steps: string[];
};

export type KitItem = {
  id: string;
  name: string;
  product: string;
  catalogueId: string | null;
  categoryLabel: string;
  otherName: string | null;
  label: string | null;
  model: string | null;
  version: string | null;
  quantity: number;
  checkStatus: string;
  checkNote: string | null;
  checkedAt: string | null;
  eol: { product: string; cycle: string; state: "supported" | "approaching" | "unsupported"; eolDate: string | null } | null;
  alerts: KitAlert[];
};

type DeviceGroup = { os: string; count: number; kevCves: string[] | null; osEol: { cycle: string; state: string; eolDate: string | null } | null; failing: number; neverReported: number; unchecked: number };

type View = {
  enabled: boolean;
  items: KitItem[];
  devices: { total: number; groups: DeviceGroup[] };
  evidence: { itemsTracked: number; openAlerts: number; overdueAlerts: number; patchedInWindow: number; patchedLate: number; medianDaysToPatch: number | null; unsupportedItems: number; approachingItems: number };
  kevAvailable: boolean;
  catalogue: CatalogueEntry[];
  categories: Array<{ id: string; label: string }>;
};

const OTHER = "__other__";
const selectClass = "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus-visible:outline-2 focus-visible:outline-neon";

const date = (iso: string | null) => (iso ? new Date(iso.length === 10 ? `${iso}T00:00:00Z` : iso).toLocaleDateString("en-GB", { timeZone: "UTC" }) : "—");
const today = () => new Date().toISOString().slice(0, 10);
const days = (n: number) => `${n} day${n === 1 ? "" : "s"}`;

/** The one-line status an item shows. Never "safe" or "secure". */
export function itemStatus(item: KitItem): { label: string; tone: string } {
  const open = item.alerts.filter((a) => a.state === "open" || a.state === "overdue");
  if (open.length > 0) return { label: `${open.length} actively exploited flaw${open.length === 1 ? "" : "s"}`, tone: "border-danger/40 bg-danger/10 text-danger" };
  if (item.eol?.state === "unsupported") return { label: "Past end of life", tone: "border-danger/40 bg-danger/10 text-danger" };
  switch (item.checkStatus) {
    case "checked":
      if (item.eol?.state === "approaching") return { label: `End of life ${date(item.eol.eolDate)}`, tone: "border-warning/40 bg-warning/10 text-warning" };
      return { label: "No known actively exploited issues", tone: "border-neon/40 bg-neon/10 text-neon" };
    case "version_needed":
      return { label: "Needs more detail", tone: "border-warning/40 text-warning" };
    case "model_unknown":
      return { label: "Check the model", tone: "border-warning/40 text-warning" };
    case "not_checked":
      return { label: "Listed, not checked automatically", tone: "border-cyberborder text-cybermuted" };
    default:
      return { label: "Check pending", tone: "border-cyberborder text-cybermuted" };
  }
}

function AlertCard({ alert, onSave, busy }: { alert: KitAlert; onSave: (id: string, body: Record<string, unknown>) => Promise<void>; busy: boolean }) {
  const ids = useId();
  const [open, setOpen] = useState(false);
  const [patchedOn, setPatchedOn] = useState(today());
  const [version, setVersion] = useState("");
  const [note, setNote] = useState("");
  const fixed = alert.daysToPatch !== null;
  return (
    <li className="rounded-lg border border-cyberborder bg-cyberpanel p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-sm font-medium text-cybertext">
            <a className="text-neon hover:underline" href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(alert.cveId)}`} target="_blank" rel="noreferrer">
              {alert.cveId}
            </a>
            {alert.vulnerabilityName ? `: ${alert.vulnerabilityName}` : ""}
          </p>
          <p className="text-xs text-cybermuted">
            {alert.confidence === "affected" ? "Affected" : "Possibly affected: check your version"}
            {alert.kevDateAdded ? ` · on CISA's known-exploited list since ${date(alert.kevDateAdded)}` : ""}
            {alert.ransomware ? " · used in ransomware campaigns" : ""}
          </p>
        </div>
        <span
          className={cn(
            "rounded-full border px-2 py-0.5 text-xs font-medium",
            alert.state === "overdue" ? "border-danger/40 bg-danger/10 text-danger" : alert.state === "open" ? "border-warning/40 bg-warning/10 text-warning" : alert.state === "patched" ? "border-neon/40 bg-neon/10 text-neon" : "border-warning/40 text-warning"
          )}
        >
          {alert.state === "overdue"
            ? `Open ${days(alert.daysOpen)}: past the 14-day rule`
            : alert.state === "open"
              ? `Open ${days(alert.daysOpen)} of 14`
              : `Updated in ${days(alert.daysToPatch!)}${alert.state === "patched_late" ? " (over 14)" : ""}`}
        </span>
      </div>
      <p className="mt-2 text-sm text-cybertext">{alert.why}</p>
      {fixed ? (
        <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-cybermuted">
          <span>
            {alert.patchedOn ? `You marked it updated on ${date(alert.patchedOn)}` : `Cleared on ${date(alert.clearedAt)}: the version on record is out of the vulnerable range`}
            {alert.note ? ` · "${alert.note}"` : ""} · {days(alert.daysToPatch!)} from alert to update
          </span>
          {alert.patchedOn && (
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => onSave(alert.id, { patchedOn: null })}>
              Undo
            </Button>
          )}
        </div>
      ) : (
        <>
          <p className="mt-2 font-mono text-xs uppercase tracking-wide text-cybermuted">What to do</p>
          <ol className="mt-1 list-decimal space-y-1 pl-5 text-sm text-cybertext">
            {alert.steps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
          {!open ? (
            <Button size="sm" className="mt-3" onClick={() => setOpen(true)}>
              Mark updated
            </Button>
          ) : (
            <form
              className="mt-3 grid gap-2 sm:grid-cols-3"
              onSubmit={(e) => {
                e.preventDefault();
                void onSave(alert.id, { patchedOn, version: version || undefined, note: note || undefined });
              }}
            >
              <div>
                <Label htmlFor={`${ids}-date`}>Updated on</Label>
                <Input id={`${ids}-date`} type="date" value={patchedOn} max={today()} onChange={(e) => setPatchedOn(e.target.value)} required />
              </div>
              <div>
                <Label htmlFor={`${ids}-version`}>New version (optional)</Label>
                <Input id={`${ids}-version`} value={version} maxLength={60} onChange={(e) => setVersion(e.target.value)} />
              </div>
              <div>
                <Label htmlFor={`${ids}-note`}>Note (optional)</Label>
                <Input id={`${ids}-note`} value={note} maxLength={500} placeholder="Updated by our IT provider" onChange={(e) => setNote(e.target.value)} />
              </div>
              <div className="flex gap-2 sm:col-span-3">
                <Button type="submit" size="sm" disabled={busy || !patchedOn}>
                  {busy ? "Saving…" : "Save"}
                </Button>
                <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)}>
                  Cancel
                </Button>
              </div>
            </form>
          )}
        </>
      )}
    </li>
  );
}

function ItemCard({ item, entry, busy, onSaveAlert, onSaveItem, onDelete }: {
  item: KitItem;
  entry: CatalogueEntry | null;
  busy: boolean;
  onSaveAlert: (id: string, body: Record<string, unknown>) => Promise<void>;
  onSaveItem: (id: string, body: Record<string, unknown>) => Promise<void>;
  onDelete: (id: string) => Promise<void>;
}) {
  const ids = useId();
  const [editing, setEditing] = useState(false);
  const [version, setVersion] = useState(item.version ?? "");
  const [model, setModel] = useState(item.model ?? "");
  const status = itemStatus(item);
  const fixedAlerts = item.alerts.filter((a) => a.daysToPatch !== null);
  const openAlerts = item.alerts.filter((a) => a.daysToPatch === null);
  return (
    <li className="rounded-xl border border-cyberborder bg-cyberbg p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="font-medium text-cybertext">
            {item.name}
            {item.quantity > 1 ? <span className="text-cybermuted"> ×{item.quantity}</span> : null}
          </p>
          <p className="text-xs text-cybermuted">
            {item.categoryLabel}
            {item.label ? ` · ${item.product}` : ""}
            {" · "}
            {item.version ? `version ${item.version}` : "no version given"}
            {item.checkedAt ? ` · checked ${date(item.checkedAt)}` : ""}
          </p>
          {item.eol && item.eol.state !== "supported" && (
            <p className={cn("mt-1 text-xs", item.eol.state === "unsupported" ? "text-danger" : "text-warning")}>
              {item.eol.state === "unsupported"
                ? `${item.eol.cycle} stopped getting security updates${item.eol.eolDate ? ` on ${date(item.eol.eolDate)}` : ""}. Plan to replace or upgrade it: Cyber Essentials doesn't allow unsupported software.`
                : `${item.eol.cycle} stops getting security updates on ${date(item.eol.eolDate)}. Plan the upgrade now.`}
            </p>
          )}
          {item.checkNote && <p className="mt-1 text-xs text-cybermuted">{item.checkNote}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className={cn("rounded-full border px-2 py-0.5 text-xs font-medium", status.tone)}>{status.label}</span>
          <Button size="sm" variant="ghost" onClick={() => setEditing((v) => !v)} aria-expanded={editing}>
            {editing ? "Close" : "Edit"}
          </Button>
          <Button size="sm" variant="danger" disabled={busy} onClick={() => onDelete(item.id)}>
            Remove
          </Button>
        </div>
      </div>

      {editing && (
        <form
          className="mt-3 grid gap-2 border-t border-cyberborder pt-3 sm:grid-cols-3"
          onSubmit={async (e) => {
            e.preventDefault();
            await onSaveItem(item.id, entry?.model ? { version, model } : { version });
            setEditing(false);
          }}
        >
          {entry?.model && (
            <div>
              <Label htmlFor={`${ids}-model`}>{entry.model.label}</Label>
              <Input id={`${ids}-model`} value={model} maxLength={60} placeholder={entry.model.placeholder} onChange={(e) => setModel(e.target.value)} />
            </div>
          )}
          <div>
            <Label htmlFor={`${ids}-version`}>{entry?.version.label ?? "Version"}</Label>
            <Input id={`${ids}-version`} value={version} maxLength={60} placeholder={entry?.version.placeholder} onChange={(e) => setVersion(e.target.value)} />
          </div>
          <div className="flex items-end">
            <Button type="submit" size="sm" disabled={busy}>
              {busy ? "Checking…" : "Save and check"}
            </Button>
          </div>
          {entry && <p className="text-xs text-cybermuted sm:col-span-3">{entry.version.hint}</p>}
        </form>
      )}

      {openAlerts.length > 0 && (
        <ul className="mt-3 space-y-2" aria-label={`Alerts for ${item.name}`}>
          {openAlerts.map((a) => (
            <AlertCard key={a.id} alert={a} onSave={onSaveAlert} busy={busy} />
          ))}
        </ul>
      )}
      {fixedAlerts.length > 0 && (
        <details className="mt-3">
          <summary className="cursor-pointer text-xs text-cybermuted">Patch history ({fixedAlerts.length})</summary>
          <ul className="mt-2 space-y-2">
            {fixedAlerts.map((a) => (
              <AlertCard key={a.id} alert={a} onSave={onSaveAlert} busy={busy} />
            ))}
          </ul>
        </details>
      )}
    </li>
  );
}

function AddItemForm({ view, busy, onAdd }: { view: View; busy: boolean; onAdd: (body: Record<string, unknown>) => Promise<boolean> }) {
  const ids = useId();
  const [catalogueId, setCatalogueId] = useState("");
  const [otherName, setOtherName] = useState("");
  const [model, setModel] = useState("");
  const [version, setVersion] = useState("");
  const [label, setLabel] = useState("");
  const [quantity, setQuantity] = useState("1");
  const entry = view.catalogue.find((e) => e.id === catalogueId) ?? null;
  const other = catalogueId === OTHER;
  const ready = other ? otherName.trim().length > 0 : Boolean(entry);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const ok = await onAdd({
      ...(other ? { otherName } : { catalogueId }),
      label: label || undefined,
      model: entry?.model ? model || undefined : undefined,
      version: version || undefined,
      quantity: Math.max(1, Math.min(10000, Number(quantity) || 1)),
    });
    if (ok) {
      setCatalogueId("");
      setOtherName("");
      setModel("");
      setVersion("");
      setLabel("");
      setQuantity("1");
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3 rounded-xl border border-cyberborder bg-cyberpanel p-4" aria-label="Add kit">
      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <Label htmlFor={`${ids}-item`}>What is it?</Label>
          <select id={`${ids}-item`} className={selectClass} value={catalogueId} onChange={(e) => setCatalogueId(e.target.value)}>
            <option value="">Choose from the list…</option>
            {view.categories.map((c) => (
              <optgroup key={c.id} label={c.label}>
                {view.catalogue
                  .filter((e) => e.category === c.id)
                  .map((e) => (
                    <option key={e.id} value={e.id}>
                      {e.name}
                    </option>
                  ))}
              </optgroup>
            ))}
            <option value={OTHER}>Something else (type it)</option>
          </select>
        </div>
        <div>
          <Label htmlFor={`${ids}-label`}>Your name for it (optional)</Label>
          <Input id={`${ids}-label`} value={label} maxLength={80} placeholder="Office firewall" onChange={(e) => setLabel(e.target.value)} />
        </div>
        {other && (
          <div className="sm:col-span-2">
            <Label htmlFor={`${ids}-other`}>Make and model</Label>
            <Input id={`${ids}-other`} value={otherName} maxLength={120} placeholder="Buffalo LinkStation 220" onChange={(e) => setOtherName(e.target.value)} />
            <p className="mt-1 text-xs text-cybermuted">We can&apos;t check items outside the list automatically yet. We review what people add and map it by hand.</p>
          </div>
        )}
        {entry?.model && (
          <div>
            <Label htmlFor={`${ids}-model`}>{entry.model.label}</Label>
            <Input id={`${ids}-model`} value={model} maxLength={60} placeholder={entry.model.placeholder} onChange={(e) => setModel(e.target.value)} />
          </div>
        )}
        {(entry && !entry.cloud) || other ? (
          <div>
            <Label htmlFor={`${ids}-version`}>{entry?.version.label ?? "Version (optional)"}</Label>
            <Input id={`${ids}-version`} value={version} maxLength={60} placeholder={entry?.version.placeholder} onChange={(e) => setVersion(e.target.value)} />
          </div>
        ) : null}
        <div>
          <Label htmlFor={`${ids}-qty`}>How many?</Label>
          <Input id={`${ids}-qty`} type="number" min={1} max={10000} value={quantity} onChange={(e) => setQuantity(e.target.value)} />
        </div>
      </div>
      {entry && (
        <p className="text-xs text-cybermuted">
          {entry.cloud ? entry.notChecked : entry.version.hint}
          {!entry.cloud && entry.notChecked ? ` ${entry.notChecked}` : ""}
        </p>
      )}
      <Button type="submit" disabled={busy || !ready}>
        {busy ? "Adding and checking…" : "Add and check"}
      </Button>
    </form>
  );
}

/** What to say about a group of devices beside its actively exploited flaws.
 *  Finding none counts only for devices whose check finished. */
function deviceNotes(g: DeviceGroup): string[] {
  const notes: string[] = [];
  const checked = g.count - g.neverReported - g.unchecked;
  if (g.kevCves === null) notes.push("known-exploited check unavailable");
  else if (g.kevCves.length > 0) {
    if (g.unchecked) notes.push(`${g.unchecked} not fully checked`);
  } else if (checked > 0) {
    notes.push(`no known actively exploited issues${g.unchecked ? ` on ${checked}` : ""}`);
    if (g.unchecked) notes.push(`${g.unchecked} not fully checked`);
  } else if (g.unchecked) notes.push("not fully checked for actively exploited issues");
  if (g.osEol && g.osEol.state !== "supported") notes.push(g.osEol.state === "unsupported" ? "past end of life" : `end of life ${date(g.osEol.eolDate)}`);
  if (g.failing) notes.push(`${g.failing} missing the 14-day rule`);
  if (g.neverReported) notes.push(`${g.neverReported} not reported yet`);
  return notes;
}

export default function KitWatch({ token, agentAvailable = AGENT_AVAILABLE }: { token: string | null; agentAvailable?: boolean }) {
  const [view, setView] = useState<View | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const call = useCallback(
    async (url: string, init?: { method: string; body?: unknown }) => {
      const res = await fetch(url, {
        method: init?.method ?? "GET",
        headers: { Authorization: `Bearer ${token}`, ...(init?.body !== undefined ? { "Content-Type": "application/json" } : {}) },
        body: init?.body !== undefined ? JSON.stringify(init.body) : undefined,
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? "Something went wrong. Try again.");
      return body;
    },
    [token]
  );

  const load = useCallback(async () => {
    if (!token) return;
    try {
      setView((await call("/api/kit-watch")) as View);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [token, call]);

  useEffect(() => {
    void load();
  }, [load]);

  const act = useCallback(
    async (fn: () => Promise<unknown>) => {
      setBusy(true);
      setError(null);
      try {
        await fn();
        await load();
        return true;
      } catch (err) {
        setError((err as Error).message);
        return false;
      } finally {
        setBusy(false);
      }
    },
    [load]
  );

  const byId = useMemo(() => new Map((view?.catalogue ?? []).map((e) => [e.id, e])), [view]);

  if (loading) return <p className="text-sm text-cybermuted">Loading Kit Watch…</p>;
  if (!view) return error ? <Alert variant="danger">{error}</Alert> : null;

  const e = view.evidence;
  return (
    <div className="space-y-5">
      {!view.enabled && <Alert variant="warning" title="Not enabled yet">Kit Watch needs a database update on this server.</Alert>}
      {error && <Alert variant="danger">{error}</Alert>}
      {!view.kevAvailable && <Alert variant="warning">We couldn&apos;t read CISA&apos;s known-exploited list just now, so some details may be missing. Alerts already raised are shown.</Alert>}

      <div className="grid gap-3 sm:grid-cols-4">
        <StatCard label="Items tracked" value={e.itemsTracked} hint={view.devices.total ? `plus ${view.devices.total} from the device agent` : undefined} />
        <StatCard label="Open alerts" value={e.openAlerts + e.overdueAlerts} tone={e.overdueAlerts > 0 ? "danger" : e.openAlerts > 0 ? "warning" : "default"} hint={e.overdueAlerts ? `${e.overdueAlerts} past 14 days` : "actively exploited flaws"} />
        <StatCard label="Past end of life" value={e.unsupportedItems} tone={e.unsupportedItems > 0 ? "danger" : "default"} hint={e.approachingItems ? `${e.approachingItems} within 90 days` : undefined} />
        <StatCard
          label="Days to patch"
          value={e.medianDaysToPatch ?? "—"}
          hint={e.patchedInWindow + e.patchedLate > 0 ? `median, ${e.patchedInWindow} of ${e.patchedInWindow + e.patchedLate} within 14 days` : "from alert to update"}
        />
      </div>

      <AddItemForm view={view} busy={busy} onAdd={(body) => act(() => call("/api/kit-watch", { method: "POST", body }))} />

      {view.items.length === 0 ? (
        <EmptyState
          icon={<Router />}
          title="Nothing listed yet"
          description="Add your router, firewall or VPN box, file storage, cameras and the computers' operating systems. We tell you when one has a flaw attackers are actively exploiting, or stops getting security updates."
        />
      ) : (
        <ul className="space-y-3" aria-label="Your kit">
          {view.items.map((item) => (
            <ItemCard
              key={item.id}
              item={item}
              entry={byId.get(item.catalogueId ?? "") ?? null}
              busy={busy}
              onSaveAlert={async (id, body) => {
                await act(() => call(`/api/kit-watch/alerts/${id}`, { method: "PATCH", body }));
              }}
              onSaveItem={async (id, body) => {
                await act(() => call(`/api/kit-watch/${id}`, { method: "PATCH", body }));
              }}
              onDelete={async (id) => {
                if (!window.confirm(`Remove ${item.name} and its alert history from Kit Watch?`)) return;
                await act(() => call(`/api/kit-watch/${id}`, { method: "DELETE" }));
              }}
            />
          ))}
        </ul>
      )}

      {(agentAvailable || view.devices.total > 0) && (
        <section aria-label="From the device agent" className="rounded-xl border border-cyberborder bg-cyberpanel p-4">
          <h2 className="text-sm font-semibold text-cybertext">From the device agent</h2>
          {view.devices.total === 0 ? (
            <p className="mt-1 text-sm text-cybermuted">
              No devices report through the agent yet. Computers with the agent installed are listed and counted here automatically.{" "}
              <Link href="/dashboard/cyber-essentials/devices" className="text-neon hover:underline">
                Set up the device agent
              </Link>
            </p>
          ) : (
            <ul className="mt-2 space-y-1 text-sm">
              {view.devices.groups.map((g) => (
                <li key={g.os} className="flex flex-wrap justify-between gap-2">
                  <span className="text-cybertext">
                    {g.os} <span className="text-cybermuted">×{g.count}</span>
                  </span>
                  <span className="text-xs text-cybermuted">
                    {g.kevCves && g.kevCves.length > 0 && <span className="text-danger">{g.kevCves.length} actively exploited flaw{g.kevCves.length === 1 ? "" : "s"}</span>}
                    {g.kevCves && g.kevCves.length > 0 && deviceNotes(g).length > 0 ? " · " : ""}
                    {deviceNotes(g).join(" · ")}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
