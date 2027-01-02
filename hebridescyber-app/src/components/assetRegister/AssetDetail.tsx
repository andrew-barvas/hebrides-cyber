"use client";

// One asset (docs/ASSET-REGISTER.md §8.2): its context and who can change it,
// where we've seen it ("Seen by"), what its source knows (read at request
// time, never copied), and its history. Retire / Reactivate live here. Every
// value is rendered as text.

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { CRITICALITY_LABELS, discoveredViaText, ENVIRONMENT_LABELS, KIND_LABELS, REAPPEARED_TEXT, SOURCE_LABELS, statusText } from "@/lib/assetRegister/labels";
import { internetFacingText, type EffectiveInternetFacing } from "@/lib/assetRegister/internetFacing";
import type { AssetEditField } from "@/lib/assetRegister/access";
import type { AssetKind } from "@/lib/assetRegister/keys";
import { OWNERSHIP_LABELS, OWNERSHIP_TEXT, type OwnershipMark, type OwnershipState } from "@/lib/assetRegister/ownershipState";
import type { AssetStatus, SourceKind, StatusReason } from "@/lib/assetRegister/sync";
import { InternetFacingBadge, OwnershipBadge, REGISTER_PATH, shortDate, StatusBadge } from "./AssetRegister";

type Criticality = "low" | "normal" | "high";
type Environment = "production" | "staging" | "development" | "test";

export type DetailResponse = {
  asset: {
    id: string;
    kind: AssetKind;
    asset_key: string;
    label: string;
    display_name: string | null;
    criticality: Criticality;
    environment: Environment | null;
    internet_facing_manual: boolean | null;
    internet_facing_note: string | null;
    ownership_mark: OwnershipMark | null;
    ownership_set_at: string | null;
    ownership_set_by: string | null;
    status: AssetStatus;
    status_reason: StatusReason | null;
    reappeared_at: string | null;
    responsible_user: string | null;
    responsible_name: string | null;
    first_seen_at: string | null;
    last_seen_at: string | null;
    notes: string | null;
    retired_at: string | null;
  };
  internet_facing: EffectiveInternetFacing;
  /** Null for anything but a website. */
  ownership: OwnershipState | null;
  responsible_label: string | null;
  last_test: { on: string; retestedOn: string | null; reference?: string; engagementId?: string } | "unread" | null;
  sources: Array<{ source: SourceKind; source_name?: string | null; discovered_via: string | null; first_linked_at: string; last_seen_at: string | null; removed_at: string | null; removed_reason: string | null }>;
  events: Array<{ id: number; at: string; kind: string; from_value: string | null; to_value: string | null; actor: string | null; detail: Record<string, unknown> | null }>;
  editable: AssetEditField[];
  people: Array<{ id: string; email: string | null; role: string }> | null;
  known:
    | { kind: "web_host"; host: { web: { statusCode: number; title: string | null } | null; certificate: { expiresAt: string; issuer: string } | null; exposedPorts: string[]; openFindings: Record<string, number>; scanId: string | null } | null }
    | { kind: "device"; device: Record<string, unknown> | null }
    | { kind: "kit_item"; item: Record<string, unknown> | null }
    | null;
  role: string;
};

const FIELD_NAMES: Record<string, string> = {
  criticality: "Criticality",
  environment: "Environment",
  internet_facing: "Internet-facing",
  internet_facing_note: "Internet-facing note",
  display_name: "Display name",
  notes: "Notes",
  responsible: "Owner",
};

function LastTest({ test }: { test: DetailResponse["last_test"] }) {
  if (test === "unread") return <p className="text-sm text-warning">We couldn&apos;t read your tests. Reload the page to try again.</p>;
  if (!test) return <p className="text-sm text-cybermuted">This site hasn&apos;t been in the scope of a penetration test with us. We don&apos;t know about tests by anyone else.</p>;
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
      <Fact term="Last reported on">
        {shortDate(test.on)}
        {test.engagementId && (
          <>
            {" "}
            <Link className="text-neon underline" href={`/dashboard/engagements/${encodeURIComponent(test.engagementId)}`}>
              {test.reference || "Open the test"}
            </Link>
          </>
        )}
      </Fact>
      {test.retestedOn && <Fact term="Fixes retested on">{shortDate(test.retestedOn)}</Fact>}
    </dl>
  );
}

/** One history line, in words. Notes and free text are never repeated here. */
export function eventText(e: DetailResponse["events"][number]): string {
  const field = typeof e.detail?.field === "string" ? e.detail.field : null;
  switch (e.kind) {
    case "first_seen":
      return "First seen.";
    case "source_linked":
      return "Seen by another source.";
    case "source_removed":
      return "A source stopped tracking it.";
    case "reappeared":
      return REAPPEARED_TEXT;
    case "status_changed":
      return `Status changed${e.from_value ? ` from ${e.from_value}` : ""} to ${e.to_value ?? "unknown"}.`;
    case "context_changed":
      if (field === "criticality" || field === "environment") return `${FIELD_NAMES[field]} changed${e.from_value ? ` from ${e.from_value}` : ""} to ${e.to_value ?? "not set"}.`;
      if (field === "ownership") return `Marked as "${OWNERSHIP_LABELS[e.to_value as OwnershipState] ?? "Not decided"}".`;
      return `${field ? (FIELD_NAMES[field] ?? "Details") : "Details"} changed.`;
    default:
      return "Changed.";
  }
}

const selectClass =
  "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-solid focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-neon disabled:opacity-60";

const MARK_BUTTONS: ReadonlyArray<[OwnershipMark, string]> = [
  ["ours", "It's ours"],
  ["third_party", "It's someone else's"],
  ["excluded", "Leave it alone"],
];

type Draft = {
  criticality: Criticality;
  environment: Environment | "";
  internet: "auto" | "yes" | "no";
  internet_facing_note: string;
  responsible: string; // "" | "user:<id>" | "name"
  responsible_name: string;
  display_name: string;
  notes: string;
};

function draftOf(d: DetailResponse): Draft {
  const a = d.asset;
  return {
    criticality: a.criticality,
    environment: a.environment ?? "",
    internet: a.internet_facing_manual === null ? "auto" : a.internet_facing_manual ? "yes" : "no",
    internet_facing_note: a.internet_facing_note ?? "",
    responsible: a.responsible_user ? `user:${a.responsible_user}` : a.responsible_name ? "name" : "",
    responsible_name: a.responsible_name ?? "",
    display_name: a.display_name ?? "",
    notes: a.notes ?? "",
  };
}

/** Only the fields that changed and that the caller may set. */
export function editBody(d: DetailResponse, draft: Draft): Record<string, unknown> {
  const before = draftOf(d);
  const can = (f: AssetEditField) => d.editable.includes(f);
  const body: Record<string, unknown> = {};
  if (can("criticality") && draft.criticality !== before.criticality) body.criticality = draft.criticality;
  if (can("environment") && draft.environment !== before.environment) body.environment = draft.environment || null;
  if (can("internet_facing")) {
    if (draft.internet !== before.internet) body.internet_facing_manual = draft.internet === "auto" ? null : draft.internet === "yes";
    if (draft.internet_facing_note !== before.internet_facing_note) body.internet_facing_note = draft.internet_facing_note;
  }
  if (can("responsible") && (draft.responsible !== before.responsible || (draft.responsible === "name" && draft.responsible_name !== before.responsible_name))) {
    if (draft.responsible.startsWith("user:")) {
      body.responsible_user = draft.responsible.slice(5);
      body.responsible_name = null;
    } else if (draft.responsible === "name") {
      body.responsible_user = null;
      body.responsible_name = draft.responsible_name;
    } else {
      body.responsible_user = null;
      body.responsible_name = null;
    }
  }
  if (can("display_name") && draft.display_name !== before.display_name) body.display_name = draft.display_name;
  if (can("notes") && draft.notes !== before.notes) body.notes = draft.notes;
  return body;
}

function Fact({ term, children }: { term: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-cybermuted">{term}</dt>
      <dd className="text-cybertext">{children}</dd>
    </>
  );
}

function KnownFacts({ known }: { known: DetailResponse["known"] }) {
  if (!known) return <p className="text-sm text-cybermuted">We couldn&apos;t read this from its source just now.</p>;
  if (known.kind === "web_host") {
    const h = known.host;
    if (!h) return <p className="text-sm text-cybermuted">No scan has looked at this host yet.</p>;
    const open = Object.values(h.openFindings).reduce((a, b) => a + b, 0);
    return (
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <Fact term="Web response">{h.web ? `${h.web.statusCode}${h.web.title ? `, ${h.web.title}` : ""}` : "Not probed"}</Fact>
        <Fact term="Certificate">{h.certificate ? `Expires ${shortDate(h.certificate.expiresAt)}, issued by ${h.certificate.issuer}` : "Not checked"}</Fact>
        <Fact term="Open ports">{h.exposedPorts.length ? h.exposedPorts.join(", ") : "None found"}</Fact>
        <Fact term="Open findings">
          {open}
          {h.scanId && (
            <>
              {" "}
              <Link className="text-neon underline" href={`/dashboard/scans/${encodeURIComponent(h.scanId)}`}>
                Latest report
              </Link>
            </>
          )}
        </Fact>
      </dl>
    );
  }
  if (known.kind === "device") {
    const d = known.device;
    if (!d) return <p className="text-sm text-cybermuted">This device is no longer enrolled.</p>;
    const s = (k: string) => (typeof d[k] === "string" && d[k] ? (d[k] as string) : null);
    return (
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <Fact term="Hostname">{s("hostname") ?? "Not reported"}</Fact>
        <Fact term="Operating system">{[s("os_name"), s("os_version")].filter(Boolean).join(" ") || "Not reported"}</Fact>
        <Fact term="Updates">{s("patch_status") ?? "Not reported"}</Fact>
        <Fact term="Agent last reported">{shortDate(s("last_seen_at"))}</Fact>
        {s("revoked_at") && <Fact term="Revoked">{shortDate(s("revoked_at"))}</Fact>}
      </dl>
    );
  }
  const i = known.item;
  if (!i) return <p className="text-sm text-cybermuted">This item is no longer on your kit list.</p>;
  const s = (k: string) => (typeof i[k] === "string" && i[k] ? (i[k] as string) : null);
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
      <Fact term="Model">{s("model") ?? "Not given"}</Fact>
      <Fact term="Version">{s("version") ?? "Not given"}</Fact>
      <Fact term="Quantity">{typeof i.quantity === "number" ? String(i.quantity) : "1"}</Fact>
      <Fact term="Last checked">{shortDate(s("checked_at"))}</Fact>
    </dl>
  );
}

export default function AssetDetail({ token, id, account = "" }: { token: string | null; id: string; account?: string }) {
  const [data, setData] = useState<DetailResponse | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState(false);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<{ tone: "success" | "danger"; text: string } | null>(null);

  const qs = account ? `?account=${encodeURIComponent(account)}` : "";
  const backHref = `${REGISTER_PATH}${qs}`;

  const load = useCallback(async () => {
    if (!token) return;
    setError(null);
    try {
      const res = await fetch(`/api/asset-register/${encodeURIComponent(id)}${qs}`, { headers: { Authorization: `Bearer ${token}` } });
      const body = await res.json().catch(() => ({}));
      if (res.status === 404) {
        setNotFound(true);
        return;
      }
      if (!res.ok) throw new Error(body.error ?? "Could not load this asset.");
      setData(body as DetailResponse);
      setDraft(draftOf(body as DetailResponse));
    } catch (err) {
      setError((err as Error).message);
    }
  }, [token, id, qs]);

  useEffect(() => {
    void load();
  }, [load]);

  async function send(body: Record<string, unknown>, done: string) {
    if (!token || Object.keys(body).length === 0) return;
    setSaving(true);
    setMessage(null);
    try {
      const res = await fetch(`/api/asset-register/${encodeURIComponent(id)}${qs}`, {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const out = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(out.error ?? "Could not save this change.");
      setMessage({ tone: "success", text: done });
      await load();
    } catch (err) {
      setMessage({ tone: "danger", text: (err as Error).message });
    } finally {
      setSaving(false);
    }
  }

  if (notFound) {
    return (
      <Alert variant="info" title="Asset not found">
        It may belong to an account you can&apos;t see. <Link className="text-neon underline" href={backHref}>Back to the register</Link>
      </Alert>
    );
  }
  if (error) return <Alert variant="danger">{error}</Alert>;
  if (!data || !draft) {
    return (
      <div className="space-y-3" aria-busy="true">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }

  const a = data.asset;
  const can = (f: AssetEditField) => data.editable.includes(f);
  const setBy = data.people?.find((p) => p.id === a.ownership_set_by)?.email;
  const anyEditable = data.editable.some((f) => f !== "status" && f !== "ownership");
  const pending = editBody(data, draft);
  const dirty = Object.keys(pending).length > 0;
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setDraft((d) => (d ? { ...d, [k]: v } : d));

  return (
    <div className="space-y-4">
      <Link href={backHref} className="inline-flex min-h-6 items-center text-sm text-cybermuted hover:text-neon">
        Back to the register
      </Link>
      <header className="space-y-1">
        <h1 className="break-all font-mono text-xl text-cybertext">{a.display_name ?? a.label}</h1>
        <p className="flex flex-wrap items-center gap-3 text-sm text-cybermuted">
          <span>{KIND_LABELS[a.kind]}</span>
          {a.display_name && <span className="font-mono">{a.label}</span>}
          <StatusBadge status={a.status} reappeared={Boolean(a.reappeared_at)} />
        </p>
        <p className="text-sm text-cybermuted">{statusText(a.kind, a.status, a.status_reason)}</p>
      </header>

      {a.reappeared_at && a.status === "retired" && <Alert variant="warning">{REAPPEARED_TEXT}</Alert>}

      <div role="status" aria-live="polite">
        {message && <Alert variant={message.tone}>{message.text}</Alert>}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Context</CardTitle>
          </CardHeader>
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              void send(pending, "Saved.");
            }}
          >
            {!anyEditable && <p className="text-sm text-cybermuted">You can view this asset but not change it.</p>}
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label htmlFor="ad-crit">Criticality</Label>
                <select id="ad-crit" className={selectClass} disabled={!can("criticality")} value={draft.criticality} onChange={(e) => set("criticality", e.target.value as Criticality)}>
                  {(["low", "normal", "high"] as const).map((c) => (
                    <option key={c} value={c}>
                      {CRITICALITY_LABELS[c]}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="ad-env">Environment</Label>
                <select id="ad-env" className={selectClass} disabled={!can("environment")} value={draft.environment} onChange={(e) => set("environment", e.target.value as Environment | "")}>
                  <option value="">Not set</option>
                  {(["production", "staging", "development", "test"] as const).map((v) => (
                    <option key={v} value={v}>
                      {ENVIRONMENT_LABELS[v]}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            {a.kind === "web_host" && (can("criticality") || can("environment")) && (
              <p className="text-xs text-cybermuted">Criticality and environment also change on your monitored sites list, and Fix First uses them.</p>
            )}

            <div className="space-y-1">
              <Label htmlFor="ad-net">Internet-facing</Label>
              <div className="flex flex-wrap items-center gap-3">
                <select id="ad-net" className={`${selectClass} sm:w-56`} disabled={!can("internet_facing")} value={draft.internet} onChange={(e) => set("internet", e.target.value as Draft["internet"])} aria-describedby="ad-net-now">
                  <option value="auto">Work it out from scans</option>
                  <option value="yes">Yes</option>
                  <option value="no">No</option>
                </select>
                <span id="ad-net-now">
                  <InternetFacingBadge value={data.internet_facing} />
                </span>
              </div>
              <p className="text-xs text-cybermuted">{internetFacingText(data.internet_facing)}</p>
            </div>
            {can("internet_facing") && draft.internet !== "auto" && (
              <div className="space-y-1">
                <Label htmlFor="ad-net-note">Why (optional)</Label>
                <Input id="ad-net-note" maxLength={200} value={draft.internet_facing_note} onChange={(e) => set("internet_facing_note", e.target.value)} />
              </div>
            )}

            <div className="space-y-1">
              <Label htmlFor="ad-owner">Owner</Label>
              {can("responsible") ? (
                <>
                  <select id="ad-owner" className={selectClass} value={draft.responsible} onChange={(e) => set("responsible", e.target.value)}>
                    <option value="">Unassigned</option>
                    {(data.people ?? []).map((p) => (
                      <option key={p.id} value={`user:${p.id}`}>
                        {p.email ?? "Team member"}
                      </option>
                    ))}
                    <option value="name">Someone outside the team…</option>
                  </select>
                  {draft.responsible === "name" && (
                    <div className="space-y-1 pt-1">
                      <Label htmlFor="ad-owner-name">Their name</Label>
                      <Input id="ad-owner-name" maxLength={80} value={draft.responsible_name} onChange={(e) => set("responsible_name", e.target.value)} />
                    </div>
                  )}
                </>
              ) : (
                <p id="ad-owner" className="text-sm text-cybertext">
                  {data.responsible_label ?? "Unassigned"}
                </p>
              )}
            </div>

            <div className="space-y-1">
              <Label htmlFor="ad-name">Display name</Label>
              <Input id="ad-name" maxLength={80} disabled={!can("display_name")} value={draft.display_name} onChange={(e) => set("display_name", e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="ad-notes">Notes</Label>
              <Textarea id="ad-notes" maxLength={1000} rows={3} disabled={!can("notes")} value={draft.notes} onChange={(e) => set("notes", e.target.value)} />
            </div>

            {anyEditable && (
              <div className="flex flex-wrap gap-2">
                <Button type="submit" disabled={!dirty || saving}>
                  {saving ? "Saving…" : "Save changes"}
                </Button>
                {dirty && (
                  <Button type="button" variant="ghost" onClick={() => setDraft(draftOf(data))}>
                    Discard
                  </Button>
                )}
              </div>
            )}
          </form>
        </Card>

        <div className="space-y-4">
          {data.ownership && (
            <Card>
              <CardHeader>
                <CardTitle>Whose it is</CardTitle>
              </CardHeader>
              <div className="space-y-2 text-sm text-cybermuted">
                <OwnershipBadge state={data.ownership} />
                <p>{OWNERSHIP_TEXT[data.ownership]}</p>
                {a.ownership_set_at && (
                  <p className="text-xs">
                    Last decided {shortDate(a.ownership_set_at)}
                    {setBy ? ` by ${setBy}` : ""}.
                  </p>
                )}
                {can("ownership") && (
                  <div className="flex flex-wrap gap-2">
                    {MARK_BUTTONS.filter(([mark]) => mark !== a.ownership_mark && !(mark === "ours" && (data.ownership === "confirmed" || data.ownership === "ours"))).map(([mark, label]) => (
                      <Button key={mark} size="sm" variant="secondary" disabled={saving} onClick={() => void send({ ownership_mark: mark }, "Saved.")}>
                        {label}
                      </Button>
                    ))}
                  </div>
                )}
              </div>
            </Card>
          )}

          <Card>
            <CardHeader>
              <CardTitle>Seen by</CardTitle>
            </CardHeader>
            <ul className="space-y-2 text-sm">
              {data.sources.length === 0 && <li className="text-cybermuted">No source tracks this any more.</li>}
              {data.sources.map((s, i) => {
                const via = discoveredViaText(s.source, s.discovered_via);
                return (
                  <li key={`${s.source}-${i}`} className={s.removed_at ? "text-cybermuted" : "text-cybertext"}>
                    <span className="first-letter:uppercase">{SOURCE_LABELS[s.source]}</span>
                    {via && <span className="text-cybermuted"> ({via})</span>}
                    {s.source_name && <span className="block break-words text-xs text-cybertext">{s.source_name}</span>}
                    <span className="block text-xs text-cybermuted">
                      {s.removed_at ? `No longer tracking it since ${shortDate(s.removed_at)}` : `Last seen ${shortDate(s.last_seen_at)}`}
                    </span>
                  </li>
                );
              })}
            </ul>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>What we know</CardTitle>
            </CardHeader>
            <div>
              <KnownFacts known={data.known} />
            </div>
          </Card>

          {a.kind === "web_host" && (
            <Card>
              <CardHeader>
                <CardTitle>Penetration tests</CardTitle>
              </CardHeader>
              <LastTest test={data.last_test} />
            </Card>
          )}

          {can("status") && (
            <Card>
              <CardHeader>
                <CardTitle>{a.status === "retired" ? "Retired" : "No longer in use?"}</CardTitle>
              </CardHeader>
              <div className="space-y-2 text-sm text-cybermuted">
                {a.status === "retired" ? (
                  <>
                    <p>Retired on {shortDate(a.retired_at)}. It stays in the register for its history.</p>
                    <Button variant="secondary" disabled={saving} onClick={() => void send({ status: "active" }, "Reactivated.")}>
                      Reactivate
                    </Button>
                  </>
                ) : (
                  <>
                    <p>Retiring keeps its history but takes it out of the main list and the counts.</p>
                    <Button variant={a.status === "unknown" ? "primary" : "secondary"} disabled={saving} onClick={() => void send({ status: "retired" }, "Retired.")}>
                      Retire
                    </Button>
                  </>
                )}
              </div>
            </Card>
          )}
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>History</CardTitle>
        </CardHeader>
        <ol className="space-y-1 text-sm">
          {data.events.length === 0 && <li className="text-cybermuted">Nothing yet.</li>}
          {data.events.map((e) => (
            <li key={e.id} className="flex flex-wrap gap-x-3">
              <time dateTime={e.at} className="w-28 shrink-0 text-cybermuted">
                {shortDate(e.at)}
              </time>
              <span className="text-cybertext">{eventText(e)}</span>
              <span className="text-xs text-cybermuted">{e.actor ? "by a person" : "automatic"}</span>
            </li>
          ))}
        </ol>
      </Card>
    </div>
  );
}
