"use client";

// Our testers and what they hold, and who is on one engagement
// (/api/admin/testers, migration 167). A customer sees a qualification only once
// the date its proof was checked is recorded, and only until it runs out.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import type { AssignedTester, Clash, Tester } from "@/lib/testers";
import { apiFetch } from "../_shared";

const SELECT = "h-10 rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext";
const URL_PATH = "/api/admin/testers";
type Data = { testers: Tester[]; assigned?: AssignedTester[] };

function useTesters(token: string, engagementId?: string, when = true) {
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try {
      setData(await apiFetch<Data>(engagementId ? `${URL_PATH}?engagement=${engagementId}` : URL_PATH, token));
    } catch (e) {
      setError((e as Error).message);
    }
  }, [token, engagementId]);
  useEffect(() => {
    if (when) void load();
  }, [load, when]);
  async function act(body: object): Promise<boolean> {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(URL_PATH, token, { method: "POST", body: JSON.stringify(body) });
      await load();
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }
  return { data, error, busy, act };
}

const clashText = (c: Clash) => (c.why === "overlaps" ? `also on ${c.reference}, and the dates overlap` : `also on ${c.reference}, and one of the two has no dates yet`);

/** Who is on this engagement. */
export function EngagementTesters({ token, engagementId, ended }: { token: string; engagementId: string; ended: boolean }) {
  const { data, error, busy, act } = useTesters(token, engagementId);
  const [chosen, setChosen] = useState("");
  const assigned = data?.assigned ?? [];
  const free = (data?.testers ?? []).filter((t) => t.active && !assigned.some((a) => a.testerId === t.id));
  return (
    <div className="space-y-3 text-sm">
      {error && <Alert variant="danger" role="alert">{error}</Alert>}
      {data && assigned.length === 0 && <p className="text-cybermuted">Nobody is on this engagement yet. The customer sees who is testing, and the qualifications you&apos;ve checked.</p>}
      <ul className="space-y-2">
        {assigned.map((t) => (
          <li key={t.testerId} className="flex flex-wrap items-center justify-between gap-2">
            <span>
              {t.name}, {t.role}
              {t.clashes.map((c) => (
                <span key={c.reference} className="block text-warning">
                  Check the diary: {clashText(c)}.
                </span>
              ))}
            </span>
            <Button size="sm" variant="ghost" disabled={busy} aria-label={`Take ${t.name} off this engagement`} onClick={() => void act({ action: "unassign", engagementId, testerId: t.testerId })}>
              Take off
            </Button>
          </li>
        ))}
      </ul>
      {data && !ended && data.testers.length === 0 && <p className="text-cybermuted">Add your testers first, under Who tests at the top of this tab.</p>}
      {!ended && free.length > 0 && (
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await act({ action: "assign", engagementId, testerId: chosen })) setChosen("");
          }}
        >
          <div>
            <Label htmlFor="tester-pick">Add someone</Label>
            <select id="tester-pick" className={`${SELECT} mt-1 block`} required value={chosen} onChange={(e) => setChosen(e.target.value)}>
              <option value="">Choose</option>
              {free.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}, {t.role}
                </option>
              ))}
            </select>
          </div>
          <Button type="submit" variant="secondary" disabled={busy || !chosen}>
            Add to this engagement
          </Button>
        </form>
      )}
    </div>
  );
}

const NO_QUALIFICATION = { title: "", awardedBy: "", reference: "", expiresOn: "", checkedOn: "" };

/** Everyone who tests for us. Loaded only when opened. */
export default function TestersPanel({ token }: { token: string }) {
  const [open, setOpen] = useState(false);
  const { data, error, busy, act } = useTesters(token, undefined, open);
  const [person, setPerson] = useState({ name: "", role: "" });
  const [adding, setAdding] = useState<string | null>(null);
  const [q, setQ] = useState(NO_QUALIFICATION);
  const today = new Date().toISOString().slice(0, 10);
  const field = (k: keyof typeof NO_QUALIFICATION, label: string, props: React.InputHTMLAttributes<HTMLInputElement> = {}) => (
    <div>
      <Label htmlFor={`q-${k}`}>{label}</Label>
      <Input id={`q-${k}`} className="mt-1" maxLength={200} value={q[k]} onChange={(e) => setQ({ ...q, [k]: e.target.value })} {...props} />
    </div>
  );
  const standing = (x: Tester["qualifications"][number]) => (!x.checkedOn ? "proof not checked, so no customer sees it" : x.expiresOn && x.expiresOn < today ? `ran out ${x.expiresOn}, so no customer sees it` : `proof checked ${x.checkedOn}${x.expiresOn ? `, lasts until ${x.expiresOn}` : ""}`);

  return (
    <details className="rounded-md border border-cyberborder p-4" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer text-sm font-medium">Who tests: people and qualifications</summary>
      <div className="mt-3 space-y-4 text-sm">
        {error && <Alert variant="danger" role="alert">{error}</Alert>}
        <p className="text-cybermuted">Only add a qualification someone really holds. Customers see it once you record the date you checked the proof.</p>
        <ul className="space-y-3">
          {data?.testers.map((t) => (
            <li key={t.id} className="space-y-2 border-t border-cyberborder pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-medium">
                  {t.name}, <span className="font-normal">{t.role}</span>
                  {!t.active && <span className="font-normal text-cybermuted"> (no longer testing)</span>}
                </span>
                <span className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    aria-label={`Add a qualification for ${t.name}`}
                    onClick={() => {
                      setQ(NO_QUALIFICATION);
                      setAdding(adding === t.id ? null : t.id);
                    }}
                  >
                    Add a qualification
                  </Button>
                  <Button size="sm" variant="ghost" disabled={busy} aria-label={`${t.active ? "Mark as no longer testing" : "Mark as testing again"}: ${t.name}`} onClick={() => void act({ action: "set_active", testerId: t.id, active: !t.active })}>
                    {t.active ? "No longer testing" : "Testing again"}
                  </Button>
                </span>
              </div>
              <ul className="space-y-1">
                {t.qualifications.map((x) => (
                  <li key={x.id} className="flex flex-wrap items-center justify-between gap-2">
                    <span>
                      {x.title}, {x.awardedBy}
                      {x.reference && ` (${x.reference})`}
                      <span className="block text-cybermuted">{standing(x)}</span>
                    </span>
                    <Button size="sm" variant="ghost" disabled={busy} aria-label={`Remove ${x.title} from ${t.name}`} onClick={() => void act({ action: "remove_qualification", id: x.id })}>
                      Remove
                    </Button>
                  </li>
                ))}
              </ul>
              {adding === t.id && (
                <form
                  className="space-y-3"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (await act({ action: "add_qualification", testerId: t.id, title: q.title, awardedBy: q.awardedBy, reference: q.reference, expiresOn: q.expiresOn || null, checkedOn: q.checkedOn || null })) setAdding(null);
                  }}
                >
                  <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {field("title", "Qualification", { required: true })}
                    {field("awardedBy", "Awarded by", { required: true })}
                    {field("reference", "Number (customers never see it)")}
                    {field("expiresOn", "Runs out on, if it does", { type: "date" })}
                    {field("checkedOn", "Proof checked on", { type: "date", max: today })}
                  </div>
                  <Button type="submit" size="sm" disabled={busy || !q.title.trim() || !q.awardedBy.trim()}>
                    Save the qualification
                  </Button>
                </form>
              )}
            </li>
          ))}
        </ul>
        <form
          className="flex flex-wrap items-end gap-3 border-t border-cyberborder pt-3"
          onSubmit={async (e) => {
            e.preventDefault();
            if (await act({ action: "add", ...person })) setPerson({ name: "", role: "" });
          }}
        >
          <div>
            <Label htmlFor="tester-name">Name</Label>
            <Input id="tester-name" className="mt-1" required maxLength={200} value={person.name} onChange={(e) => setPerson({ ...person, name: e.target.value })} />
          </div>
          <div>
            <Label htmlFor="tester-role">Role</Label>
            <Input id="tester-role" className="mt-1" required maxLength={200} value={person.role} onChange={(e) => setPerson({ ...person, role: e.target.value })} />
          </div>
          <Button type="submit" variant="secondary" disabled={busy || !person.name.trim() || !person.role.trim()}>
            Add this person
          </Button>
        </form>
      </div>
    </details>
  );
}
