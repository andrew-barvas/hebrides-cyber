"use client";

// The Re-check plan panel in the admin Engagements tab: for each rated finding, is a safe
// re-check worth running, does one exist, and would the worker allow it now
// (/api/admin/exploit-simulations, docs/EXPLOITABILITY-ENGINE.md §3.4)?
//
// A plan only. Making one, or marking it reviewed, starts nothing and sends nothing.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { CardTitle } from "@/components/ui/card";
import { canPlanRechecks, formatWhen } from "@/lib/engagementStatus";
import { bandText, confidenceText } from "@/lib/exploitability/labels";
import type { SimulationStatus, StoredSimulation } from "@/lib/exploitability/load";
import { PRECONDITION_VOCABULARY } from "@/lib/exploitability/preconditions/vocabulary";
import type { EngagementState, SimulationItem } from "@/lib/exploitability/types";
import { apiFetch } from "../_shared";

const GROUPS: readonly [SimulationItem["recommendation"], string, string][] = [
  ["validate", "Worth re-checking", "A safe re-check exists, and every check the worker makes would pass now."],
  ["blocked", "Blocked for now", "Sort out what's listed, then plan again. Nothing here can be overridden."],
  ["cannot_validate", "No safe re-check exists", "Report these as assessed, not confirmed, or check them by hand."],
  ["no_validation_needed", "Already firm", "The evidence is strong enough without another check."],
];

const STATUS: Readonly<Record<SimulationStatus, string>> = {
  planned: "Not reviewed yet",
  accepted: "Reviewed",
  validation_scheduled: "Re-check scheduled",
  superseded: "Replaced by a newer plan",
  withdrawn: "Withdrawn",
};

type Coverage = { withoutFindings: string[]; incomplete: boolean };
const requests = (n: number) => `${n} request${n === 1 ? "" : "s"}`;

function Item({ item }: { item: SimulationItem }) {
  const failed = item.recommendation === "blocked" ? item.gates.filter((g) => !g.pass) : [];
  return (
    <li className="rounded-md border border-cyberborder p-3 text-sm">
      <p className="break-words font-medium">{item.title}</p>
      <p className="break-all text-xs text-cybermuted">{item.host}</p>
      <p className="mt-1 text-xs">
        {bandText(item.assessment.band, item.assessment.nonIntrusive)}, {confidenceText(item.assessment.band, item.assessment.confidence)}
      </p>
      {item.recommendation === "validate" && (
        <p className="mt-1 text-xs text-cybermuted">
          {item.wouldSettle.length > 0 && `Would settle: ${item.wouldSettle.map((id) => PRECONDITION_VOCABULARY[id].label.toLowerCase()).join(", ")}. `}
          Sends at most {requests(item.budget.maxRequests)}. If confirmed, the rating becomes &quot;Reproduced&quot;. If not, it stays as it is.
        </p>
      )}
      {failed.length > 0 && (
        <ul className="mt-1 list-disc pl-5 text-xs text-warning">
          {failed.map((g) => (
            <li key={g.id}>{g.reason}</li>
          ))}
        </ul>
      )}
    </li>
  );
}

export default function RecheckPlanPanel({ engagementId, state, token }: { engagementId: string; state: EngagementState; token: string }) {
  const [simulation, setSimulation] = useState<StoredSimulation | null>(null);
  const [coverage, setCoverage] = useState<Coverage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setSimulation((await apiFetch<{ simulation: StoredSimulation | null }>(`/api/admin/exploit-simulations?engagementId=${engagementId}`, token)).simulation);
    } catch (e) {
      setError(`Couldn't load the re-check plan: ${(e as Error).message}`);
    }
  }, [engagementId, token]);

  useEffect(() => {
    void load();
  }, [load]);

  async function act(work: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const make = () =>
    act(async () => {
      const r = await apiFetch<{ simulation: StoredSimulation } & Coverage>("/api/admin/exploit-simulations", token, { method: "POST", body: JSON.stringify({ engagementId }) });
      setSimulation(r.simulation);
      setCoverage({ withoutFindings: r.withoutFindings, incomplete: r.incomplete });
    });
  const review = (id: string, status: "accepted" | "withdrawn") =>
    act(async () => {
      await apiFetch(`/api/admin/exploit-simulations/${id}`, token, { method: "PATCH", body: JSON.stringify({ status }) });
      await load();
    });

  const plan = simulation?.plan;
  const open = simulation?.status === "planned" || simulation?.status === "accepted";

  return (
    <section className="space-y-3 border-t border-cyberborder pt-4">
      <CardTitle as="h3">Re-check plan</CardTitle>
      <p className="text-sm text-cybermuted">Which findings are worth confirming with a safe re-check, and what&apos;s in the way. This only plans: it starts nothing and sends nothing.</p>
      {error && <Alert variant="danger">{error}</Alert>}

      {simulation && plan && (
        <>
          <p className="text-sm">
            {STATUS[simulation.status]}. Made {formatWhen(simulation.createdAt)}, so what&apos;s blocked may have changed since.
            {plan.totals.validate > 0 && ` Re-checking everything suggested would send at most ${requests(plan.totals.maxRequests)} in total.`}
          </p>
          {plan.items.length === 0 && <p className="text-sm">There are no rated findings to plan for.</p>}
          {GROUPS.map(([key, title, help]) => {
            const items = plan.items.filter((i) => i.recommendation === key);
            if (items.length === 0) return null;
            return (
              <div key={key} className="space-y-2">
                <h4 className="font-medium">
                  {title} ({items.length})
                </h4>
                <p className="text-xs text-cybermuted">{help}</p>
                <ul className="space-y-2">
                  {items.map((i) => (
                    <Item key={`${i.host}|${i.checkId}`} item={i} />
                  ))}
                </ul>
              </div>
            );
          })}
          <div className="space-y-1 text-xs text-cybermuted">
            {plan.omitted > 0 && <p>{plan.omitted} lower-rated findings didn&apos;t fit in this plan.</p>}
            {simulation.refused.map((r) => (
              <p key={r.host} className="break-words">
                {r.host} was left out ({r.reason.replace(/_/g, " ")}).
              </p>
            ))}
            {coverage && coverage.withoutFindings.length > 0 && <p className="break-words">Nothing to plan for {coverage.withoutFindings.join(", ")}: not scanned yet, or nothing was rated.</p>}
            {coverage?.incomplete && <p>There are more findings than one plan can read, so some are missing.</p>}
          </div>
        </>
      )}

      <div className="flex flex-wrap gap-2">
        <Button variant="secondary" disabled={busy || !canPlanRechecks(state)} onClick={() => void make()}>
          {plan ? "Plan again" : "Plan re-checks"}
        </Button>
        {simulation?.status === "planned" && (
          <Button disabled={busy} onClick={() => void review(simulation.id, "accepted")}>
            Mark as reviewed
          </Button>
        )}
        {simulation && open && (
          <Button variant="ghost" disabled={busy} onClick={() => void review(simulation.id, "withdrawn")}>
            Withdraw plan
          </Button>
        )}
      </div>
      {!canPlanRechecks(state) && <p className="text-xs text-cybermuted">Re-checks can be planned once the scope is agreed, until testing ends.</p>}
    </section>
  );
}
