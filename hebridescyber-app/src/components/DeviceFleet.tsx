"use client";

// How the account's devices stand, and whether that is getting better.
import { useEffect, useState } from "react";
import { ColumnChart } from "@/components/charts/ColumnChart";
import { Legend } from "@/components/charts/Legend";
import { SplitBar } from "@/components/charts/SplitBar";
import type { ChartPart } from "@/components/charts/tones";
import { Card, CardTitle } from "@/components/ui/card";
import { SegmentedControl } from "@/components/ui/segmented-control";
import { StatCard } from "@/components/ui/stat-card";
import { summariseFleet, summariseProtection, type FleetDevice } from "@/lib/deviceAgent/fleet";
import type { DeviceDay } from "@/lib/deviceAgent/history";

// Worst first, so it sits on the baseline where heights are easiest to compare.
const PARTS: readonly ChartPart[] = [
  { key: "fails", label: "Miss the 14-day rule", tone: "danger" },
  { key: "at_risk", label: "Updates due", tone: "warning" },
  { key: "passes", label: "Meet the rule", tone: "good" },
  { key: "no_evidence", label: "No recent evidence", tone: "none" },
];
type Days = "30" | "90";
const dayLabel = (d: string) => new Date(`${d}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });

function FleetHistory({ token }: { token: string }) {
  const [days, setDays] = useState<Days>("30");
  const [state, setState] = useState<{ days: DeviceDay[] } | "loading" | "error">("loading");
  useEffect(() => {
    let cancelled = false;
    fetch(`/api/agent/history?days=${days}`, { headers: { Authorization: `Bearer ${token}` } })
      .then(async (r) => {
        if (!r.ok) throw new Error();
        const body = (await r.json()) as { days: DeviceDay[] };
        if (!cancelled) setState(body);
      })
      .catch(() => {
        if (!cancelled) setState("error");
      });
    return () => {
      cancelled = true;
    };
  }, [token, days]);

  return (
    <Card className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <CardTitle>Patching over time</CardTitle>
        <SegmentedControl
          aria-label="Time shown"
          value={days}
          onChange={setDays}
          options={[
            { value: "30", label: "30 days" },
            { value: "90", label: "90 days" },
          ]}
        />
      </div>
      {state === "loading" ? (
        <p className="min-h-52 text-sm text-cybermuted">Loading history…</p>
      ) : state === "error" ? (
        <p role="alert" className="text-sm text-warning">We couldn&apos;t read the history just now. Reload the page to try again.</p>
      ) : state.days.length < 2 ? (
        <p className="text-sm text-cybermuted">We&apos;ve started keeping a daily record. The chart appears once there are two days to compare.</p>
      ) : (
        <ColumnChart title="Devices by status, each day" unit="Day" parts={PARTS} columns={state.days.map(({ day, passes, at_risk, fails, no_evidence }) => ({ key: day, label: dayLabel(day), values: { passes, at_risk, fails, no_evidence } }))} />
      )}
    </Card>
  );
}

function CountBars({ items, total }: { items: readonly { title: string; devices: number }[]; total: number }) {
  return (
    <ul className="space-y-3 text-sm">
      {items.map((u) => (
        <li key={u.title}>
          <div className="mb-1 flex justify-between gap-3 text-cybertext">
            <span className="min-w-0 break-words">{u.title}</span>
            <span className="shrink-0 tabular-nums text-cybermuted">
              {u.devices} device{u.devices === 1 ? "" : "s"}
            </span>
          </div>
          <div className="h-2 rounded-full bg-cyberborder" aria-hidden="true">
            <div className="h-2 rounded-full bg-danger" style={{ width: `${(u.devices / total) * 100}%` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

export default function DeviceFleet({ devices, token }: { devices: readonly FleetDevice[]; token: string }) {
  const { total, byOs, topUpdates, updatesOverdue } = summariseFleet(devices);
  const protection = summariseProtection(devices);
  return (
    <section aria-label="Overview" className="space-y-4">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard label="Meet the rule" value={total.passes} suffix={`/ ${devices.length}`} tone="brand" />
        <StatCard label="Miss the rule" value={total.fails} tone={total.fails ? "danger" : "muted"} />
        <StatCard label="Updates due" value={total.at_risk} tone={total.at_risk ? "warning" : "muted"} />
        <StatCard label="No recent evidence" value={total.no_evidence} tone={total.no_evidence ? "warning" : "muted"} />
      </div>
      <FleetHistory token={token} />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="space-y-3">
          <CardTitle>By operating system</CardTitle>
          <ul className="space-y-3 text-sm">
            {byOs.map((o) => (
              <li key={o.os}>
                <div className="mb-1 flex justify-between text-cybertext">
                  <span>{o.os}</span>
                  <span className="tabular-nums text-cybermuted">{o.devices}</span>
                </div>
                <SplitBar label={o.os} parts={PARTS} values={o.counts} />
              </li>
            ))}
          </ul>
          <Legend parts={PARTS} />
        </Card>
        <Card className="space-y-3">
          <CardTitle>Overdue on the most devices</CardTitle>
          {topUpdates.length === 0 ? (
            <p className="text-sm text-cybermuted">{total.no_evidence === devices.length ? "No device has a recent report to go on." : "No device with a recent report has anything overdue."}</p>
          ) : (
            <>
              <CountBars items={topUpdates} total={devices.length} />
              <p className="text-xs text-cybermuted">
                {updatesOverdue > topUpdates.length ? `The ${topUpdates.length} most widespread of ${updatesOverdue}. ` : ""}Bars are out of all {devices.length} device{devices.length === 1 ? "" : "s"}.
              </p>
            </>
          )}
        </Card>
        {protection.reporting > 0 && (
          <Card className="space-y-3 lg:col-span-2">
            <CardTitle>Protection problems</CardTitle>
            {protection.problems.length === 0 ? <p className="text-sm text-cybermuted">Nothing found on the devices that sent their settings. Open a device to see what couldn&apos;t be checked.</p> : <CountBars items={protection.problems} total={protection.reporting} />}
            <p className="text-xs text-cybermuted">
              Settings, disk space and open services, from the {protection.reporting} device{protection.reporting === 1 ? "" : "s"} with a recent report that includes them. Windows and Linux only.
            </p>
          </Card>
        )}
      </div>
    </section>
  );
}
