"use client";

// When a monitored site's scheduled scans may run (migration 031), saved
// through POST /api/account/scan-windows. Collapsed by default, like the other
// per-site settings in MonitoredTargets.tsx.
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { getSession } from "@/lib/auth";
import { scanWindowProblem } from "@/lib/scanWindows";

export type SavedScanWindow = { start: string | null; end: string | null; tz: string | null };

/** The database returns "22:00:00"; a time input and a reader want "22:00". */
const short = (time: string | null) => time?.slice(0, 5) ?? "";
const localZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || "Europe/London";

export function ScanWindowConfig({ targetUrl, current, onChange }: { targetUrl: string; current: SavedScanWindow; onChange: () => Promise<void> }) {
  const id = useId();
  const isSet = Boolean(current.start && current.end);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [tz, setTz] = useState("Europe/London");

  function edit() {
    setStart(short(current.start) || "22:00");
    setEnd(short(current.end) || "06:00");
    setTz(isSet && current.tz ? current.tz : localZone());
    setError(null);
    setOpen(true);
  }

  async function save(from: string | null, to: string | null) {
    const problem = scanWindowProblem({ startTime: from, endTime: to, timezone: tz });
    if (problem) return setError(problem);
    setBusy(true);
    setError(null);
    try {
      const session = await getSession();
      const res = await fetch("/api/account/scan-windows", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(session ? { Authorization: `Bearer ${session.access_token}` } : {}) },
        body: JSON.stringify({ targetUrl, scanWindowStart: from, scanWindowEnd: to, scanWindowTz: tz }),
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => null)) as { error?: string } | null;
        setError(res.status < 500 && body?.error ? body.error : "Couldn't save. Please try again.");
        return;
      }
      setOpen(false);
      await onChange();
    } catch {
      setError("Couldn't save. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  if (!open) {
    return (
      <button type="button" onClick={edit} className="mt-1.5 flex min-h-6 items-center gap-1.5 text-left text-[11px] text-cybermuted transition-colors hover:text-neon max-md:min-h-11">
        <span className="rounded-full border border-cyberborder px-2 py-0.5 font-mono text-[10px]">
          {isSet ? `${short(current.start)} to ${short(current.end)}, ${current.tz ?? "UTC"}` : "Any time"}
        </span>
        scan window
      </button>
    );
  }

  const zones = [...new Set([tz, localZone(), "Europe/London", "UTC"])];
  return (
    <div className="mt-2 space-y-3 rounded-md border border-cyberborder bg-cyberbg/50 p-3">
      <p className="text-xs text-cybermuted">Scheduled scans of this site will only start between these times. A scan that has started runs to its end.</p>
      <div className="grid gap-3 sm:grid-cols-3">
        <div>
          <Label htmlFor={`${id}-start`}>From</Label>
          <Input id={`${id}-start`} type="time" value={start} onChange={(e) => setStart(e.target.value)} />
        </div>
        <div>
          <Label htmlFor={`${id}-end`}>Until</Label>
          <Input id={`${id}-end`} type="time" value={end} onChange={(e) => setEnd(e.target.value)} />
        </div>
        <div>
          <Label htmlFor={`${id}-tz`}>Time zone</Label>
          <select className="h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus:border-neon focus:outline-hidden" id={`${id}-tz`} value={tz} onChange={(e) => setTz(e.target.value)}>
            {zones.map((z) => (
              <option key={z} value={z}>
                {z}
              </option>
            ))}
          </select>
        </div>
      </div>
      <p className="text-xs text-cybermuted">At least 4 hours, and longer is better: we check a few times a day, so a short window can miss a day. &quot;Scan now&quot; isn&apos;t affected.</p>
      {error && (
        <p role="alert" className="text-xs text-danger">
          {error}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" disabled={busy} onClick={() => save(start || null, end || null)}>
          {busy ? "Saving…" : "Save window"}
        </Button>
        {isSet && (
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => save(null, null)}>
            Allow any time
          </Button>
        )}
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => setOpen(false)}>
          Cancel
        </Button>
      </div>
    </div>
  );
}
