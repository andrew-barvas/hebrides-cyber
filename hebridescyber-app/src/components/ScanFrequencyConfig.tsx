"use client";

// How often a monitored site is scanned, when that should be less often than
// the plan allows (migration 147), saved through POST /api/account/scan-frequency.
import { useId, useState } from "react";
import { getSession } from "@/lib/auth";

const LABELS: Record<string, string> = { "": "As often as your plan allows", "3": "Every 3 days", "7": "Every week" };

export function ScanFrequencyConfig({ targetUrl, everyDays, onChange }: { targetUrl: string; everyDays: number | null; onChange: () => Promise<void> }) {
  const id = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);

  async function save(value: string) {
    if (busy) return;
    setBusy(true);
    setError(false);
    try {
      const session = await getSession();
      const res = await fetch("/api/account/scan-frequency", {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(session ? { Authorization: `Bearer ${session.access_token}` } : {}) },
        body: JSON.stringify({ targetUrl, everyDays: value ? Number(value) : null }),
      });
      if (!res.ok) throw new Error("not saved");
      await onChange();
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-cybermuted">
      <label htmlFor={id}>
        Scanned<span className="sr-only">: {targetUrl}</span>
      </label>
      <select
        id={id}
        value={everyDays === null ? "" : String(everyDays)}
        aria-busy={busy}
        onChange={(e) => void save(e.target.value)}
        className="h-7 rounded-md border border-cyberborder bg-cyberbg px-2 text-[11px] text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 max-md:h-11"
      >
        {Object.entries(LABELS).map(([value, label]) => (
          <option key={value} value={value}>
            {label}
          </option>
        ))}
      </select>
      {error && (
        <span role="alert" className="text-danger">
          Couldn&apos;t save. Please try again.
        </span>
      )}
    </div>
  );
}
