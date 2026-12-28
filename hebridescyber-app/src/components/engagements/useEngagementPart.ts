"use client";

// Loads one part of an engagement and sends changes to it, for the panels in
// this folder. After any change it loads again, so the screen shows what was kept.
import { useCallback, useEffect, useState } from "react";

export function useEngagementPart<T>(url: string, accessToken: string) {
  const [data, setData] = useState<T | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    const r = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    const got = r?.ok ? ((await r.json().catch(() => null)) as T | null) : null;
    setFailed(got === null);
    if (got !== null) setData(got);
  }, [url, accessToken]);
  useEffect(() => {
    void load();
  }, [load]);

  /** True once it has been saved. */
  async function act(body: object, done: string): Promise<boolean> {
    setBusy(true);
    setError(null);
    setNotice("");
    const r = await fetch(url, { method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
    if (r?.ok) setNotice(done);
    else setError(((await r?.json().catch(() => null)) as { error?: string } | null)?.error ?? "That didn't go through. Try again.");
    await load();
    setBusy(false);
    return Boolean(r?.ok);
  }
  return { data, failed, busy, error, notice, act };
}
