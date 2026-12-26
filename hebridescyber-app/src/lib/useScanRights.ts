"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { SCAN_ACTIONS, type ScanAction, type ScanRights } from "./scanRights";
import { supabase } from "./supabaseClient";

type State =
  | { kind: "loading" }
  | { kind: "own" }
  | { kind: "shared"; rights: ScanRights }
  /** Someone else's scan, and we couldn't ask what your role allows. */
  | { kind: "unknown" };

/**
 * What the signed-in person may do with this scan. Until it's known nothing is
 * offered. When whose scan it is can't be read, everything is, as it always
 * was: hiding buttons is a courtesy, and the server decides either way.
 */
export function useScanRights(scanId: string | undefined, userId: string | null, token: string | null): { state: State; may: (action: ScanAction) => boolean } {
  // Kept with the scan it answers for, so moving to another scan starts again.
  const [answer, setAnswer] = useState<{ scanId: string; state: State } | null>(null);
  const state = useMemo<State>(() => (answer && answer.scanId === scanId ? answer.state : { kind: "loading" }), [answer, scanId]);

  useEffect(() => {
    if (!scanId || !userId || !token) return;
    let cancelled = false;
    (async (): Promise<State> => {
      const { data } = await supabase.from("scans").select("owner").eq("id", scanId).maybeSingle();
      const owner = (data as { owner?: string } | null)?.owner;
      if (!owner || owner === userId) return { kind: "own" };
      const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/rights`, { headers: { Authorization: `Bearer ${token}` } });
      return res.ok ? { kind: "shared", rights: (await res.json()) as ScanRights } : { kind: "unknown" };
    })()
      .catch((): State => ({ kind: "unknown" }))
      .then((next) => {
        if (!cancelled) setAnswer({ scanId, state: next });
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, userId, token]);

  const may = useCallback((action: ScanAction) => (state.kind === "own" ? SCAN_ACTIONS.includes(action) : state.kind === "shared" && state.rights.actions.includes(action)), [state]);
  return { state, may };
}
