"use client";

// How many notices are unread, for the menu. Asked for when a page opens or the
// window comes back, at most once a minute. A failed read keeps the last count:
// the list itself says when it can't be read.
import { useCallback, useEffect, useRef, useState } from "react";

const EVERY_MS = 60_000;

export function useUnreadNotices(token: string | undefined, pathname: string): { unread: number; refreshNotices: () => void } {
  const [unread, setUnread] = useState(0);
  const askedAt = useRef(0);
  const latest = useRef(0);

  const ask = useCallback(() => {
    if (!token) return;
    askedAt.current = Date.now();
    const mine = ++latest.current;
    fetch("/api/notices?count=1", { headers: { Authorization: `Bearer ${token}` } })
      .then(async (r) => (r.ok ? ((await r.json()) as { unread?: unknown }).unread : null))
      .then((n) => {
        if (mine === latest.current && typeof n === "number") setUnread(n);
      })
      .catch(() => undefined);
  }, [token]);

  useEffect(() => {
    const due = () => {
      if (Date.now() - askedAt.current >= EVERY_MS) ask();
    };
    due();
    window.addEventListener("focus", due);
    return () => window.removeEventListener("focus", due);
  }, [ask, pathname]);

  return { unread, refreshNotices: ask };
}
