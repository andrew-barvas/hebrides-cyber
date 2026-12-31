"use client";

// Loads the page's data again when it has been open for a while, so a tab left
// open for days doesn't show an old list as today's. Filters and scroll stay.
import { useEffect } from "react";
import { useRouter } from "next/navigation";

const CHECK_EVERY_MS = 5 * 60_000;

export default function RefreshWhenStale({ minutes }: { minutes: number }) {
  const router = useRouter();
  useEffect(() => {
    let loadedAt = Date.now();
    const check = () => {
      if (document.visibilityState !== "visible" || Date.now() - loadedAt < minutes * 60_000) return;
      loadedAt = Date.now();
      router.refresh();
    };
    const timer = setInterval(check, CHECK_EVERY_MS);
    document.addEventListener("visibilitychange", check);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", check);
    };
  }, [router, minutes]);
  return null;
}
