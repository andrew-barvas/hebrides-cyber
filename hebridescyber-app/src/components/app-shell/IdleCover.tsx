"use client";

// Covers the dashboard once nobody has used it for a while (MB-08), so a phone
// or a laptop left open doesn't go on showing every weakness. A courtesy, not a
// lock: anyone holding the device can press the button. What really ends a
// sign-in is its age (signInAge.ts) and "Signed-in devices" on the Security page.
//
// Tabs share the time of the last use through localStorage, so reading in one
// tab doesn't cover the others. Nothing on the page is lost: it is covered, not
// taken away. Unless the person chose to be signed out as well (idleSignOut.ts):
// then, after that longer time, the sign-in ends and the page is left.
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { EyeOff } from "lucide-react";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { endIdleSignIn, signOutHere } from "@/lib/auth";
import { idleSignOutDue, idleSignOutMinutes, LAST_USED_KEY } from "@/lib/idleSignOut";

export const IDLE_MINUTES = 15;
export { LAST_USED_KEY };
const IDLE_MS = IDLE_MINUTES * 60_000;
const CHECK_EVERY_MS = 15_000;
/** One write at most this often, not one for every movement of the mouse. */
const WRITE_EVERY_MS = 10_000;
const USES = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart", "scroll"] as const;

/** A full page load, so nothing that was on the page stays in memory. */
function leave() {
  const here = window.location.pathname + window.location.search;
  window.location.replace(`/login?ended=idle&redirect=${encodeURIComponent(here)}`);
}

/** Is it time to cover the page? A last use in the future means the clock was changed: cover it rather than trust it. */
export function isIdle(lastUsed: number, now: number): boolean {
  return now - lastUsed >= IDLE_MS || lastUsed - now > 60_000;
}

export default function IdleCover() {
  const [covered, setCovered] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const lastUsed = useRef(0);
  const written = useRef(0);

  const markUsed = useCallback((now: number) => {
    lastUsed.current = now;
    if (Math.abs(now - written.current) < WRITE_EVERY_MS) return;
    written.current = now;
    try {
      localStorage.setItem(LAST_USED_KEY, String(now));
    } catch {
      // Storage is off: each tab keeps its own time.
    }
  }, []);

  useEffect(() => {
    let state: "opening" | "open" | "gone" = "opening";
    const signOut = (ending: Promise<unknown>) => {
      state = "gone";
      setLeaving(true);
      setCovered(true);
      // However that goes, don't stay on the page.
      void Promise.race([ending.catch(() => undefined), new Promise((r) => setTimeout(r, 5_000))]).then(leave);
    };
    const check = () => {
      if (state !== "open") return true;
      let shared = 0;
      try {
        shared = Number(localStorage.getItem(LAST_USED_KEY)) || 0;
      } catch {
        // As above.
      }
      const now = Date.now();
      // Used in either place is used, but a time from a clock that was ahead isn't.
      if (idleSignOutDue(Math.max(lastUsed.current, shared), now)) {
        signOut(signOutHere());
        return true;
      }
      const idle = [lastUsed.current, shared].every((t) => isIdle(t, now));
      setCovered(idle);
      return idle;
    };
    // Checked first: the touch that wakes a phone must not count as having been here.
    const used = () => {
      const now = Date.now();
      if (now - lastUsed.current < 1000 && now >= lastUsed.current) return;
      if (!check()) markUsed(now);
    };
    const open = () => {
      state = "open";
      markUsed(Date.now());
    };
    // Opening the page counts as a use, but not before asking whether it was left too long.
    if (idleSignOutMinutes() === null) open();
    else void endIdleSignIn().catch(() => false).then((ended) => state === "opening" && (ended ? signOut(Promise.resolve()) : open()));
    const timer = setInterval(check, CHECK_EVERY_MS);
    for (const e of USES) window.addEventListener(e, used, { passive: true, capture: true });
    for (const e of ["focus", "pageshow", "storage"]) window.addEventListener(e, check);
    document.addEventListener("visibilitychange", check);
    return () => {
      state = "gone";
      clearInterval(timer);
      for (const e of USES) window.removeEventListener(e, used, { capture: true });
      for (const e of ["focus", "pageshow", "storage"]) window.removeEventListener(e, check);
      document.removeEventListener("visibilitychange", check);
    };
  }, [markUsed]);

  // Nothing beneath can be reached by keyboard, read out or printed, and the
  // person goes back to where they were.
  const cover = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    if (!covered) return;
    const back = document.activeElement;
    const beneath = [...document.body.children].filter((e) => e !== cover.current && !e.hasAttribute("inert"));
    for (const e of beneath) {
      e.setAttribute("inert", "");
      e.classList.add("print:hidden");
    }
    button.current?.focus();
    return () => {
      for (const e of beneath) {
        e.removeAttribute("inert");
        e.classList.remove("print:hidden");
      }
      if (back instanceof HTMLElement) back.focus();
    };
  }, [covered]);

  if (!covered) return null;
  // On the body, above any open dialog, and usable even while one holds the page.
  return createPortal(
    <div ref={cover} role="dialog" aria-modal="true" aria-label="Dashboard hidden" className="pointer-events-auto fixed inset-0 z-[1000] flex items-center justify-center overflow-auto bg-cyberbg p-4 text-cybertext">
      <EmptyState
        icon={<EyeOff />}
        title="We've hidden your dashboard"
        description={leaving ? "Nobody had used it for the time you chose, so we're signing this browser out." : `Nobody had used it for ${IDLE_MINUTES} minutes. Nothing has changed, and you're still signed in.`}
        action={
          leaving ? undefined : <Button
            ref={button}
            onClick={() => {
              written.current = 0;
              markUsed(Date.now());
              setCovered(false);
            }}
          >
            Show my dashboard
          </Button>
        }
      />
    </div>,
    document.body
  );
}
