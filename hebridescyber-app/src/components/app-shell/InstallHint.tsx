"use client";

// On a phone, one line on how to put the dashboard on the home screen. Shown
// until it's installed or dismissed. Android tells us when it can be installed
// (beforeinstallprompt); an iPhone never does, so it gets the two taps to make.
import { useEffect, useState } from "react";
import { Smartphone, X } from "lucide-react";
import { Button } from "@/components/ui/button";

const DISMISSED = "hc-install-hint";

type InstallEvent = Event & { prompt: () => Promise<unknown> };

const installed = () => window.matchMedia("(display-mode: standalone)").matches || (navigator as Navigator & { standalone?: boolean }).standalone === true;

function dismissedBefore() {
  try {
    return localStorage.getItem(DISMISSED) !== null;
  } catch {
    return false;
  }
}

export default function InstallHint() {
  const [ready, setReady] = useState<InstallEvent | "iphone" | null>(null);

  useEffect(() => {
    if (installed() || dismissedBefore()) return;
    const onReady = (e: Event) => {
      e.preventDefault(); // our line instead of the browser's own bar
      setReady(e as InstallEvent);
    };
    const onInstalled = () => setReady(null);
    window.addEventListener("beforeinstallprompt", onReady);
    window.addEventListener("appinstalled", onInstalled);
    const iphone = /iPhone|iPod/.test(navigator.userAgent) ? window.setTimeout(() => setReady("iphone")) : undefined;
    return () => {
      window.removeEventListener("beforeinstallprompt", onReady);
      window.removeEventListener("appinstalled", onInstalled);
      window.clearTimeout(iphone);
    };
  }, []);

  if (!ready) return null;

  function dismiss() {
    setReady(null);
    try {
      localStorage.setItem(DISMISSED, "dismissed");
    } catch {
      // Private browsing: it will be offered again.
    }
  }

  return (
    <section aria-label="Add to your home screen" className="mb-4 flex items-center gap-3 rounded-lg border border-cyberborder bg-cyberpanel p-3 text-sm text-cybertext md:hidden">
      <Smartphone aria-hidden className="size-5 shrink-0 text-neon" />
      <p className="min-w-0 flex-1">{ready === "iphone" ? "Open this like an app: tap Share, then Add to Home Screen." : "Open this like an app, from your home screen."}</p>
      {ready !== "iphone" && (
        <Button
          size="sm"
          onClick={() => {
            void ready.prompt();
            setReady(null); // the browser lets it be used once
          }}
        >
          Add
        </Button>
      )}
      <Button size="sm" variant="ghost" aria-label="Don't show this again" onClick={dismiss}>
        <X aria-hidden className="size-4" />
      </Button>
    </section>
  );
}
