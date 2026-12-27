"use client";

// On a phone, one line on how to put the dashboard on the home screen. Shown
// until it's installed or dismissed. Android tells us when it can be installed
// (kept by InstallOffer); an iPhone never does, so it gets the two taps to make.
import { useEffect, useState, useSyncExternalStore } from "react";
import { Smartphone, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { dismissedBefore, getOffer, installed, rememberDismissed, setOffer, subscribeOffer } from "@/lib/installOffer";

export default function InstallHint() {
  const offer = useSyncExternalStore(subscribeOffer, getOffer, () => null);
  const [iphone, setIphone] = useState(false);

  useEffect(() => {
    if (installed() || dismissedBefore() || !/iPhone|iPod/.test(navigator.userAgent)) return;
    const timer = window.setTimeout(() => setIphone(true));
    return () => window.clearTimeout(timer);
  }, []);

  if (!offer && !iphone) return null;

  return (
    <section aria-label="Add to your home screen" className="mb-4 flex items-center gap-3 rounded-lg border border-cyberborder bg-cyberpanel p-3 text-sm text-cybertext md:hidden">
      <Smartphone aria-hidden className="size-5 shrink-0 text-neon" />
      <p className="min-w-0 flex-1">{offer ? "Open this like an app, from your home screen." : "Open this like an app: tap Share, then Add to Home Screen."}</p>
      {offer && (
        <Button
          size="sm"
          onClick={() => {
            void offer.prompt();
            setOffer(null); // the browser lets it be used once
          }}
        >
          Add
        </Button>
      )}
      <Button
        size="sm"
        variant="ghost"
        aria-label="Don't show this again"
        onClick={() => {
          rememberDismissed();
          setIphone(false);
          setOffer(null);
        }}
      >
        <X aria-hidden className="size-4" />
      </Button>
    </section>
  );
}
