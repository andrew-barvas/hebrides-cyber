"use client";

// In the root layout: keeps Android's install offer until the dashboard's hint
// can show it. The browser's own prompt is held back only where our hint will
// appear, which is on phones that haven't dismissed it.
import { useEffect } from "react";
import { dismissedBefore, installed, setOffer, type InstallEvent } from "@/lib/installOffer";

export default function InstallOffer() {
  useEffect(() => {
    const onReady = (e: Event) => {
      if (!window.matchMedia("(max-width: 767px)").matches || installed() || dismissedBefore()) return;
      e.preventDefault();
      setOffer(e as InstallEvent);
    };
    const onInstalled = () => setOffer(null);
    window.addEventListener("beforeinstallprompt", onReady);
    window.addEventListener("appinstalled", onInstalled);
    return () => {
      window.removeEventListener("beforeinstallprompt", onReady);
      window.removeEventListener("appinstalled", onInstalled);
    };
  }, []);
  return null;
}
