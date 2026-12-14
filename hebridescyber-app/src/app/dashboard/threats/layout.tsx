import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { threatWatchEnabled } from "@/lib/threatWatch/config";

export const metadata: Metadata = {
  title: "Threat Watch | Hebrides Cyber",
  robots: { index: false, follow: false },
};

// Threat Watch merges dark: until THREAT_WATCH_ENABLED=true these pages 404
// (docs/THREAT-WATCH.md §10.4).
export default function ThreatWatchLayout({ children }: { children: React.ReactNode }) {
  if (!threatWatchEnabled()) notFound();
  return children;
}
