import type { Metadata } from "next";
import AppShell from "@/components/app-shell/AppShell";
import { threatWatchEnabled } from "@/lib/threatWatch/config";

export const metadata: Metadata = {
  title: "Dashboard · Hebrides Cyber",
  robots: { index: false, follow: false },
};

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  return <AppShell threatWatch={threatWatchEnabled()}>{children}</AppShell>;
}
