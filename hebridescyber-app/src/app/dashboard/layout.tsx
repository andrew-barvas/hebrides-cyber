import type { Metadata } from "next";
import AppShell from "@/components/app-shell/AppShell";
import InstallHint from "@/components/app-shell/InstallHint";
import OfflineSupport from "@/components/app-shell/OfflineSupport";
import { threatWatchEnabled } from "@/lib/threatWatch/config";

export const metadata: Metadata = {
  title: "Dashboard · Hebrides Cyber",
  robots: { index: false, follow: false },
};

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <OfflineSupport on={process.env.OFFLINE_PAGE_OFF !== "true"} />
      <AppShell threatWatch={threatWatchEnabled()}>
        <InstallHint />
        {children}
      </AppShell>
    </>
  );
}
