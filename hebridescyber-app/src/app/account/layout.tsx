import type { Metadata } from "next";
import AppShell from "@/components/app-shell/AppShell";
import OfflineSupport from "@/components/app-shell/OfflineSupport";
import { threatWatchEnabled } from "@/lib/threatWatch/config";

export const metadata: Metadata = {
  title: "Account · Hebrides Cyber",
  robots: { index: false, follow: false },
};

export default function AccountLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <OfflineSupport on={process.env.OFFLINE_PAGE_OFF !== "true"} />
      <AppShell threatWatch={threatWatchEnabled()}>
        {children}
      </AppShell>
    </>
  );
}
