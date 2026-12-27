import type { Metadata } from "next";
import IdleCover from "@/components/app-shell/IdleCover";

// Its own tab title (IMPROVEMENT-REVIEW-2026-11.md UX fix 5); an account page
// has nothing to rank for, so it stays out of search results.
export const metadata: Metadata = {
  title: "Admin | Hebrides Cyber",
  robots: { index: false, follow: false },
};

export default function AdminLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <IdleCover />
      {children}
    </>
  );
}
