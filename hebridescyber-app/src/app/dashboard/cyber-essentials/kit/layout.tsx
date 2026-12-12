import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Kit Watch | Hebrides Cyber",
  robots: { index: false, follow: false },
};

export default function KitWatchLayout({ children }: { children: React.ReactNode }) {
  return children;
}
