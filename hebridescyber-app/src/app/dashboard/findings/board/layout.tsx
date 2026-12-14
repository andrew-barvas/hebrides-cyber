import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Findings board | Hebrides Cyber",
  robots: { index: false, follow: false },
};

export default function FindingsBoardLayout({ children }: { children: React.ReactNode }) {
  return children;
}
