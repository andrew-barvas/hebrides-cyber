import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Phishing awareness | Hebrides Cyber",
  robots: { index: false, follow: false },
};

export default function AwarenessLayout({ children }: { children: React.ReactNode }) {
  return children;
}
