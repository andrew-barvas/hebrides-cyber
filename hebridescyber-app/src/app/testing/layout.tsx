import type { Metadata } from "next";

// For testers assigned to an engagement (migration 171). Exploit isn't launched, so
// nothing links here: an admin sends the tester the address.
export const metadata: Metadata = {
  title: "Testing | Hebrides Cyber",
  robots: { index: false, follow: false },
};

export default function TestingLayout({ children }: { children: React.ReactNode }) {
  return <div className="mx-auto max-w-5xl space-y-6 px-6 py-10">{children}</div>;
}
