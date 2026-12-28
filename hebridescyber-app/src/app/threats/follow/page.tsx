// Where the links in our follow emails lead: start the emails, or stop them.
import type { Metadata } from "next";
import Link from "next/link";
import FollowLink from "@/components/threatWatch/FollowLink";

export const metadata: Metadata = { title: "Threat emails | Hebrides Cyber", robots: { index: false, follow: false }, referrer: "no-referrer" };

export default function FollowPage() {
  return (
    <div className="bg-slatelight dark:bg-cyberbg min-h-screen">
      <div className="mx-auto max-w-xl px-6 pt-14 pb-16">
        <h1 className="text-3xl font-bold text-slatedark dark:text-cybertext">Threat emails</h1>
        <FollowLink />
        <p className="mt-8 text-sm">
          <Link href="/threats" className="text-atlantic underline-offset-2 hover:underline dark:text-neon">
            See all threat advisories
          </Link>
        </p>
      </div>
    </div>
  );
}
