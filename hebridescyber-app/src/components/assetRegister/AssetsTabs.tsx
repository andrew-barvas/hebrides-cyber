"use client";

// The Assets section's views. The register's shows only while its flag is on
// (docs/ASSET-REGISTER.md §8.1). The current one carries aria-current.
import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/utils";

const TABS = [
  { href: "/dashboard/assets", label: "Sites and discovery" },
  { href: "/dashboard/assets/changes", label: "Changes" },
  { href: "/dashboard/assets/register", label: "Register" },
] as const;

export default function AssetsTabs({ register }: { register: boolean }) {
  const path = usePathname() ?? "";
  const current = (TABS.slice(1).find((t) => path.startsWith(t.href)) ?? TABS[0]).href;
  return (
    <nav aria-label="Assets views" className="mb-6 flex gap-1 border-b border-cyberborder">
      {TABS.filter((t) => register || t.label !== "Register").map((t) => (
        <Link
          key={t.href}
          href={t.href}
          aria-current={t.href === current ? "page" : undefined}
          className={cn(
            "-mb-px inline-flex min-h-10 items-center border-b-2 px-3 text-sm focus-visible:outline-solid focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-neon",
            t.href === current ? "border-neon text-cybertext" : "border-transparent text-cybermuted hover:text-cybertext"
          )}
        >
          {t.label}
        </Link>
      ))}
    </nav>
  );
}
