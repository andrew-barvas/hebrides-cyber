import type { Metadata } from "next";
import AssetsTabs from "@/components/assetRegister/AssetsTabs";
import { assetRegisterEnabled } from "@/lib/assetRegister/access";

// Its own tab title (IMPROVEMENT-REVIEW-2026-11.md UX fix 5); an account page
// has nothing to rank for, so it stays out of search results.
export const metadata: Metadata = {
  title: "Assets | Hebrides Cyber",
  robots: { index: false, follow: false },
};

// The register's tab only appears once ASSET_REGISTER_ENABLED=true (docs/ASSET-REGISTER.md §15).
export default function AssetsLayout({ children }: { children: React.ReactNode }) {
  if (!assetRegisterEnabled()) return children;
  return (
    <>
      <AssetsTabs />
      {children}
    </>
  );
}
