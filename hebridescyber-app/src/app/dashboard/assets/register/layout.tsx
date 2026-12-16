import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { assetRegisterEnabled } from "@/lib/assetRegister/access";

export const metadata: Metadata = {
  title: "Asset register | Hebrides Cyber",
  robots: { index: false, follow: false },
};

// The asset register merges dark: until ASSET_REGISTER_ENABLED=true these
// pages 404 (docs/ASSET-REGISTER.md §15).
export default function AssetRegisterLayout({ children }: { children: React.ReactNode }) {
  if (!assetRegisterEnabled()) notFound();
  return children;
}
