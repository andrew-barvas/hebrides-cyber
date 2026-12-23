import type { Metadata } from "next";

// pricing/page.tsx is a client component and can't export metadata itself;
// without this the page (priority 0.9 in the sitemap) inherits the home page's
// title and description.
export const metadata: Metadata = {
  title: "Pricing: website security scanning and Lookout | Hebrides Cyber",
  description:
    "Simple monthly pricing for automated website security scanning and managed exposure reviews for UK businesses. Start with a free scan.",
  alternates: { canonical: "/pricing" },
};

export default function PricingLayout({ children }: { children: React.ReactNode }) {
  return children;
}
