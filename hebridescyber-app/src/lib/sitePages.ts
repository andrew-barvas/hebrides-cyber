import type { MetadataRoute } from "next";

/** Every public page with a fixed address: the sitemap lists them, and tests/e2e/accessibility.spec.ts checks each one. */
export const SITE_PAGES: { path: string; changeFrequency: MetadataRoute.Sitemap[number]["changeFrequency"]; priority: number }[] = [
  { path: "", changeFrequency: "weekly", priority: 1.0 },
  { path: "/scanner", changeFrequency: "monthly", priority: 0.9 },
  { path: "/pricing", changeFrequency: "monthly", priority: 0.9 },
  { path: "/what-we-check", changeFrequency: "monthly", priority: 0.8 },
  { path: "/how-scoring-works", changeFrequency: "monthly", priority: 0.5 },
  { path: "/scan-traffic", changeFrequency: "monthly", priority: 0.4 },
  { path: "/check", changeFrequency: "monthly", priority: 0.8 },
  { path: "/web-check-alternative", changeFrequency: "monthly", priority: 0.8 },
  { path: "/cyber-essentials", changeFrequency: "monthly", priority: 0.8 },
  { path: "/ai-threats", changeFrequency: "monthly", priority: 0.6 },
  { path: "/sample-reports", changeFrequency: "monthly", priority: 0.6 },
  { path: "/sbom", changeFrequency: "monthly", priority: 0.5 },
  { path: "/services", changeFrequency: "monthly", priority: 0.7 },
  { path: "/lookout", changeFrequency: "monthly", priority: 0.8 },
  { path: "/lookout/sample", changeFrequency: "monthly", priority: 0.5 },
  { path: "/blog", changeFrequency: "daily", priority: 0.7 },
  { path: "/how-we-write", changeFrequency: "yearly", priority: 0.3 },
  { path: "/agencies", changeFrequency: "monthly", priority: 0.6 },
  { path: "/docs/ci", changeFrequency: "monthly", priority: 0.5 },
  { path: "/docs/api", changeFrequency: "monthly", priority: 0.5 },
  { path: "/contact", changeFrequency: "yearly", priority: 0.5 },
  { path: "/trust", changeFrequency: "monthly", priority: 0.4 },
  { path: "/privacy", changeFrequency: "yearly", priority: 0.2 },
  { path: "/terms", changeFrequency: "yearly", priority: 0.2 },
];
