// The parts a Threat Watch report can have (docs/THREAT-WATCH.md §3.8), kept
// apart from reportBuilder.ts so the dashboard can name them without loading
// any server code.
export const REPORT_SECTIONS = ["board_summary", "headline", "by_threat", "by_asset", "overdue", "approvals", "mitigations", "coverage", "trends", "software"] as const;
export type ReportSection = (typeof REPORT_SECTIONS)[number];
export const SECTION_LABELS: Record<ReportSection, string> = {
  board_summary: "One-page board summary",
  headline: "Headline figures",
  by_threat: "By threat",
  by_asset: "By asset",
  overdue: "Overdue",
  approvals: "Accepted risks and \"not affected\" statements",
  mitigations: "Mitigations",
  coverage: "Coverage gaps",
  trends: "Trends",
  software: "Software parts lists (account owner only)",
};
export const DEFAULT_SECTIONS: ReportSection[] = ["headline", "by_threat", "by_asset", "overdue", "approvals", "mitigations", "coverage", "trends"];
export const REPORT_FORMATS = ["pdf", "csv", "json"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];
export const FORMAT_LABELS: Record<ReportFormat, string> = { pdf: "PDF", csv: "CSV (every row)", json: "JSON" };
