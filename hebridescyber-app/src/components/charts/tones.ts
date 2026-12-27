// Chart colours by what a part means, never by its place in the list. The three
// states were checked with a colour-blindness validator in both themes; amber
// has its own token because the text amber is too close to the red in light mode.
export const CHART_TONES = {
  good: "bg-neon",
  warning: "bg-chart-warning",
  danger: "bg-danger",
  /** A measurement that is neither good nor bad in itself. */
  plain: "bg-neon",
  /** No answer: grey on purpose, so it never reads as a result. */
  none: "bg-cybermuted/50",
} as const;
export type ChartTone = keyof typeof CHART_TONES;
export type ChartPart = { key: string; label: string; tone: ChartTone };
