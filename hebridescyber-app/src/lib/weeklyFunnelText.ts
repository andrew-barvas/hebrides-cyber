// The weekly totals' names and wording (weeklyFunnel.ts), for the browser too.
export type FunnelWeek = {
  /** The Monday it starts on, YYYY-MM-DD. */
  from: string;
  /** Null when free checks weren't being counted for the whole week. */
  freeChecks: number | null;
  signUps: number;
  firstProofs: number;
  firstPayments: number;
};

export const FUNNEL_STEPS = [
  { key: "freeChecks", label: "Free checks" },
  { key: "signUps", label: "Sign-ups" },
  { key: "firstProofs", label: "Proved a first site" },
  { key: "firstPayments", label: "Started paying" },
] as const satisfies ReadonlyArray<{ key: keyof FunnelWeek; label: string }>;

/** Pure. */
export const countText = (n: number | null): string => (n === null ? "Not counted" : n.toLocaleString("en-GB"));

/** Pure: "21 December". */
export const dayText = (day: string) => new Date(`${day}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" });
