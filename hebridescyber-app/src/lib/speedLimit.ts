// The most requests a second a customer agrees we may send to each system in a
// test (migration 194). Pure, client-safe.
export const MIN_PER_SECOND = 1;
export const MAX_PER_SECOND = 50;

export const isPerSecond = (n: unknown): n is number => typeof n === "number" && Number.isInteger(n) && n >= MIN_PER_SECOND && n <= MAX_PER_SECOND;

/** "no more than 5 requests a second to each system" */
export const speedText = (n: number): string => `no more than ${n} request${n === 1 ? "" : "s"} a second to each system`;
