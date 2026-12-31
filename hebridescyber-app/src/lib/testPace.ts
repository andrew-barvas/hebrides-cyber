// Holds our own requests to the agreed speed in a test run that has one
// (pace.ts). The checks call plain fetch in many places, so fetch itself is
// changed while such a run is going (installPacedFetch, called by
// offensiveWatchdog.ts). Only a request to a system in the
// test is held back, and only inside such a run. Checks that open a connection
// themselves call pacedConnection() first.
import { assertNotHalted, currentHalt, followRedirects } from "./toolHalt";

/** Waits for this run's turn to contact `host`. Returns at once when there is no limit on it. */
export async function pacedConnection(host: string): Promise<void> {
  const pace = currentHalt()?.pace;
  if (!pace?.covers(host)) return;
  assertNotHalted();
  await pace.turn();
  assertNotHalted();
}

/** For a check that can't be held to a speed, such as a browser or a burst sent on purpose: throws, and notes it as left out. */
export function refuseIfPaced(check: string): void {
  const pace = currentHalt()?.pace;
  if (pace) throw pace.refuse(check);
}

/** Starts pacing fetch. Returns how to undo it, for tests. */
export function installPacedFetch(): () => void {
  const plain = globalThis.fetch;
  const plainTimeout = AbortSignal.timeout;
  // A check sets its time limit before it calls fetch. Waiting for a turn would
  // use that up, so the limit is started again once the turn comes.
  const limits = new WeakMap<AbortSignal, number>();
  const timeout = (ms: number) => {
    const signal = plainTimeout.call(AbortSignal, ms);
    limits.set(signal, ms);
    return signal;
  };
  const send = async (url: URL, init: RequestInit) => {
    await pacedConnection(url.hostname);
    const ms = init.signal ? limits.get(init.signal) : undefined;
    return plain(url, ms === undefined ? init : { ...init, signal: plainTimeout.call(AbortSignal, ms) });
  };
  const paced: typeof fetch = async (input, init = {}) => {
    if (!currentHalt()?.pace) return plain(input, init);
    if (!(input instanceof Request)) return followRedirects(new URL(input), init, send);
    const { method, headers, signal, redirect } = input;
    const body = method === "GET" || method === "HEAD" ? undefined : await input.clone().arrayBuffer();
    return followRedirects(new URL(input.url), { method, headers, signal, redirect, body, ...init }, send);
  };
  globalThis.fetch = paced;
  AbortSignal.timeout = timeout;
  return () => {
    if (globalThis.fetch === paced) globalThis.fetch = plain;
    if (AbortSignal.timeout === timeout) AbortSignal.timeout = plainTimeout;
  };
}
