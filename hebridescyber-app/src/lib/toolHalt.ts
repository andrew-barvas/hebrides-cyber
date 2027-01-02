// Stopping a scan's external tools part-way (Exploit, P-07: "an immediate stop"),
// and knowing which hosts the run may contact.
//
// The worker runs an offensive scan inside runWithHalt(controller, ...). Every
// tool process started through execTool inside that call registers with the
// controller, found through AsyncLocalStorage so no wrapper needs a new
// parameter. controller.halt() then:
//   - kills every registered process and everything it started (SIGTERM, then
//     SIGKILL after a grace period, all within STOP_LIMIT_MS of the call),
//   - tells any service scanning on the run's behalf to stop (onHalt; ZAP),
//   - makes every later execTool or haltableFetch call in that scan reject at
//     once, starting nothing,
//   - makes executeScan fail the scan before it stores results (assertNotHalted),
//     so partial output from a stopped run never marks last scan's findings fixed.
// Outside runWithHalt nothing changes: there is no controller, and execTool
// behaves exactly as before.
//
// What it can't stop:
//   - requests the passive base checks make with plain fetch. A check that sends
//     test input or bursts must use haltableFetch instead;
//   - a process that cut itself off from the tool that started it before the
//     stop, or a container the tool started through the Docker daemon. No
//     installed tool does either; Strix does, so installing it needs its
//     containers stopped through onHalt first.
import { AsyncLocalStorage } from "node:async_hooks";
import type { ChildProcess } from "node:child_process";
import type { LimitedTest } from "./limitedTest";
import { Pace } from "./pace";
import { descendantsOf, stillRunning, systemProcesses, type ProcessControl, type ProcessInfo } from "./processTree";

export class ToolHaltedError extends Error {
  readonly code = "EHALTED";
  constructor(reason: string) {
    super(`Testing was stopped part-way: ${reason}`);
    this.name = "ToolHaltedError";
  }
}

/** A halt has ended everything it can within this long. */
export const STOP_LIMIT_MS = 5_000;
/** Grace period between asking a tool to stop and forcing it. */
export const KILL_GRACE_MS = 3_000;

export type HaltOptions = {
  /** The only hosts this run may contact. Omitted: no list to hold it to. */
  allowedHosts?: readonly string[];
  /** Hosts the run may never contact, whatever allowedHosts says. */
  blockedHosts?: readonly string[];
  /** The agreed speed limit, when there is one (limitedTest.ts). */
  speed?: LimitedTest | null;
  /** Replaced in tests. */
  processes?: ProcessControl;
};

export class HaltController {
  private haltedReason: string | null = null;
  private readonly children = new Set<ChildProcess>();
  private readonly services = new Set<() => unknown>();
  private readonly stopping: Promise<void>[] = [];
  private readonly processes: ProcessControl;
  private readonly allowedHosts: ReadonlySet<string> | null;
  private readonly blockedHosts: ReadonlySet<string>;
  /** Set when this run has a speed limit: everything it sends takes its turn here. */
  readonly pace: Pace | null;

  constructor(options: HaltOptions = {}) {
    this.processes = options.processes ?? systemProcesses;
    this.allowedHosts = options.allowedHosts ? new Set(options.allowedHosts.map(hostKey)) : null;
    this.blockedHosts = new Set((options.blockedHosts ?? []).map(hostKey));
    const speed = options.speed;
    this.pace = speed ? new Pace(speed.perSecond, speed.engagementId, [...speed.hosts, ...(options.allowedHosts ?? [])]) : null;
  }

  get halted(): boolean {
    return this.haltedReason !== null;
  }

  get reason(): string | null {
    return this.haltedReason;
  }

  /** Number of tool processes currently running under this controller. */
  get running(): number {
    return this.children.size;
  }

  /** Exact match only, like the scope guard: a parent domain or a subdomain isn't in scope by association. */
  allowsHost(host: string): boolean {
    if (this.blockedHosts.has(hostKey(host))) return false;
    return this.allowedHosts === null || this.allowedHosts.has(hostKey(host));
  }

  /** Whether there is any host this run may not contact. */
  get limitsHosts(): boolean {
    return this.allowedHosts !== null || this.blockedHosts.size > 0;
  }

  /** Tracks a tool process until it exits. Called by execTool. A process started after a halt is killed at once. */
  register(child: ChildProcess): void {
    if (this.halted) {
      this.stopping.push(this.end(child));
      return;
    }
    this.children.add(child);
    const forget = () => this.children.delete(child);
    child.once("exit", forget);
    child.once("error", forget);
  }

  /**
   * Registers how to stop a scan running in a separate service, which killing
   * processes can't reach. Returns a function to call once that scan is over.
   */
  onHalt(stop: () => unknown): () => void {
    if (this.halted) {
      this.stopping.push(stopService(stop));
      return () => undefined;
    }
    this.services.add(stop);
    return () => void this.services.delete(stop);
  }

  /** Stops every running tool and refuses new ones. Calling it again does nothing. */
  halt(reason: string): void {
    if (this.halted) return;
    this.haltedReason = reason;
    this.pace?.stop();
    for (const child of this.children) this.stopping.push(this.end(child));
    for (const stop of this.services) this.stopping.push(stopService(stop));
    this.services.clear();
  }

  /** Resolves once everything a halt set out to stop has been stopped or forced. */
  async settled(): Promise<void> {
    await Promise.all(this.stopping);
  }

  private end(child: ChildProcess): Promise<void> {
    // Listed before the first signal: once the tool exits, the link to what it started is gone.
    const started = child.pid ? descendantsOf(child.pid, this.list()) : [];
    signalChild(child, "SIGTERM");
    for (const p of started) this.signal(p, "SIGTERM");
    return new Promise((resolve) => {
      setTimeout(() => {
        const now = this.list();
        const left = new Map(stillRunning(started, now).map((p) => [p.pid, p]));
        const alive = child.exitCode === null && child.signalCode === null;
        const roots = [...left.keys(), ...(alive && child.pid ? [child.pid] : [])];
        for (const root of roots) for (const p of descendantsOf(root, now)) left.set(p.pid, p);
        if (alive) signalChild(child, "SIGKILL");
        for (const p of left.values()) this.signal(p, "SIGKILL");
        resolve();
      }, KILL_GRACE_MS);
    });
  }

  private list(): ProcessInfo[] {
    try {
      return this.processes.list();
    } catch {
      return [];
    }
  }

  private signal(p: ProcessInfo, signal: NodeJS.Signals): void {
    try {
      this.processes.kill(p.pid, signal);
    } catch {
      // already gone
    }
  }
}

function hostKey(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, "");
}

function signalChild(child: ChildProcess, signal: NodeJS.Signals): void {
  try {
    child.kill(signal);
  } catch {
    // already gone
  }
}

/** Runs a service's stop, ignoring a failure and never waiting past the limit. */
function stopService(stop: () => unknown): Promise<void> {
  return new Promise((resolve) => {
    const limit = setTimeout(resolve, STOP_LIMIT_MS);
    const done = () => {
      clearTimeout(limit);
      resolve();
    };
    try {
      Promise.resolve(stop()).then(done, done);
    } catch {
      done();
    }
  });
}

const storage = new AsyncLocalStorage<HaltController>();

export function runWithHalt<T>(controller: HaltController, fn: () => Promise<T>): Promise<T> {
  return storage.run(controller, fn);
}

/** The controller for the scan this code is running in, if any. */
export function currentHalt(): HaltController | undefined {
  return storage.getStore();
}

/** Throws ToolHaltedError if the current scan has been halted. */
export function assertNotHalted(): void {
  const controller = currentHalt();
  if (controller?.halted) throw new ToolHaltedError(controller.reason ?? "stopped");
}

/** Whether the current run may contact this host. Always true outside a run with a host list. */
export function hostAllowedInRun(host: string): boolean {
  return currentHalt()?.allowsHost(host) ?? true;
}

/** hostAllowedInRun for a URL. A relative one is on the site itself; an unreadable one is refused. */
export function urlAllowedInRun(url: string, base: string): boolean {
  try {
    return hostAllowedInRun(new URL(url, base).hostname);
  } catch {
    return currentHalt() === undefined;
  }
}

/**
 * fetch for checks that send test input: once the run is stopped it sends
 * nothing and rejects. In a run that may only contact some hosts it rejects for
 * any other, and follows redirects itself so that each hop is asked about before
 * it is contacted. An ordinary scan's requests are plain fetch.
 */
export async function haltableFetch(input: string | URL, init: RequestInit = {}): Promise<Response> {
  assertNotHalted();
  const run = currentHalt();
  if (!run?.limitsHosts) return fetch(input, init);

  return followRedirects(new URL(input), init, (url, next) => {
    assertNotHalted();
    // No hostname in the message: worker logs are public.
    if (!run.allowsHost(url.hostname)) throw new Error("the address is outside this run's agreed scope");
    return fetch(url, next);
  });
}

/** Does what fetch does with redirects, but calls `send` for each request, so each can be checked or held back. */
export async function followRedirects(from: URL, init: RequestInit, send: (url: URL, init: RequestInit) => Promise<Response>): Promise<Response> {
  let url = from;
  let next: RequestInit = { ...init, redirect: "manual" };
  for (let hops = 0; ; hops++) {
    const res = await send(url, next);
    const location = REDIRECTS.has(res.status) ? res.headers.get("location") : null;
    if (location === null || init.redirect === "manual") {
      // Checks ask this to tell a page from a redirect to another one.
      if (hops > 0) Object.defineProperty(res, "redirected", { value: true });
      return res;
    }
    await res.body?.cancel();
    if (init.redirect === "error") throw new Error("the site redirected");
    if (hops === MAX_REDIRECTS) throw new Error("too many redirects");
    const to = new URL(location, url);
    if (to.protocol !== "http:" && to.protocol !== "https:") throw new Error("the site redirected to something that isn't a web page");
    next = redirected(next, res.status, to.origin !== url.origin);
    url = to;
  }
}

/** Any call to fetch, sent through `send` one request at a time (followRedirects). */
export async function fetchByHop(input: string | URL | Request, init: RequestInit = {}, send: (url: URL, init: RequestInit) => Promise<Response>): Promise<Response> {
  if (!(input instanceof Request)) return followRedirects(new URL(input), init, send);
  const { method, headers, signal, redirect } = input;
  const body = method === "GET" || method === "HEAD" ? undefined : await input.clone().arrayBuffer();
  return followRedirects(new URL(input.url), { method, headers, signal, redirect, body, ...init }, send);
}

const REDIRECTS: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);
/** What fetch itself allows. */
const MAX_REDIRECTS = 20;

/** The next request after a redirect, by fetch's own rules. */
function redirected(init: RequestInit, status: number, otherOrigin: boolean): RequestInit {
  const headers = new Headers(init.headers);
  const method = (init.method ?? "GET").toUpperCase();
  const next: RequestInit = { ...init, headers };
  if ((status === 303 && method !== "GET" && method !== "HEAD") || ((status === 301 || status === 302) && method === "POST")) {
    next.method = "GET";
    next.body = undefined;
    for (const name of ["content-type", "content-length", "content-encoding", "content-language", "content-location"]) headers.delete(name);
  }
  if (otherOrigin) for (const name of ["authorization", "cookie", "proxy-authorization", "host"]) headers.delete(name);
  return next;
}
