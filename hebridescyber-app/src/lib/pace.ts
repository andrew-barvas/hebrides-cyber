// Holds one test run to the agreed speed (speedLimit.ts). Everything the run
// sends takes its turn here: each of our own requests, and each program, which
// runs alone and holds itself to the speed (toolSpeed.ts).
//
// One line for the whole run, not one for each system, so a run that reaches
// several systems is slower than it has to be and never faster than agreed.

/** Turns are this much further apart than the speed needs, because what is sent evenly doesn't arrive evenly. */
const SPARE = 1.1;
const SECOND = 1000;

export class SpeedLimitError extends Error {
  readonly code = "ESPEED";
  constructor() {
    super("Not run: it can't be held to the agreed speed limit");
    this.name = "SpeedLimitError";
  }
}

/** A program was stopped because the speed limit made it take too long. What it found still counts; what it didn't says nothing. */
export class SpeedUnfinishedError extends Error {
  readonly code = "EUNFINISHED";
  constructor() {
    super("Stopped before it finished: the agreed speed limit made it take too long");
    this.name = "SpeedUnfinishedError";
  }
}

export class Pace {
  /** Checks left out because they can't keep to the speed, by their name in the results. */
  readonly notRun = new Set<string>();
  /** Checks whose program ran held to the speed, and those it made take so long that they were stopped. */
  readonly ran = new Set<string>();
  readonly unfinished = new Set<string>();
  private line: Promise<unknown> = Promise.resolve();
  /** When the next request may go, and when the last one went. */
  private next = -Infinity;
  private last = -Infinity;
  private stopped = false;
  private readonly hosts: ReadonlySet<string>;

  /** `hosts` are the systems in the test. Nothing else is held back. */
  constructor(
    readonly perSecond: number,
    readonly engagementId: string,
    hosts: readonly string[],
  ) {
    this.hosts = new Set(hosts.map(plainHost));
  }

  covers(host: string): boolean {
    return this.hosts.has(plainHost(host));
  }

  /** The run was halted. Everything still waiting is let go at once; the caller checks for the halt and sends nothing. */
  stop(): void {
    this.stopped = true;
  }

  /** Resolves when one request may be sent. */
  turn(): Promise<void> {
    return this.inLine(async () => {
      await this.until(this.next);
      this.last = performance.now();
      this.next = this.last + (SECOND / this.perSecond) * SPARE;
    });
  }

  /** Runs `fn` with nothing else being sent, and a clear second on either side of it. */
  alone<T>(fn: () => Promise<T>): Promise<T> {
    return this.inLine(async () => {
      await this.until(Math.max(this.next, this.last + SECOND * SPARE));
      try {
        return await fn();
      } finally {
        this.next = performance.now() + SECOND * SPARE;
      }
    });
  }

  /** Notes a check as left out. Returns what to throw in its place. */
  refuse(...checks: string[]): SpeedLimitError {
    for (const c of checks) this.notRun.add(c);
    return new SpeedLimitError();
  }

  private inLine<T>(fn: () => Promise<T>): Promise<T> {
    const mine = this.line.then(fn);
    this.line = mine.catch(() => undefined);
    return mine;
  }

  /** In short waits, so a halt is noticed, and until it is really time: a timer can fire a little early. */
  private async until(at: number): Promise<void> {
    for (let left = at - performance.now(); left > 0 && !this.stopped; left = at - performance.now()) await new Promise((r) => setTimeout(r, Math.min(Math.ceil(left), 200)));
  }
}

const plainHost = (host: string) => host.trim().toLowerCase().replace(/\.$/, "");

/** The most of these times (in ms) inside any one second. For measuring what arrived. */
export function busiestSecond(times: readonly number[]): number {
  const sorted = [...times].sort((a, b) => a - b);
  let most = 0;
  for (let first = 0, i = 0; i < sorted.length; i++) {
    while (sorted[i] - sorted[first] >= SECOND) first++;
    most = Math.max(most, i - first + 1);
  }
  return most;
}
