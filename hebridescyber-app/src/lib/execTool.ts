// Runs a scanner CLI the way every wrapper in src/worker/tools and
// src/lib/scanners does (promisified execFile), but with the child's stdin
// closed.
//
// Node gives the child an open pipe for stdin and never closes it. Tools that
// read extra targets from a piped stdin (nuclei, gospider) then wait for input
// forever: run like that, nuclei 3.3.9 printed nothing and was killed at its
// timeout, while with stdin closed the same run finished in under a second
// (checked 2026-10-06). So every scheduled scan's nuclei step timed out
// without results. Closing stdin also turns any interactive prompt into an
// immediate end-of-input instead of a hang.
//
// Inside a halted scan (src/lib/toolHalt.ts) it also registers the child so a
// stop can kill it, and refuses to start anything once the scan is halted. In a
// run with an agreed speed limit it starts only programs known to keep to it
// (toolSpeed.ts), one at a time, with longer to finish. One that still doesn't is
// stopped and noted as unfinished, which no check may pass off as clean.
import { execFile, type ChildProcess, type ExecFileOptions } from "node:child_process";
import { promisify } from "node:util";
import { ToolHaltedError, assertNotHalted, currentHalt } from "./toolHalt";
import { SpeedUnfinishedError, type Pace } from "./pace";
import { readToolchain, type Toolchain } from "./toolchain";
import { speedPlan } from "./toolSpeed";

const execFileAsync = promisify(execFile);

export function execTool(file: string, args: readonly string[], options: ExecFileOptions = {}): Promise<{ stdout: string; stderr: string }> {
  const halt = currentHalt();
  if (halt?.halted) return Promise.reject(new ToolHaltedError(halt.reason ?? "stopped"));
  const pace = halt?.pace;
  return pace ? heldToSpeed(pace, file, args, options) : start(file, args, options);
}

/** What is installed, read once for a run. */
const installedFor = new WeakMap<Pace, Promise<Toolchain | null>>();

async function heldToSpeed(pace: Pace, file: string, args: readonly string[], options: ExecFileOptions): Promise<{ stdout: string; stderr: string }> {
  const installed = installedFor.get(pace) ?? readToolchain();
  installedFor.set(pace, installed);
  const plan = speedPlan(file, args, pace.perSecond, await installed);
  if (plan.run === "as_is") return start(file, args, options);
  if (plan.run === "no") throw pace.refuse(...plan.checks);
  return pace.alone(async () => {
    assertNotHalted();
    const began = performance.now();
    for (const c of plan.checks) pace.ran.add(c);
    try {
      return await start(file, plan.args, { ...options, timeout: plan.limitMs });
    } catch (err) {
      // Stopped with the whole run, it isn't the limit's doing.
      if (currentHalt()?.halted || performance.now() - began < plan.limitMs) throw err;
      for (const c of plan.checks) pace.unfinished.add(c);
      throw Object.assign(new SpeedUnfinishedError(), { stdout: (err as { stdout?: string }).stdout });
    }
  });
}

function start(file: string, args: readonly string[], options: ExecFileOptions): Promise<{ stdout: string; stderr: string }> {
  const halt = currentHalt();
  const pending = execFileAsync(file, args, options) as Promise<{ stdout: string; stderr: string }> & { child?: ChildProcess };
  pending?.child?.stdin?.end();
  if (halt && pending?.child) halt.register(pending.child);
  return pending;
}
