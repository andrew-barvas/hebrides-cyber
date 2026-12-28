// Finding every process a tool started, so a stop reaches all of them
// (src/lib/toolHalt.ts). A scanner CLI often runs others, and killing only the
// one we launched leaves those sending traffic.
//
// Read from /proc: the workers are Linux, and it needs no extra program. On a
// machine without /proc the list is empty and only the tool itself is stopped.
import { readFileSync, readdirSync } from "node:fs";

/** `started` is the kernel's start time: with the pid it identifies one process even after the number is reused. */
export type ProcessInfo = { pid: number; ppid: number; started: string };

export type ProcessControl = { list: () => ProcessInfo[]; kill: (pid: number, signal: NodeJS.Signals) => void };

/** One /proc/<pid>/stat line. Null for a zombie (already stopped) or anything unreadable. */
export function parseProcStat(line: string): ProcessInfo | null {
  // The program name is in brackets and may itself contain brackets and spaces.
  const open = line.indexOf("(");
  const close = line.lastIndexOf(")");
  if (open < 0 || close < open) return null;
  const pid = Number(line.slice(0, open));
  const rest = line.slice(close + 1).trim().split(/\s+/);
  const ppid = Number(rest[1]);
  const started = rest[19];
  if (!Number.isInteger(pid) || pid <= 0 || !Number.isInteger(ppid) || !started || rest[0] === "Z") return null;
  return { pid, ppid, started };
}

/** Every process below `root`, not `root` itself. */
export function descendantsOf(root: number, table: readonly ProcessInfo[]): ProcessInfo[] {
  const found: ProcessInfo[] = [];
  const seen = new Set([root]);
  const queue = [root];
  for (let parent = queue.shift(); parent !== undefined; parent = queue.shift()) {
    for (const p of table) {
      if (p.ppid !== parent || seen.has(p.pid)) continue;
      seen.add(p.pid);
      found.push(p);
      queue.push(p.pid);
    }
  }
  return found;
}

/** Which of `before` are still the same running processes in `now`. */
export function stillRunning(before: readonly ProcessInfo[], now: readonly ProcessInfo[]): ProcessInfo[] {
  const alive = new Set(now.map((p) => `${p.pid}:${p.started}`));
  return before.filter((p) => alive.has(`${p.pid}:${p.started}`));
}

function listProcesses(): ProcessInfo[] {
  let names: string[];
  try {
    names = readdirSync("/proc");
  } catch {
    return [];
  }
  const table: ProcessInfo[] = [];
  for (const name of names) {
    if (!/^\d+$/.test(name)) continue;
    try {
      const info = parseProcStat(readFileSync(`/proc/${name}/stat`, "utf8"));
      if (info) table.push(info);
    } catch {
      // exited while we were reading
    }
  }
  return table;
}

export const systemProcesses: ProcessControl = {
  list: listProcesses,
  kill: (pid, signal) => void process.kill(pid, signal),
};
