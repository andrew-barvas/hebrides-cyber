// Which programs may run in a test with a speed limit, and how each is told to
// keep to it. execTool asks this before it starts anything in such a run, so a
// program added later is left out until it is measured and listed here.
//
// `measured` is the point: a program's own option isn't proof. It is the version
// that src/worker/tools/speedLimit.integration.test.ts ran, and that kept to every limit every
// time, by the count of a server it was pointed at. Any other version is left out,
// as are the programs with an option that went over.

type Args = readonly string[];
export type Program = {
  /** The checks that need it, by their name in a scan's results. */
  checks: string[];
  hold?: (args: Args, perSecond: number) => string[];
  /** The lowest limit it can keep to, when that isn't 1 a second. */
  slowest?: number;
  /** The version that was measured keeping to it. */
  measured?: string;
};

/** The longest a program held to a limit may take. Its own time limit is for full speed. Five of these fit in a job (two hours). */
export const LONGEST_MS = 10 * 60_000;

/** Sets an option, replacing any value it already has. */
function option(args: Args, name: string, value: string): string[] {
  const at = args.indexOf(name);
  return at < 0 ? [...args, name, value] : args.map((a, i) => (i === at + 1 ? value : a));
}
const set = (args: Args, options: Record<string, string>): string[] => Object.entries(options).reduce((a, [name, value]) => option(a, name, value), [...args]);
/** Seconds between requests, a tenth longer than the limit needs. */
const gap = (perSecond: number) => 1.1 / perSecond;
/** As above, for one that may already be slower than the limit. */
function slower(args: Args, name: string, perSecond: number): string[] {
  const now = Number(args[args.indexOf(name) + 1]);
  return option(args, name, String(args.includes(name) && now > 0 ? Math.min(now, perSecond) : perSecond));
}

/** Each program we know of. One that isn't `measured` is left out of a run with a limit. */
export const PROGRAMS: Readonly<Record<string, Program>> = {
  // It goes over the number it is given by one or so, so it is given a tenth less.
  dalfox: { checks: ["dalfox"], hold: (args, n) => slower(args, "--rate-limit", n - Math.max(1, Math.ceil(n / 10))), slowest: 2, measured: "3.3.0" },
  // Told only the rate, it sends two seconds' worth at once. Told one in each gap it comes close, but still sent 11 at a
  // limit of 10 and 7 at 5, and ran out of time on a whole run.
  nuclei: { checks: ["nuclei"], hold: (args, n) => set(args, { "-rl": "1", "-c": "1", "-bs": "1", "-rld": `${Math.round(gap(n) * 1000)}ms` }) },
  // Sends up to four times the limit, even one at a time at half the rate.
  katana: { checks: ["katana"], hold: (args, n) => slower(args, "-rl", n) },
  // Its own rate goes over by one. Its own -maxtime is off: that ends it half-way as if it had finished.
  ffuf: { checks: ["contentDiscovery"], hold: (args, n) => set(args, { "-t": "1", "-maxtime": "0", "-p": gap(n).toFixed(3) }), measured: "2.3.0" },
  sqlmap: { checks: ["sqlmap"], hold: (args, n) => option(args, "--delay", (1 / n).toFixed(3)), measured: "1.10.12" },
  arjun: { checks: ["arjun"] },
  badsecrets: { checks: ["badsecrets"] },
  cairn: { checks: ["cairn"] },
  cmsmap: { checks: ["cmsmap"] },
  commix: { checks: ["commix"] },
  dnsx: { checks: ["networkExposure"] },
  gospider: { checks: ["gospider"] },
  httpx: { checks: ["httpx"] },
  hydra: { checks: ["credentialSpray"] },
  kr: { checks: ["kiterunner"] },
  naabu: { checks: ["networkExposure"] },
  nmap: { checks: ["nmap"] },
  photon: { checks: ["photon"] },
  "ssh-audit": { checks: ["networkExposure"] },
  strix: { checks: ["strix"] },
  "testssl.sh": { checks: ["deepTls"] },
  tlsx: { checks: ["networkExposure"] },
  whatwaf: { checks: ["whatwaf"] },
  wpscan: { checks: ["wpscan"] },
};

/** Whether it was measured keeping to this limit. */
export const keepsTo = (p: Program, perSecond: number): boolean => Boolean(p.hold && p.measured) && perSecond >= (p.slowest ?? 1);

/** Checks with no program to hold to a speed, which refuse for themselves. */
export const NEVER_HELD: readonly string[] = ["playwright", "sessionCheck", "zap", "zapAjaxSpider"];

/** Programs that read code, a cloud account or someone else's records, and send the tested systems nothing. */
const SENDS_NOTHING: ReadonlySet<string> = new Set(["cdncheck", "git", "gitleaks", "opengrep", "prowler", "subfinder", "trivy", "zizmor"]);
/** Asking a program what it is, before using it. */
const ASKS_ITSELF: ReadonlySet<string> = new Set(["-version", "--version", "-l --no-color"]);

export type SpeedPlan = { run: "as_is" } | { run: "alone"; args: string[]; checks: string[]; limitMs: number } | { run: "no"; checks: string[] };

const sameVersion = (a: string | undefined, b: string) => a?.replace(/^v/, "") === b.replace(/^v/, "");

/** `installed` is what the worker's install wrote down (toolchain.ts). Null, or no version for this program, means we can't tell, so it is left out. */
export function speedPlan(file: string, args: Args, perSecond: number, installed: Readonly<Record<string, string>> | null, programs: Readonly<Record<string, Program>> = PROGRAMS): SpeedPlan {
  const name = file.split(/[\\/]/).at(-1)!.toLowerCase().replace(/\.exe$/, "");
  if (SENDS_NOTHING.has(name) || ASKS_ITSELF.has(args.join(" "))) return { run: "as_is" };
  const program = Object.hasOwn(programs, name) ? programs[name] : undefined;
  if (program?.hold && program.measured && keepsTo(program, perSecond) && sameVersion(installed?.[name], program.measured))
    return { run: "alone", args: program.hold(args, perSecond), checks: program.checks, limitMs: LONGEST_MS };
  return { run: "no", checks: program?.checks ?? ["other"] };
}
