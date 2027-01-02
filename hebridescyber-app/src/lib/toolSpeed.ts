// Which programs may run in a test with a speed limit, and how each is told to
// keep to it. execTool asks this before it starts anything in such a run, so a
// program added later is left out until it is measured and listed here.
//
// `measured` is the point: a program's own option isn't proof. It is the version
// that src/worker/tools/speedLimit.integration.test.ts ran, and that kept to every limit every
// time, by the count of a server it was pointed at. Any other version is left out,
// as are the programs with an option that went over.

type Args = readonly string[];
type Program = {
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
/** As above, for one that may already be slower than the limit. */
function slower(args: Args, name: string, perSecond: number): string[] {
  const now = Number(args[args.indexOf(name) + 1]);
  return option(args, name, String(args.includes(name) && now > 0 ? Math.min(now, perSecond) : perSecond));
}

/** Each program we know of. One that isn't `measured` is left out of a run with a limit. */
export const PROGRAMS: Readonly<Record<string, Program>> = {
  // 3.2.4 went over the number it was given. Asked for less it kept to 2, 5 and 20, but sent
  // 54 at a limit of 50. So it stays off until the version the workers install
  // (docker/scan-tools.sh) is measured keeping to every limit.
  dalfox: { checks: ["dalfox"], hold: (args, n) => slower(args, "--rate-limit", n - Math.max(1, Math.ceil(n / 10))), slowest: 2 },
  nuclei: { checks: ["nuclei"], hold: (args, n) => slower(args, "-rl", n) },
  katana: { checks: ["katana"], hold: (args, n) => slower(args, "-rl", n) },
  ffuf: { checks: ["contentDiscovery"], hold: (args, n) => slower(args, "-rate", n) },
  sqlmap: { checks: ["sqlmap"], hold: (args, n) => option(args, "--delay", (1 / n).toFixed(3)) },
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

/** The checks whose program may run in a test with a limit. The customer's page lists them. */
export const MEASURED_CHECKS: readonly string[] = Object.values(PROGRAMS).flatMap((p) => (p.measured ? p.checks : []));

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
  if (program?.hold && program.measured && perSecond >= (program.slowest ?? 1) && sameVersion(installed?.[name], program.measured))
    return { run: "alone", args: program.hold(args, perSecond), checks: program.checks, limitMs: LONGEST_MS };
  return { run: "no", checks: program?.checks ?? ["other"] };
}
