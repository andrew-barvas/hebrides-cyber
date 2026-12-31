// Which programs may run in a test with a speed limit, and how each is told to
// keep to it. execTool asks this before it starts anything in such a run, so a
// program added later is left out until it is measured and listed here.
//
// `measured` is the point: a program's own option isn't proof. It is set only
// once src/worker/tools/speedLimit.integration.test.ts has run the real program against a server
// that counts what arrives, in the version the workers install. The others have an option and are still left out.

type Args = readonly string[];
type Program = {
  /** The checks that need it, by their name in a scan's results. */
  checks: string[];
  hold?: (args: Args, perSecond: number) => string[];
  /** The lowest limit it can keep to, when that isn't 1 a second. */
  slowest?: number;
  measured?: boolean;
};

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

/** Whether any program that attacks a system may run in a test with a limit yet. The page says so. */
export const ANY_MEASURED: boolean = Object.values(PROGRAMS).some((p) => p.measured);

/** Programs that read code, a cloud account or someone else's records, and send the tested systems nothing. */
const SENDS_NOTHING: ReadonlySet<string> = new Set(["cdncheck", "git", "gitleaks", "opengrep", "prowler", "subfinder", "trivy", "zizmor"]);
/** Asking a program what it is, before using it. */
const ASKS_ITSELF: ReadonlySet<string> = new Set(["-version", "--version", "-l --no-color"]);

export type SpeedPlan = { run: "as_is" } | { run: "alone"; args: string[] } | { run: "no"; checks: string[] };

export function speedPlan(file: string, args: Args, perSecond: number, programs: Readonly<Record<string, Program>> = PROGRAMS): SpeedPlan {
  const name = file.split(/[\\/]/).at(-1)!.toLowerCase().replace(/\.exe$/, "");
  if (SENDS_NOTHING.has(name) || ASKS_ITSELF.has(args.join(" "))) return { run: "as_is" };
  const program = Object.hasOwn(programs, name) ? programs[name] : undefined;
  if (program?.hold && program.measured && perSecond >= (program.slowest ?? 1)) return { run: "alone", args: program.hold(args, perSecond) };
  return { run: "no", checks: program?.checks ?? ["other"] };
}
