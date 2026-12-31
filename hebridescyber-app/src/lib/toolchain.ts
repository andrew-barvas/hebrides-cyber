// Which tool and template versions a scan ran with, kept in the scan's stored
// results as `toolchain`. A finding can appear or go because the site changed or
// because a tool or its templates did; this is what tells the two apart later.
//
// docker/scan-tools.sh writes down each install that worked. The pins alone
// aren't enough: most installs are fail-soft, so a pinned tool may be missing.
// Nothing recorded means unknown, and is stored as nothing, never as a guess.
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { outsideGuard } from "./publicNetwork";

/** Tool name → the version that ran, e.g. { "nuclei templates": "v10.5.4" }. */
export type Toolchain = Record<string, string>;

const VERSION = /^(?:v?\d[\w.+-]{0,30}|[0-9a-f]{7,40})$/;
const LINE = /^([a-z][\w. -]{0,40}) (\S+)$/;

/** Reads scan-tools.sh's record: one "<name> <version>" per line. Installs without a version are left out. */
export function parseInstalled(text: string): Toolchain {
  const tools: Toolchain = {};
  for (const line of text.split(/\r?\n/)) {
    const match = LINE.exec(line.trim());
    if (match && VERSION.test(match[2])) tools[match[1]] = match[2];
  }
  return tools;
}

const RECORDS = () => ["/opt/scan-tools-installed.txt", join(homedir(), ".scan-tools-installed.txt")];

/** ZAP runs as its own container, so it is asked. */
async function zapVersion(): Promise<string | null> {
  const api = process.env.ZAP_API_URL;
  if (!api) return null;
  try {
    // Our own ZAP, which runs beside the worker.
    const res = await outsideGuard(() =>
      fetch(`${api}/JSON/core/view/version/?apikey=${encodeURIComponent(process.env.ZAP_API_KEY ?? "")}`, { signal: AbortSignal.timeout(5_000) }),
    );
    const { version } = (await res.json()) as { version?: unknown };
    return typeof version === "string" && VERSION.test(version) ? version : null;
  } catch {
    return null;
  }
}

/** Null when nothing was recorded. Never throws. */
export async function readToolchain({ files = RECORDS(), zapRan = false }: { files?: string[]; zapRan?: boolean } = {}): Promise<Toolchain | null> {
  const texts = await Promise.all(files.map((file) => readFile(file, "utf8").catch(() => "")));
  const tools = parseInstalled(texts.join("\n"));
  const zap = zapRan ? await zapVersion() : null;
  if (zap) tools.ZAP = zap;
  return Object.keys(tools).length > 0 ? tools : null;
}
