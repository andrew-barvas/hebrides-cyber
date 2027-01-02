// Measures whether each real program keeps to a speed limit, by the server's own
// count of what arrives. toolSpeed.ts marks a program `measured` only on this
// evidence: until then it is left out of any test that has a limit.
//
// Each is started by its own wrapper, as a real run starts it, at every speed in
// SPEEDS and five times over, and is stopped MEASURE_MS after its first request:
// long enough to reach the later stages, which send differently from the first.
// One second over the limit in one run is a fail. So is a run that sent too little
// to have gone over: that shows nothing.
//
// A measured program that goes over fails here. For the others, and for other
// ways of asking (TRY), the numbers are only printed. tool-integration.yml's
// `speed` job runs one program on each machine, with nothing beside it:
// SPEED_TOOL names it. Skipped unless RUN_TOOL_INTEGRATION=1 and SPEED_TOOL is set.
import { createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { busiestSecond } from "@/lib/pace";
import { installPacedFetch } from "@/lib/testPace";
import { HaltController, runWithHalt } from "@/lib/toolHalt";
import { PROGRAMS } from "@/lib/toolSpeed";
import { runContentDiscovery } from "./contentDiscovery";
import { runDalfox } from "./dalfox";
import { runKatana } from "./katana";
import { runNuclei } from "./nuclei";
import { runSqlmap } from "./sqlmap";

type Hold = (args: readonly string[], perSecond: number) => string[];
const { chosen } = vi.hoisted(() => ({ chosen: { hold: null as null | ((args: readonly string[], perSecond: number) => string[]) } }));
// What is being measured counts as measured while it is, or it would never start.
vi.mock("@/lib/toolSpeed", async (original) => {
  const real = await original<typeof import("@/lib/toolSpeed")>();
  return {
    ...real,
    speedPlan: (file: string, args: readonly string[], perSecond: number) => {
      const plan = real.speedPlan(file, args, perSecond, null);
      return plan.run === "as_is" ? plan : { run: "alone" as const, args: chosen.hold!(args, perSecond), checks: [], limitMs: real.LONGEST_MS };
    },
  };
});

const SPEEDS = [1, 2, 5, 10, 20, 50];
const TIMES = Number(process.env.SPEED_TIMES ?? 5);
const MEASURE_MS = 25_000;
/** nuclei reads thousands of templates before it sends anything. */
const START_MS = 90_000;
const TOOL = process.env.SPEED_TOOL ?? "";
const APP = new URL(process.env.TEST_APP_URL ?? "http://127.0.0.1:8099");

const RUN: Record<string, (site: string) => Promise<{ status: string }>> = {
  dalfox: (site) => runDalfox(`${site}/many?${Array.from({ length: 60 }, (_, i) => `q${i}=hello`).join("&")}`),
  ffuf: (site) => runContentDiscovery(site),
  katana: (site) => runKatana(`${site}/`),
  nuclei: (site) => runNuclei(`${site}/`, []),
  sqlmap: (site) => runSqlmap(`${site}/`),
};

/** Sets an option, whether or not it is there already. */
function set(args: readonly string[], ...pairs: string[]): string[] {
  const out = [...args];
  for (let i = 0; i < pairs.length; i += 2) {
    const at = out.indexOf(pairs[i]);
    if (at < 0) out.push(pairs[i], pairs[i + 1]);
    else out[at + 1] = pairs[i + 1];
  }
  return out;
}
/** Other ways to ask for a speed: one request at a time, with a wait between them a tenth longer than it needs. */
const gap = (perSecond: number) => 1.1 / perSecond;
const TRY: Record<string, Record<string, Hold>> = {
  dalfox: { "one worker, delay": (a, n) => set(a, "--workers", "1", "--delay", String(Math.ceil(gap(n) * 1000))) },
  ffuf: { "one thread, delay": (a, n) => set(a, "-t", "1", "-p", gap(n).toFixed(3)) },
  katana: { "one at a time, half the rate": (a, n) => set(a, "-c", "1", "-p", "1", "-rl", String(Math.max(1, Math.floor(n / 2)))) },
  nuclei: { "one at a time, one in each gap": (a, n) => set(a, "-c", "1", "-bs", "1", "-rl", "1", "-rld", `${Math.ceil(gap(n) * 1000)}ms`) },
  sqlmap: { "delay a tenth longer": (a, n) => set(a, "--delay", gap(n).toFixed(3)) },
};

const heard: number[] = [];
const PAGE = `<html><head><title>Practice</title></head><body><form action="/search"><input name="q"></form><a href="/item?id=1">item</a><a href="/search?q=a">search</a>${Array.from({ length: 60 }, (_, i) => `<a href="/p${i}?id=${i}">p</a>`).join("")}</body></html>`;
// Counts, then hands on to the practice app, which has real holes to find.
const server = createServer((req, res) => {
  heard.push(performance.now());
  const { pathname, searchParams } = new URL(req.url ?? "/", "http://x");
  // Many inputs that come back on the page, so there is a lot to try. Encoded: only the count matters here.
  if (pathname === "/many") return void res.setHeader("content-type", "text/html").end(`<html><body>${[...searchParams.values()].map((v) => `<p>${encodeURIComponent(v)}</p>`).join("")}</body></html>`);
  if (pathname === "/" || /^\/p\d+$/.test(pathname)) return void res.setHeader("content-type", "text/html").end(PAGE);
  const on = request({ host: APP.hostname, port: APP.port, path: req.url, method: req.method, headers: req.headers }, (from) => {
    res.writeHead(from.statusCode ?? 502, from.headers);
    from.pipe(res);
  });
  on.on("error", () => res.destroy());
  req.pipe(on);
});

let site = "";
let undo = () => undefined as void;
beforeAll(async () => {
  await new Promise<void>((r) => void server.listen(0, "127.0.0.1", r));
  site = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  undo = installPacedFetch();
});
afterAll(() => {
  undo();
  server.closeAllConnections();
  server.close();
});

async function measure(perSecond: number, hold: Hold): Promise<{ busiest: number; sent: number; seconds: number; status: string }> {
  // So the end of the last run can't count towards this one.
  await new Promise((r) => setTimeout(r, 1500));
  heard.length = 0;
  chosen.hold = hold;
  const controller = new HaltController({ speed: { perSecond, engagementId: "measure", hosts: ["127.0.0.1"] } });
  const began = performance.now();
  const clock = setInterval(() => {
    const now = performance.now();
    if (heard.length ? now - heard[0] > MEASURE_MS : now - began > START_MS) controller.halt("measured");
  }, 100);
  const status = await runWithHalt(controller, () => RUN[TOOL](site)).then((r) => r.status, (e: Error) => e.message);
  clearInterval(clock);
  await controller.settled();
  return { busiest: busiestSecond(heard), sent: heard.length, seconds: heard.length ? Math.round((heard.at(-1)! - heard[0]) / 1000) : 0, status };
}

const program = PROGRAMS[TOOL];
const ways = program ? [["as listed", program.hold!, Boolean(program.measured)] as const, ...(program.measured ? [] : Object.entries(TRY[TOOL] ?? {}).map(([name, hold]) => [name, hold, false] as const))] : [];

describe.skipIf(process.env.RUN_TOOL_INTEGRATION !== "1" || !program)(`the speed of the real ${TOOL}`, () => {
  it.each(ways.flatMap(([way, hold, counts]) => SPEEDS.filter((n) => n >= (program.slowest ?? 1)).map((n) => [way, n, hold, counts] as const)))(
    "%s, at %i a second",
    async (way, perSecond, hold, counts) => {
      const runs = [];
      for (let i = 0; i < TIMES; i++) runs.push(await measure(perSecond, hold));
      const over = runs.some((r) => r.busiest > perSecond);
      const enough = runs.every((r) => r.sent >= perSecond * 3);
      const kept = enough && !over;
      console.log(`[speed] ${TOOL} | ${way} | limit ${perSecond} | ${over ? "WENT OVER" : enough ? "KEPT" : "SENT TOO LITTLE TO TELL"} | busiest ${runs.map((r) => r.busiest).join(" ")} | sent ${runs.map((r) => r.sent).join(" ")} | seconds ${runs.map((r) => r.seconds).join(" ")} | ${[...new Set(runs.map((r) => r.status))].join(", ")}`);
      if (counts) expect(kept).toBe(true);
    },
    TIMES * (START_MS + MEASURE_MS + 20_000),
  );
});
