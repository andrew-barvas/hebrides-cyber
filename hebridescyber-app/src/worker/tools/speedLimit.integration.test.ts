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
// A measured program that goes over fails here. For the others the numbers are
// only printed. tool-integration.yml's
// `speed` job runs one program on each machine, with nothing beside it:
// SPEED_TOOL names it. Skipped unless RUN_TOOL_INTEGRATION=1 and SPEED_TOOL is set.
import { createServer, request } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { busiestSecond } from "@/lib/pace";
import { installPacedFetch } from "@/lib/testPace";
import { HaltController, runWithHalt } from "@/lib/toolHalt";
import { LONGEST_MS, PROGRAMS } from "@/lib/toolSpeed";
import { runContentDiscovery } from "./contentDiscovery";
import { runDalfox } from "./dalfox";
import { runKatana } from "./katana";
import { runNuclei } from "./nuclei";
import { runSqlmap } from "./sqlmap";

const { TOOL } = vi.hoisted(() => ({ TOOL: process.env.SPEED_TOOL ?? "" }));
// What is being measured counts as measured while it is, or it would never start.
vi.mock("@/lib/toolSpeed", async (original) => {
  const real = await original<typeof import("@/lib/toolSpeed")>();
  return {
    ...real,
    speedPlan: (file: string, args: readonly string[], perSecond: number) => {
      const plan = real.speedPlan(file, args, perSecond, null);
      return plan.run === "as_is" ? plan : { run: "alone" as const, args: real.PROGRAMS[TOOL].hold!(args, perSecond), checks: [TOOL], limitMs: real.LONGEST_MS };
    },
  };
});

const SPEEDS = [1, 2, 5, 10, 20, 50];
const TIMES = Number(process.env.SPEED_TIMES ?? 5);
const MEASURE_MS = 25_000;
/** nuclei reads thousands of templates before it sends anything. */
const START_MS = 90_000;
const APP = new URL(process.env.TEST_APP_URL ?? "http://127.0.0.1:8099");

const RUN: Record<string, (site: string) => Promise<{ status: string }>> = {
  dalfox: (site) => runDalfox(`${site}/many?${Array.from({ length: 60 }, (_, i) => `q${i}=hello`).join("&")}`),
  ffuf: (site) => runContentDiscovery(site),
  katana: (site) => runKatana(`${site}/`),
  nuclei: (site) => runNuclei(`${site}/`, []),
  sqlmap: (site) => runSqlmap(`${site}/`),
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

async function measure(perSecond: number, whole = false) {
  // So the end of the last run can't count towards this one.
  await new Promise((r) => setTimeout(r, 1500));
  heard.length = 0;
  const controller = new HaltController({ speed: { perSecond, engagementId: "measure", hosts: ["127.0.0.1"] } });
  const began = performance.now();
  const clock = setInterval(() => {
    if (whole) return;
    const now = performance.now();
    if (heard.length ? now - heard[0] > MEASURE_MS : now - began > START_MS) controller.halt("measured");
  }, 100);
  const status = await runWithHalt(controller, () => RUN[TOOL](site)).then((r) => r.status, (e: Error) => e.message);
  clearInterval(clock);
  await controller.settled();
  return { busiest: busiestSecond(heard), sent: heard.length, seconds: heard.length ? Math.round((heard.at(-1)! - heard[0]) / 1000) : 0, status, unfinished: controller.pace!.unfinished.size > 0 };
}

const program = PROGRAMS[TOOL];
/** The most requests in a second can't be known from a burst that was over at once. */
const enough = (r: { sent: number; seconds: number }, perSecond: number) => r.sent > perSecond && r.seconds >= 3;
const verdict = (runs: { busiest: number; sent: number; seconds: number }[], perSecond: number) =>
  runs.some((r) => r.busiest > perSecond) ? "WENT OVER" : runs.every((r) => enough(r, perSecond)) ? "KEPT" : "SENT TOO LITTLE TO TELL";

describe.skipIf(process.env.RUN_TOOL_INTEGRATION !== "1" || !program)(`the speed of the real ${TOOL}`, () => {
  it.each(SPEEDS.filter((n) => n >= (program?.slowest ?? 1)))(
    "at %i a second",
    async (perSecond) => {
      const runs = [];
      for (let i = 0; i < TIMES; i++) runs.push(await measure(perSecond));
      const said = verdict(runs, perSecond);
      console.log(`[speed] ${TOOL} | limit ${perSecond} | ${said} | busiest ${runs.map((r) => r.busiest).join(" ")} | sent ${runs.map((r) => r.sent).join(" ")} | seconds ${runs.map((r) => r.seconds).join(" ")} | ${[...new Set(runs.map((r) => r.status))].join(", ")}`);
      if (program.measured) expect(said).toBe("KEPT");
    },
    TIMES * (START_MS + MEASURE_MS + 20_000),
  );

  // Its later stages too, and whether it gets to the end in the time it is given.
  it.runIf(program?.measured).each([5, 50])(
    "from start to finish, at %i a second",
    async (perSecond) => {
      const r = await measure(perSecond, true);
      console.log(`[speed] ${TOOL} | limit ${perSecond}, whole run | ${verdict([r], perSecond)} | busiest ${r.busiest} | sent ${r.sent} | seconds ${r.seconds} | ${r.unfinished ? "STOPPED, OUT OF TIME" : "finished"} | ${r.status}`);
      expect(r.busiest).toBeLessThanOrEqual(perSecond);
    },
    LONGEST_MS + 60_000,
  );
});
