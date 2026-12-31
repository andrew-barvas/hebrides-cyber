// @vitest-environment node
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { execTool } from "./execTool";
import { busiestSecond, SpeedLimitError } from "./pace";
import { pacedConnection, installPacedFetch } from "./testPace";
import { runSessionCheck } from "@/worker/tools/sessionCheck";
import { runZap } from "@/worker/tools/zap";
import { runZapAjaxSpider } from "@/worker/tools/zapAjaxSpider";
import { checkPlaywrightPageLoad } from "./scanners/playwright";
import { checkOpenPorts } from "./scanners/ports";
import { readCertificate } from "./scanners/tls";
import { readServedCert } from "./scanners/tlsServing";
import { playwrightDomVerifier } from "./scanners/xssConfirm";
import { HaltController, haltableFetch, runWithHalt } from "./toolHalt";

let site = "";
let elsewhere = "";
let heard: { at: number; url: string }[] = [];
const servers: Server[] = [];
const serve = (host: string) =>
  new Promise<string>((ready) => {
    const server = createServer((req, res) => {
      if (host === "127.0.0.1") heard.push({ at: performance.now(), url: req.url ?? "" });
      if (req.url === "/moved") return void res.writeHead(302, { location: "/there" }).end();
      if (req.url === "/slow") return void setTimeout(() => res.end("late"), 5_000);
      res.end("ok");
    });
    servers.push(server);
    server.listen(0, host, () => ready(`http://${host}:${(server.address() as AddressInfo).port}`));
  });
beforeAll(async () => {
  site = await serve("127.0.0.1");
  elsewhere = await serve("127.0.0.2");
});
afterAll(() => {
  for (const s of servers) {
    s.closeAllConnections();
    s.close();
  }
});

let undo = () => {};
beforeEach(() => {
  heard = [];
  undo = installPacedFetch();
});
afterEach(() => undo());
const run = <T>(perSecond: number | undefined, fn: () => Promise<T>, controller = limited(perSecond)) => runWithHalt(controller, fn);
const NODE = process.execPath;
const limited = (perSecond?: number) => new HaltController({ allowedHosts: ["127.0.0.1"], speed: perSecond ? { perSecond, engagementId: "e1", hosts: ["127.0.0.1"] } : null });

describe("busiestSecond", () => {
  it("counts the most in any one second", () => {
    expect(busiestSecond([])).toBe(0);
    expect(busiestSecond([0, 999, 1000, 1500, 1999])).toBe(3);
  });
});

describe("our own requests in a run with a speed limit", () => {
  it("are spread out, however many are sent together, and whether or not the check can be stopped", async () => {
    await run(5, () => Promise.all(Array.from({ length: 12 }, (_, i) => (i % 2 ? fetch(`${site}/${i}`) : haltableFetch(`${site}/${i}`)))));
    expect(heard).toHaveLength(12);
    expect(busiestSecond(heard.map((h) => h.at))).toBeLessThanOrEqual(5);
  });

  it("count every step of a redirect, and still say there was one", async () => {
    const res = await run(4, () => fetch(`${site}/moved`));
    expect([res.redirected, new URL(res.url).pathname]).toEqual([true, "/there"]);
    expect(heard.map((h) => h.url)).toEqual(["/moved", "/there"]);
    expect(heard[1].at - heard[0].at).toBeGreaterThan(240);
  });

  it("don't use up their time limit while they wait their turn", async () => {
    const all = await run(2, () => Promise.all([1, 2, 3, 4].map((n) => fetch(`${site}/${n}`, { signal: AbortSignal.timeout(400) }))));
    expect(all.map((r) => r.status)).toEqual([200, 200, 200, 200]);
    await expect(run(50, () => fetch(`${site}/slow`, { signal: AbortSignal.timeout(200) }))).rejects.toThrow();
  });

  it("aren't slowed to anyone else's address, or in a run without a limit", async () => {
    const started = performance.now();
    await run(1, () => Promise.all([1, 2, 3, 4].map((n) => fetch(`${elsewhere}/${n}`))));
    await run(undefined, () => Promise.all([1, 2, 3, 4].map((n) => fetch(`${site}/${n}`))));
    await Promise.all([1, 2].map((n) => fetch(`${site}/${n}`)));
    expect(performance.now() - started).toBeLessThan(900);
  });

  it("aren't sent once the run is stopped, even those already waiting", async () => {
    const controller = limited(1);
    const results = run(1, () => Promise.allSettled([1, 2, 3].map((n) => fetch(`${site}/${n}`))), controller);
    await vi.waitFor(() => expect(heard).toHaveLength(1));
    const stopped = performance.now();
    controller.halt("stop");
    expect((await results).map((r) => r.status)).toEqual(["fulfilled", "rejected", "rejected"]);
    expect(performance.now() - stopped).toBeLessThan(700);
    expect(heard).toHaveLength(1);
  });
});

describe("programs in a run with a speed limit", () => {
  const ping = (count: number) => `const h=require("http");let n=${count};const go=()=>{h.get("${site}/tool",(r)=>{r.resume();r.on("end",()=>--n&&setTimeout(go,300))})};go()`;

  it("don't run when they can't keep to it, and say which", async () => {
    const controller = limited(5);
    await expect(run(5, () => execTool("nmap", ["-sV", "127.0.0.1"]), controller)).rejects.toThrow(SpeedLimitError);
    await expect(run(5, () => execTool("some-new-tool", []), controller)).rejects.toThrow(/speed limit/);
    expect([...controller.pace!.notRun].sort()).toEqual(["nmap", "other"]);
  });

  it("run as ever when they send nothing to the site, or there is no limit", async () => {
    await expect(run(5, () => execTool("zizmor", ["--version"]))).rejects.toMatchObject({ code: "ENOENT" });
    await expect(run(undefined, () => execTool(NODE, ["-e", "0"]))).resolves.toBeDefined();
  });

  it("run alone: nothing else is sent until a second after they finish", async () => {
    const controller = limited(5);
    await run(5, async () => {
      const tool = controller.pace!.alone(() => execToolRaw(ping(3)));
      await Promise.all([tool, fetch(`${site}/after`)]);
    }, controller);
    expect(heard.map((h) => h.url)).toEqual(["/tool", "/tool", "/tool", "/after"]);
    expect(heard[3].at - heard[2].at).toBeGreaterThan(950);
  });
});

/** A stand-in program, started outside the run so that only alone() is under test. */
const execToolRaw = (code: string) => runWithHalt(new HaltController(), () => execTool(NODE, ["-e", code]));

describe("checks that can't be held to a speed", () => {
  it("are left out and named: the browser, ZAP and the burst of sign-ins", async () => {
    const controller = limited(50);
    vi.stubEnv("ZAP_API_URL", site);
    vi.stubEnv("ZAP_API_KEY", "k");
    const results = await run(50, () => Promise.allSettled([checkPlaywrightPageLoad(site), runZap(site), runZapAjaxSpider(site), runSessionCheck(site), playwrightDomVerifier(site, "x")]), controller);
    expect(results.map((r) => (r.status === "rejected" ? "error" : (r.value as { status: string }).status))).toEqual(["error", "error", "error", "error", "error"]);
    expect([...controller.pace!.notRun].sort()).toEqual(["playwright", "sessionCheck", "zap", "zapAjaxSpider"]);
    expect(heard).toEqual([]);
    vi.unstubAllEnvs();
  });
});

describe("other connections we open", () => {
  it("wait their turn too", async () => {
    const at: number[] = [];
    await run(5, () => Promise.all(Array.from({ length: 7 }, () => pacedConnection("127.0.0.1").then(() => at.push(performance.now())))));
    expect(busiestSecond(at)).toBeLessThanOrEqual(5);
    await pacedConnection("127.0.0.1");
  });

  it("include the port and certificate checks", async () => {
    const seen: number[] = [];
    const controller = limited(50);
    const turn = controller.pace!.turn.bind(controller.pace);
    vi.spyOn(controller.pace!, "turn").mockImplementation(() => turn().then(() => void seen.push(1)));
    await run(50, () => checkOpenPorts(site), controller);
    expect(seen.length).toBeGreaterThan(5);
    const before = seen.length;
    await run(50, () => Promise.all([readCertificate("127.0.0.1", 500), readServedCert("127.0.0.1", 1, true)]), controller);
    expect(seen.length).toBe(before + 2);
  });
});
