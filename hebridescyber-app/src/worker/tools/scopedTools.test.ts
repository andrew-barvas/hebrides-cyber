// @vitest-environment node
// In a run that may only contact some hosts, the crawling tools are started
// behind the scope proxy (scopeProxy.ts), and our own probes ask about every
// hop. A stand-in for each tool uses the proxy it was given, as the real one
// does; everything it asks for is a server on this machine.
import { createServer, request, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ exec: vi.fn() }));
vi.mock("../../lib/execTool", () => ({ execTool: m.exec }));

import { validateExploit } from "../../lib/scanners/proofOfExploit";
import { confirmReflectedXss } from "../../lib/scanners/xssConfirm";
import { HaltController, runWithHalt } from "../../lib/toolHalt";
import { runKatana } from "./katana";
import { runMetadataLeakCheck } from "./metadataLeak";
import { runSqlmap } from "./sqlmap";
import { gatherWafEvidence } from "./wafEvidence";

let inScope = "";
let outside = "";
let heard: string[] = [];
const servers: Server[] = [];
const serve = (host: string, answer: (url: string) => [number, Record<string, string>, string]) =>
  new Promise<string>((ready) => {
    const server = createServer((req, res) => {
      heard.push(host);
      const [status, headers, body] = answer(req.url ?? "");
      res.writeHead(status, headers).end(body);
    });
    servers.push(server);
    server.listen(0, host, () => ready(`http://${host}:${(server.address() as AddressInfo).port}`));
  });

beforeAll(async () => {
  outside = await serve("127.0.0.2", () => [200, { "content-type": "text/html" }, "outside"]);
  inScope = await serve("127.0.0.1", (url) => (url.startsWith("/away") ? [302, { location: `${outside}/x` }, ""] : [200, { "content-type": "text/html" }, "here"]));
});
afterAll(() => {
  for (const s of servers) s.close();
});
beforeEach(() => {
  heard = [];
  m.exec.mockReset();
});

const inRun = <T>(fn: () => Promise<T>) => runWithHalt(new HaltController({ allowedHosts: ["127.0.0.1"] }), fn);
const via = (proxy: string, url: string) =>
  new Promise<number | undefined>((done, failed) => {
    const p = new URL(proxy);
    request({ host: p.hostname, port: p.port, path: url }, (res) => (res.resume(), res.on("end", () => done(res.statusCode)))).on("error", failed).end();
  });

describe.each([
  ["sqlmap", "--proxy", () => runSqlmap(`${inScope}/`)],
  ["katana", "-proxy", () => runKatana(`${inScope}/`)],
] as [string, string, () => Promise<unknown>][])("%s", (_name, flag, run) => {
  const proxyOf = () => m.exec.mock.calls.map((c) => c[1] as string[]).filter((a) => a.includes(flag)).map((a) => a[a.indexOf(flag) + 1]);

  it("reaches the run's hosts and no other", async () => {
    const answers: unknown[] = [];
    m.exec.mockImplementation(async (_file: string, args: string[]) => {
      const at = args.indexOf(flag);
      if (at >= 0) answers.push(await via(args[at + 1], `${inScope}/a`), await via(args[at + 1], `${outside}/b`));
      return { stdout: "", stderr: "" };
    });
    await inRun(run);
    expect(answers).toEqual([200, 403]);
    expect(heard).not.toContain("127.0.0.2");
    // And the proxy is gone once the tool is.
    await expect(via(proxyOf()[0], `${inScope}/late`)).rejects.toThrow();
  });

  it("is started as before in an ordinary scan", async () => {
    m.exec.mockResolvedValue({ stdout: "", stderr: "" });
    await run();
    await runWithHalt(new HaltController(), run);
    expect(m.exec).toHaveBeenCalled();
    expect(proxyOf()).toEqual([]);
  });
});

describe("our own probes don't follow a site out of the run's hosts", () => {
  it.each([
    ["the document reader", () => runMetadataLeakCheck([`${inScope}/away.pdf`])],
    ["the XSS re-check", () => confirmReflectedXss(`${inScope}/away`, "q")],
    ["the CORS re-check", () => validateExploit(`${inScope}/away`, { checkId: "cors.reflected", severity: "high", title: "t", detail: "d" } as never)],
    ["the firewall check", () => gatherWafEvidence(`${inScope}/away`)],
  ] as [string, () => Promise<unknown>][])("%s", async (_name, probe) => {
    await inRun(probe);
    expect(heard).toContain("127.0.0.1");
    expect(heard).not.toContain("127.0.0.2");
  });

  it("and the firewall check sends nothing once stopped", async () => {
    const controller = new HaltController();
    controller.halt("stop");
    await runWithHalt(controller, () => gatherWafEvidence(inScope));
    expect(heard).toEqual([]);
  });
});
