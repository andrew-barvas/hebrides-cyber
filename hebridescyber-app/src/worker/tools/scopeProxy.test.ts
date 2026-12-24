// @vitest-environment node
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createServer, request, type Server } from "node:http";
import { connect, type AddressInfo } from "node:net";
import { HaltController, runWithHalt } from "../../lib/toolHalt";
import { withScopeProxy } from "./scopeProxy";

const heard: string[] = [];
let site: Server;
let port = 0;

/** A plain request through the proxy in `env`: its status, or the error. */
const get = (env: NodeJS.ProcessEnv, url: string) =>
  new Promise<number | string>((done) => {
    const proxy = new URL(env.HTTP_PROXY!);
    const req = request({ host: proxy.hostname, port: proxy.port, path: url, headers: { host: "spoofed.test" } }, (res) => (res.resume(), done(res.statusCode ?? 0)));
    req.on("error", (e) => done(e.message)).end();
  });
/** The first line answered to a tunnel request, then to a GET sent down it. */
const tunnel = (env: NodeJS.ProcessEnv, to: string) =>
  new Promise<string[]>((done) => {
    const lines: string[] = [];
    const proxy = new URL(env.HTTPS_PROXY!);
    const s = connect(Number(proxy.port), proxy.hostname, () => s.write(`CONNECT ${to} HTTP/1.1\r\nHost: ${to}\r\n\r\n`));
    s.on("data", (d) => {
      lines.push(d.toString().split("\r\n")[0]);
      if (lines.length === 1 && lines[0].includes("200")) s.write("GET /tunnel HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    });
    s.on("error", () => {});
    s.on("close", () => done(lines));
  });
const run = <T>(fn: (env: NodeJS.ProcessEnv) => Promise<T>, halt = new HaltController({ allowedHosts: ["127.0.0.1"] })) => runWithHalt(halt, () => withScopeProxy("STRIX_", fn));

describe("withScopeProxy", () => {
  beforeAll(async () => {
    site = createServer((req, res) => (heard.push(`${req.headers.host} ${req.url}`), res.end("ok")));
    await new Promise<void>((ready) => site.listen(0, "127.0.0.1", ready));
    port = (site.address() as AddressInfo).port;
  });
  beforeEach(() => {
    heard.length = 0;
    vi.spyOn(console, "warn").mockImplementation(() => {});
  });
  afterAll(() => {
    vi.unstubAllEnvs();
    site.close();
  });

  it("passes on requests to an agreed host, by the address asked for and not the Host header", async () => {
    expect(await run((env) => get(env, `http://127.0.0.1:${port}/a`))).toBe(200);
    expect(heard).toEqual([`127.0.0.1:${port} /a`]);
  });

  it("refuses any other host, by plain request or tunnel, and logs a count without the name", async () => {
    const got = await run(async (env) => [await get(env, `http://localhost:${port}/b`), await tunnel(env, `localhost:${port}`)]);
    expect(got).toEqual([403, ["HTTP/1.1 403 Forbidden"]]);
    expect(heard).toEqual([]);
    expect(vi.mocked(console.warn).mock.calls).toEqual([["[strix] refused 2 request(s) to hosts outside the run's agreed scope"]]);
  });

  it("tunnels to an agreed host", async () => {
    expect(await run((env) => tunnel(env, `127.0.0.1:${port}`))).toEqual(["HTTP/1.1 200 Connection Established", "HTTP/1.1 200 OK"]);
  });

  it("allows the hosts the tool itself needs", async () => {
    vi.stubEnv("STRIX_EGRESS_HOSTS", "api.example, LOCALHOST");
    expect(await run((env) => tunnel(env, `localhost:${port}`).then((l) => l[0]))).toBe("HTTP/1.1 200 Connection Established");
    vi.unstubAllEnvs();
  });

  it("stops answering when the run is stopped, and when the tool is done", async () => {
    const halt = new HaltController({ allowedHosts: ["127.0.0.1"] });
    let kept = {} as NodeJS.ProcessEnv;
    const during = await run(async (env) => {
      kept = env;
      halt.halt("test");
      return get(env, `http://127.0.0.1:${port}/c`);
    }, halt);
    expect(during).toMatch(/ECONNREFUSED|ECONNRESET|hang up/);
    expect(await get(kept, `http://127.0.0.1:${port}/d`)).toMatch(/ECONNREFUSED/);
    expect(heard).toEqual([]);
  });

  it("leaves no way round it in the environment", async () => {
    vi.stubEnv("NO_PROXY", "*");
    const env = await run(async (e) => e);
    expect([env.NO_PROXY, env.no_proxy, env.https_proxy === env.HTTP_PROXY, env.ALL_PROXY === env.HTTP_PROXY]).toEqual(["", "", true, true]);
    vi.unstubAllEnvs();
  });
});
