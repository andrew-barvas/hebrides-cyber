// @vitest-environment node
// haltableFetch inside a run with a list of hosts: every hop of a redirect is
// checked before it is contacted. Real servers on this machine, and nothing else.
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { HaltController, haltableFetch, runWithHalt } from "./toolHalt";

// Two names for this machine, so one can be in scope and the other not.
let inScope = "";
let outside = "";
const servers: Server[] = [];
const seen: Array<{ host: string; method?: string; url?: string; body: string; headers: IncomingMessage["headers"] }> = [];

function serve(host: string, handler: (req: IncomingMessage, res: ServerResponse) => void): Promise<string> {
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c)).on("end", () => {
      seen.push({ host, method: req.method, url: req.url, body, headers: req.headers });
      handler(req, res);
    });
  });
  servers.push(server);
  return new Promise((ready) => server.listen(0, host, () => ready(`http://${host}:${(server.address() as AddressInfo).port}`)));
}

beforeAll(async () => {
  outside = await serve("127.0.0.2", (_req, res) => void res.end("outside"));
  inScope = await serve("127.0.0.1", (req, res) => {
    const to: Record<string, [number, string]> = {
      "/out": [302, `${outside}/landed`],
      "/twice": [302, "/out"],
      "/in": [302, "/page"],
      "/loop": [302, "/loop"],
      "/see-other": [303, "/page"],
      "/moved": [301, "/page"],
      "/keep": [307, "/page"],
      "/ftp": [302, "ftp://127.0.0.1/x"],
    };
    const [status, location] = to[req.url ?? ""] ?? [200, ""];
    res.writeHead(status, location ? { location } : {}).end(location ? "" : "here");
  });
});
afterAll(() => {
  for (const s of servers) s.close();
});
beforeEach(() => {
  seen.length = 0;
});

const run = <T>(fn: () => Promise<T>, options: ConstructorParameters<typeof HaltController>[0] = { allowedHosts: ["127.0.0.1"] }) => runWithHalt(new HaltController(options), fn);
const hosts = () => seen.map((s) => s.host);

describe("in a run with a list of hosts", () => {
  it.each(["/out", "/twice"])("never follows a redirect to a host that isn't on it (%s)", async (path) => {
    await expect(run(() => haltableFetch(inScope + path))).rejects.toThrow(/outside this run's agreed scope/);
    expect(hosts()).not.toContain("127.0.0.2");
  });

  it("never follows one to a host the customer has put off limits, in a run with no list", async () => {
    await expect(run(() => haltableFetch(`${inScope}/out`), { blockedHosts: ["127.0.0.2"] })).rejects.toThrow(/outside this run's agreed scope/);
    expect(hosts()).toEqual(["127.0.0.1"]);
  });

  it("never contacts one directly either, and doesn't name it in the error", async () => {
    const err = await run(() => haltableFetch(`${outside}/x`)).catch((e: Error) => e);
    expect((err as Error).message).toMatch(/outside this run's agreed scope/);
    expect((err as Error).message).not.toContain("127.0.0.2");
    expect(seen).toEqual([]);
  });

  it("follows a redirect between hosts that are, and says where it ended up", async () => {
    const res = await run(() => haltableFetch(new URL(`${inScope}/in`)));
    expect(await res.text()).toBe("here");
    expect(res.url).toBe(`${inScope}/page`);
    const both = await run(() => haltableFetch(`${inScope}/out`), { allowedHosts: ["127.0.0.1", "127.0.0.2"] });
    expect(await both.text()).toBe("outside");
  });

  it("changes the method as a browser would, and only then drops the body", async () => {
    const post = { method: "POST", body: "a=1", headers: { "content-type": "text/plain" } };
    for (const path of ["/see-other", "/moved", "/keep"]) await run(() => haltableFetch(inScope + path, post));
    expect(seen.filter((s) => s.url === "/page").map((s) => [s.method, s.body])).toEqual([["GET", ""], ["GET", ""], ["POST", "a=1"]]);
  });

  it("doesn't carry a sign-in to another host", async () => {
    await run(() => haltableFetch(`${inScope}/out`, { headers: { authorization: "Bearer x", cookie: "s=1", "x-kept": "yes" } }), { allowedHosts: ["127.0.0.1", "127.0.0.2"] });
    expect(seen[0].headers).toMatchObject({ authorization: "Bearer x", cookie: "s=1" });
    expect(seen[1].headers).toMatchObject({ "x-kept": "yes" });
    expect(seen[1].headers).not.toHaveProperty("authorization");
    expect(seen[1].headers).not.toHaveProperty("cookie");
  });

  it("hands a redirect back to a caller that asked to see it, and refuses one for a caller that won't have it", async () => {
    const res = await run(() => haltableFetch(`${inScope}/out`, { redirect: "manual" }));
    expect([res.status, res.headers.get("location")]).toEqual([302, `${outside}/landed`]);
    await expect(run(() => haltableFetch(`${inScope}/in`, { redirect: "error" }))).rejects.toThrow();
    expect(hosts()).toEqual(["127.0.0.1", "127.0.0.1"]);
  });

  it("gives up on a loop, and on an address that isn't a web page", async () => {
    await expect(run(() => haltableFetch(`${inScope}/loop`))).rejects.toThrow(/too many redirects/);
    expect(seen.length).toBeLessThanOrEqual(21);
    await expect(run(() => haltableFetch(`${inScope}/ftp`))).rejects.toThrow();
  });

  it("follows nothing once the run is stopped", async () => {
    const controller = new HaltController({ allowedHosts: ["127.0.0.1"] });
    const real = globalThis.fetch;
    vi.stubGlobal("fetch", async (...args: Parameters<typeof fetch>) => {
      const res = await real(...args);
      controller.halt("customer pressed stop");
      return res;
    });
    try {
      await expect(runWithHalt(controller, () => haltableFetch(`${inScope}/in`))).rejects.toThrow(/customer pressed stop/);
    } finally {
      vi.unstubAllGlobals();
    }
    expect(seen.map((s) => s.url)).toEqual(["/in"]);
  });
});

it("leaves an ordinary scan's requests as they were", async () => {
  const res = await run(() => haltableFetch(`${inScope}/out`), {});
  expect(await res.text()).toBe("outside");
  expect(await (await haltableFetch(`${inScope}/out`)).text()).toBe("outside");
});
