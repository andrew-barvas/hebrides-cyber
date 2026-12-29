import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import dns from "node:dns";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { onlyPublic, ourDatabase, outsideGuard, publicFetch } from "./publicNetwork";

// Real sockets against a server on this machine, which stands in for anything
// private: the guard has to stop the connection itself, not a mocked call.
let server: http.Server;
let port: number;
let hits = 0;

beforeAll(async () => {
  server = http.createServer((req, res) => {
    hits += 1;
    res.setHeader("connection", "close");
    res.end("inside");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as AddressInfo).port;
});
afterAll(async () => {
  await new Promise((r) => server.close(r));
});

/** The name resolves to the private server, as a repointed DNS name would. */
function pointAt(address: string) {
  return vi.spyOn(dns, "lookup").mockImplementation(((_h: string, options: { all?: boolean }, cb: (...a: unknown[]) => void) => {
    const family = address.includes(":") ? 6 : 4;
    if (options.all) cb(null, [{ address, family }]);
    else cb(null, address, family);
  }) as never);
}

const cause = async (p: Promise<unknown>) => {
  const err = (await p.then(() => null, (e: unknown) => e)) as (Error & { cause?: Error }) | null;
  return err?.cause?.message ?? err?.message ?? "no error";
};

function connectError(open: () => net.Socket): Promise<string> {
  return new Promise((resolve) => {
    const s = open();
    s.on("error", (e) => resolve(e.message));
    s.on("connect", () => {
      s.destroy();
      resolve("connected");
    });
  });
}

describe("outside the guard", () => {
  it("connects as before", async () => {
    expect(await (await fetch(`http://127.0.0.1:${port}/`)).text()).toBe("inside");
  });
});

describe("publicFetch", () => {
  it("refuses a name that now points at a private address, before anything is sent", async () => {
    const spy = pointAt("127.0.0.1");
    const before = hits;
    expect(await cause(publicFetch(`http://moved.example:${port}/`))).toMatch(/private address/);
    expect(hits).toBe(before);
    spy.mockRestore();
  });

  it.each(["http://127.0.0.1", "http://localhost", "http://[::1]", "http://[::ffff:127.0.0.1]"])("refuses %s", async (origin) => {
    expect(await cause(publicFetch(`${origin}:${port}/`))).toMatch(/private address/);
  });

  it("refuses a redirect to a private address", async () => {
    // The first hop is reached outside the guard's rules by allowing it by name.
    const hop = http.createServer((_q, s) => {
      s.writeHead(302, { location: `http://127.0.0.1:${port}/`, connection: "close" });
      s.end();
    });
    await new Promise<void>((r) => hop.listen(0, "127.0.0.1", r));
    const hopPort = (hop.address() as AddressInfo).port;
    const before = hits;
    const run = onlyPublic(() => fetch(`http://127.0.0.1:${hopPort}/`), { allow: [`127.0.0.1:${hopPort}`] });
    expect(await cause(run)).toMatch(/private address/);
    expect(hits).toBe(before);
    await new Promise((r) => hop.close(r));
  });
});

describe("ourDatabase", () => {
  it("names the database's host and port", () => {
    expect(ourDatabase({ SUPABASE_URL: "http://127.0.0.1:54321" })).toEqual(["127.0.0.1:54321"]);
    expect(ourDatabase({ SUPABASE_URL: "https://x.supabase.co" })).toEqual(["x.supabase.co:443"]);
    expect(ourDatabase({})).toEqual([]);
  });
});

describe("onlyPublic", () => {
  it("covers plain sockets, given as options or as port and host", async () => {
    expect(await onlyPublic(() => connectError(() => net.createConnection({ host: "127.0.0.1", port })))).toMatch(/private address/);
    expect(await onlyPublic(() => connectError(() => net.connect(port, "127.0.0.1")))).toMatch(/private address/);
    expect(await onlyPublic(() => connectError(() => new net.Socket().connect(port, "127.0.0.1")))).toMatch(/private address/);
    expect(await onlyPublic(() => connectError(() => net.connect(port)))).toMatch(/private address/);
  });

  it("covers TLS sockets", async () => {
    expect(await onlyPublic(() => connectError(() => tls.connect({ host: "127.0.0.1", port })))).toMatch(/private address/);
  });

  it("keeps the caller's own lookup, and checks what it answers", async () => {
    const lookup = vi.fn((_h: string, o: { all?: boolean }, cb: (...a: unknown[]) => void) => (o.all ? cb(null, [{ address: "10.0.0.5", family: 4 }]) : cb(null, "10.0.0.5", 4)));
    expect(await onlyPublic(() => connectError(() => net.connect({ host: "x.example", port, lookup: lookup as never })))).toMatch(/private address/);
    expect(lookup).toHaveBeenCalled();
  });

  it("still guards work started later in the same run", async () => {
    const said = await onlyPublic(async () => {
      await new Promise((r) => setTimeout(r, 5));
      return cause(fetch(`http://127.0.0.1:${port}/`));
    });
    expect(said).toMatch(/private address/);
  });

  it("does not reach work outside the run", async () => {
    const [inside, outside] = await Promise.all([onlyPublic(() => cause(fetch(`http://127.0.0.1:${port}/a`))), fetch(`http://127.0.0.1:${port}/b`)]);
    expect(inside).toMatch(/private address/);
    expect(outside.ok).toBe(true);
  });

  it("lets our own service through when it is called on purpose", async () => {
    const res = await onlyPublic(() => outsideGuard(() => fetch(`http://127.0.0.1:${port}/`)));
    expect(res.ok).toBe(true);
  });

  it("passes a failed lookup on as it was", async () => {
    const spy = vi.spyOn(dns, "lookup").mockImplementation(((_h: string, _o: unknown, cb: (e: Error) => void) => cb(new Error("ENOTFOUND gone.example"))) as never);
    expect(await cause(publicFetch(`http://gone.example:${port}/`))).toMatch(/ENOTFOUND/);
    spy.mockRestore();
  });
});
