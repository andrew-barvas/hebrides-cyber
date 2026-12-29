import { createServer, request, type Server } from "node:http";
import { connect, type AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { getPublic, publicLookup, startPublicOnlyProxy } from "./publicOnly";
import { isRestrictedAddress } from "./restrictedAddress";

let server: Server;
let port = 0;
let hits = 0;
beforeAll(async () => {
  server = createServer((_req, res) => {
    hits++;
    res.end("inside");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as AddressInfo).port;
});
afterAll(() => void server.close());

const options = { timeoutMs: 5_000, maxBytes: 100 };

describe("connections to public addresses only", () => {
  it("refuses a private address, by number or by name", async () => {
    await expect(getPublic(`http://127.0.0.1:${port}/`, options)).rejects.toThrow("restricted address");
    await expect(getPublic(`http://[::1]:${port}/`, options)).rejects.toThrow("restricted address");
    await expect(getPublic(`http://localhost:${port}/`, options)).rejects.toThrow("restricted address");
    expect(hits).toBe(0);
  });

  it("looks up a public address as normal, in both forms Node asks for", async () => {
    const ask = (all: boolean) => new Promise((resolve, reject) => publicLookup("93.184.216.34", { all }, (err, address) => (err ? reject(err) : resolve(address))));
    expect(await ask(false)).toBe("93.184.216.34");
    expect(await ask(true)).toEqual([{ address: "93.184.216.34", family: 4 }]);
  });

  it("counts Azure's internal service as restricted, and its neighbours as public", () => {
    expect(isRestrictedAddress("168.63.129.16")).toBe(true);
    expect(isRestrictedAddress("168.63.129.17")).toBe(false);
  });

  it("counts special-use ranges as restricted, and IPv6 forms that carry an IPv4 address inside", () => {
    for (const ip of ["192.0.0.8", "198.18.0.1", "198.19.255.255", "224.0.0.1", "239.255.255.255", "ff02::1", "64:ff9b::a00:1", "2002:a00:1::"]) expect(isRestrictedAddress(ip), ip).toBe(true);
    for (const ip of ["192.0.1.1", "198.17.255.255", "198.20.0.1", "223.255.255.255", "2606:4700::1111"]) expect(isRestrictedAddress(ip), ip).toBe(false);
  });

  it("the browser's gateway refuses them too, for pages and for encrypted connections", async () => {
    const proxy = await startPublicOnlyProxy();
    const at = Number(new URL(proxy.url).port);
    try {
      const page = await new Promise<number>((resolve, reject) => {
        const req = request({ host: "127.0.0.1", port: at, path: `http://localhost:${port}/` }, (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
        req.on("error", reject);
        req.end();
      });
      const tunnel = (to: string) =>
        new Promise<string>((resolve, reject) => {
          const socket = connect(at, "127.0.0.1", () => socket.write(`CONNECT ${to} HTTP/1.1\r\nHost: ${to}\r\n\r\n`));
          socket.on("data", (d) => (resolve(String(d).split("\r\n")[0]), socket.destroy()));
          socket.on("error", reject);
        });
      expect([page, await tunnel(`localhost:${port}`), await tunnel(`127.0.0.1:${port}`), hits]).toEqual([403, "HTTP/1.1 403 Forbidden", "HTTP/1.1 403 Forbidden", 0]);
    } finally {
      proxy.close();
    }
  });
});
