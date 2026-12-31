// @vitest-environment node
// Runs every base check for real, in a run with a speed limit, against a server
// here that counts what arrives. A check added later that opens a connection by
// some other way than fetch, or its own browser, shows up here as a burst.
import { createServer } from "node:net";
import type { AddressInfo } from "node:net";
import { expect, it, vi } from "vitest";
import { busiestSecond } from "./pace";
import { runAllChecks } from "./scanners";
import { installPacedFetch } from "./testPace";
import { HaltController, runWithHalt } from "./toolHalt";

const LIMIT = 20;

it("keeps every base check, together, to the speed", async () => {
  const at: number[] = [];
  // Counted by the request, whatever connection it arrives on.
  const server = createServer((socket) => {
    socket.on("error", () => {});
    socket.on("data", (chunk) => {
      const text = chunk.toString("latin1");
      if (!/^[A-Z]+ \S+ HTTP\/1\.1\r\n/.test(text)) return;
      at.push(performance.now());
      const body = `<html><body><a href="/a${at.length % 7}?id=1">a</a><form action="/login"><input type="password" name="p"></form><script src="/s.js"></script></body></html>`;
      socket.write(`HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: ${body.length}\r\n\r\n${text.startsWith("HEAD") ? "" : body}`);
    });
  });
  await new Promise<void>((r) => void server.listen(0, "127.0.0.1", r));
  const site = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  // Nothing leaves this computer: public services some checks ask are refused.
  const real = globalThis.fetch;
  vi.stubGlobal("fetch", ((input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input);
    return url.hostname === "127.0.0.1" ? real(input, init) : Promise.reject(new Error("offline"));
  }) as typeof fetch);
  const undo = installPacedFetch();
  const controller = new HaltController({ allowedHosts: ["127.0.0.1"], speed: { perSecond: LIMIT, engagementId: "e1", hosts: ["127.0.0.1"] } });
  try {
    const results = await runWithHalt(controller, () => runAllChecks(site));
    expect(busiestSecond(at)).toBeLessThanOrEqual(LIMIT);
    expect(at.length).toBeGreaterThan(LIMIT * 2);
    // The browser can't be held back, so it is left out and said to be.
    expect([results.playwright.status, [...controller.pace!.notRun]]).toEqual(["error", ["playwright"]]);
    // Waiting for a turn is not a site that didn't answer.
    expect(results.headers.status).toBe("checked");
    console.log(`[speed] base checks at ${LIMIT}: ${JSON.stringify({ busiest: busiestSecond(at), sent: at.length, seconds: Math.round((at.at(-1)! - at[0]) / 1000) })}`);
  } finally {
    undo();
    vi.unstubAllGlobals();
    server.close();
  }
}, 110_000);
