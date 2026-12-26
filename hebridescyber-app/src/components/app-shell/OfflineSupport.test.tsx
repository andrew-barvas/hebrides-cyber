import { readFileSync } from "node:fs";
import { render, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import OfflineSupport from "./OfflineSupport";

afterEach(() => {
  vi.unstubAllGlobals();
  Reflect.deleteProperty(navigator, "serviceWorker");
});

function browser() {
  const unregister = vi.fn(async () => true);
  const register = vi.fn(async () => ({}));
  const drop = vi.fn(async () => true);
  Object.defineProperty(navigator, "serviceWorker", { configurable: true, value: { register, getRegistrations: async () => [{ unregister }] } });
  vi.stubGlobal("caches", { keys: async () => ["hc-offline-v1", "someone-elses"], delete: drop });
  return { register, unregister, drop };
}

describe("OfflineSupport", () => {
  it("registers the worker when on", () => {
    const { register, unregister } = browser();
    render(<OfflineSupport on />);
    expect(register).toHaveBeenCalledWith("/sw.js");
    expect(unregister).not.toHaveBeenCalled();
  });

  it("takes it and what it stored away when off", async () => {
    const { register, unregister, drop } = browser();
    render(<OfflineSupport on={false} />);
    await waitFor(() => expect(drop).toHaveBeenCalledWith("hc-offline-v1"));
    expect(drop).toHaveBeenCalledTimes(1);
    expect(unregister).toHaveBeenCalledOnce();
    expect(register).not.toHaveBeenCalled();
  });

  it("does nothing in a browser without workers", () => {
    expect(() => render(<OfflineSupport on />)).not.toThrow();
  });
});

/** Runs public/sw.js with stand-ins for the browser's own objects. */
function worker(online: () => Promise<Response>) {
  const handlers: Record<string, (e: unknown) => void> = {};
  const stored: string[] = [];
  const page = new Response("offline page");
  const store = { add: async (r: Request) => void stored.push(new URL(r.url).pathname), put: async (r: Request) => void stored.push(r.url) };
  const caches = { open: async () => store, keys: async () => [], delete: async () => true, match: async (p: string) => (p === "/offline.html" ? page : undefined) };
  const self = { addEventListener: (n: string, f: (e: unknown) => void) => void (handlers[n] = f), skipWaiting: () => undefined, clients: { claim: async () => undefined } };
  class Req extends Request {
    constructor(url: string, init?: RequestInit) {
      super(new URL(url, "https://app.test"), init);
    }
  }
  new Function("self", "caches", "fetch", "Request", readFileSync("public/sw.js", "utf8"))(self, caches, online, Req);
  const visit = async (mode: string) => {
    let answer: Promise<Response> | undefined;
    handlers.fetch({ request: { mode, url: "https://app.test/dashboard" }, respondWith: (r: Promise<Response>) => void (answer = r) });
    return answer && (await answer);
  };
  return { handlers, stored, page, visit };
}

describe("the worker", () => {
  it("stores the offline page and nothing else, even after pages are visited", async () => {
    const w = worker(async () => new Response("live"));
    let done: Promise<unknown> = Promise.resolve();
    w.handlers.install({ waitUntil: (p: Promise<unknown>) => void (done = p) });
    await done;
    expect(await (await w.visit("navigate"))!.text()).toBe("live");
    expect(w.stored).toEqual(["/offline.html"]);
  });

  it("shows that page only for a page that can't be reached, and leaves data requests alone", async () => {
    const w = worker(async () => Promise.reject(new TypeError("Failed to fetch")));
    expect(await w.visit("navigate")).toBe(w.page);
    expect(await w.visit("cors")).toBeUndefined();
  });

  it("passes on a page that answers with an error", async () => {
    const w = worker(async () => new Response("down", { status: 500 }));
    expect((await w.visit("navigate"))!.status).toBe(500);
  });
});
