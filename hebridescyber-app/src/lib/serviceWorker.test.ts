// public/sw.js, run with a stand-in for the browser.
import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, it, vi } from "vitest";

type Handler = (event: Record<string, unknown>) => void;
const on: Record<string, Handler> = {};
const showNotification = vi.fn(async (_title: string, _options: { body: string; data: { url: string } }) => {});
const openWindow = vi.fn(async (_url: string) => {});
const self = { addEventListener: (name: string, fn: Handler) => (on[name] = fn), registration: { showNotification }, clients: { openWindow }, location: { origin: "https://www.example.test" } };
new Function("self", "caches", "fetch", readFileSync("public/sw.js", "utf8"))(self, {}, vi.fn());

const push = (data: unknown) => on.push({ data, waitUntil: () => {} });
const click = (url?: string) => on.notificationclick({ notification: { close: () => {}, data: { url } }, waitUntil: () => {} });

beforeEach(() => {
  showNotification.mockClear();
  openWindow.mockClear();
});

describe("an alert on a device", () => {
  it("says something needs attention, and nothing about what", () => {
    push({ json: () => ({ url: "/dashboard/scans/1", title: "Critical hole on shop.example" }) });
    const [title, options] = showNotification.mock.calls[0];
    expect(`${title} ${options.body}`).toBe("Something needs your attention Open Hebrides Cyber to see what it is.");
    expect(options.data.url).toBe("/dashboard/scans/1");
  });
  it("still shows when the message can't be read", () => {
    push(null);
    expect(showNotification.mock.calls[0][1].data.url).toBe("/dashboard");
  });
  it.each([
    ["/dashboard/scans/1", "https://www.example.test/dashboard/scans/1"],
    [undefined, "https://www.example.test/dashboard"],
    ["https://evil.test/", "/dashboard"],
    ["//evil.test/x", "/dashboard"],
    ["javascript:alert(1)", "/dashboard"],
  ])("opens only our own pages: %s", (url, opened) => {
    click(url);
    expect(openWindow).toHaveBeenCalledWith(opened);
  });
});
