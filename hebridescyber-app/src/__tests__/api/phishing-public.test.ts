import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { lessonMock, inboundMock, limitMock } = vi.hoisted(() => ({ lessonMock: vi.fn(), inboundMock: vi.fn(), limitMock: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
vi.mock("@/lib/phishing/events", () => ({ handleLessonEvent: lessonMock, handleInboundReport: inboundMock }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock, getClientIp: () => "203.0.113.9" }));

import eventHandler from "@/pages/api/phishing/event";
import inboundHandler from "@/pages/api/phishing/report-inbound";

const TOKEN = `r.aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa.${"A".repeat(43)}`;
const SECRET = "x".repeat(32);
type Handler = (req: NextApiRequest, res: NextApiResponse) => unknown;
const call = async (h: Handler, method: RequestMethod, body?: unknown, headers: Record<string, string> = {}) => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as never, headers });
  await h(req, res);
  return res;
};

beforeEach(() => {
  lessonMock.mockReset();
  lessonMock.mockResolvedValue({ status: "recorded", type: "clicked" });
  inboundMock.mockReset();
  inboundMock.mockResolvedValue({ recorded: 1 });
  limitMock.mockReset();
  limitMock.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("POST /api/phishing/event", () => {
  it("records an event and always answers 204 with nothing to learn from", async () => {
    const res = await call(eventHandler, "POST", { token: TOKEN, event: "loaded" }, { "user-agent": "Mozilla/5.0" });
    expect(res._getStatusCode()).toBe(204);
    expect(res.getHeader("Cache-Control")).toBe("no-store");
    expect(lessonMock).toHaveBeenCalledWith({}, { token: TOKEN, event: "loaded", ua: "Mozilla/5.0", webdriver: false }, expect.any(Object));
  });

  it("accepts only the event and a token, never field values", async () => {
    await call(eventHandler, "POST", { token: TOKEN, event: "submitted", webdriver: true, password: "hunter2", email: "a@b.example" });
    const input = lessonMock.mock.calls[0][1] as Record<string, unknown>;
    expect(Object.keys(input).sort()).toEqual(["event", "token", "ua", "webdriver"]);
    expect(JSON.stringify(lessonMock.mock.calls)).not.toContain("hunter2");
  });

  it("refuses bad requests, stays quiet when rate-limited and on failure", async () => {
    expect((await call(eventHandler, "GET"))._getStatusCode()).toBe(405);
    expect((await call(eventHandler, "POST", { token: TOKEN, event: "typed" }))._getStatusCode()).toBe(400);
    limitMock.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 60 });
    expect((await call(eventHandler, "POST", { token: TOKEN, event: "loaded" }))._getStatusCode()).toBe(204);
    expect(lessonMock).not.toHaveBeenCalled();
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    lessonMock.mockResolvedValueOnce({ status: "error" });
    expect((await call(eventHandler, "POST", { token: TOKEN, event: "loaded" }))._getStatusCode()).toBe(204);
    lessonMock.mockRejectedValueOnce(new Error("db down"));
    expect((await call(eventHandler, "POST", { token: TOKEN, event: "loaded" }))._getStatusCode()).toBe(204);
    expect(err).toHaveBeenCalledTimes(2);
  });
});

describe("POST /api/phishing/report-inbound", () => {
  it("isn't available until its secret is set", async () => {
    vi.stubEnv("PHISHING_REPORT_INBOUND_SECRET", "short");
    expect((await call(inboundHandler, "POST", { text: "x" }, { "x-report-secret": "short" }))._getStatusCode()).toBe(503);
  });

  it("is rate-limited by IP before the secret is checked", async () => {
    vi.stubEnv("PHISHING_REPORT_INBOUND_SECRET", SECRET);
    limitMock.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 60 });
    const res = await call(inboundHandler, "POST", { text: "x" }, { "x-report-secret": SECRET });
    expect(res._getStatusCode()).toBe(429);
    expect(inboundMock).not.toHaveBeenCalled();
  });

  it("needs the shared secret", async () => {
    vi.stubEnv("PHISHING_REPORT_INBOUND_SECRET", SECRET);
    expect((await call(inboundHandler, "POST", { text: "x" }))._getStatusCode()).toBe(401);
    expect((await call(inboundHandler, "POST", { text: "x" }, { "x-report-secret": "y".repeat(32) }))._getStatusCode()).toBe(401);
    expect((await call(inboundHandler, "POST", { text: "x" }, { "x-report-secret": "x" }))._getStatusCode()).toBe(401);
    expect(inboundMock).not.toHaveBeenCalled();
  });

  it("records the reports in a forwarded email", async () => {
    vi.stubEnv("PHISHING_REPORT_INBOUND_SECRET", SECRET);
    const res = await call(inboundHandler, "POST", { text: `/lesson/${TOKEN}` }, { "x-report-secret": SECRET });
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ recorded: 1 });
    expect((await call(inboundHandler, "POST", { nope: 1 }, { "x-report-secret": SECRET }))._getStatusCode()).toBe(400);
    expect((await call(inboundHandler, "GET"))._getStatusCode()).toBe(405);
    vi.spyOn(console, "error").mockImplementation(() => {});
    inboundMock.mockRejectedValueOnce(new Error("relation phishing_events"));
    const failed = await call(inboundHandler, "POST", { text: "x" }, { "x-report-secret": SECRET });
    expect(failed._getStatusCode()).toBe(500);
    expect(JSON.stringify(failed._getJSONData())).not.toContain("phishing_events");
  });
});
