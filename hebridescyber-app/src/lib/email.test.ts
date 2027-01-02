import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { sendEmail } from "./email";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

function stubResend() {
  vi.stubEnv("RESEND_API_KEY", "re_test");
  // No service-role env, so recordOutcome() no-ops.
  vi.stubEnv("SUPABASE_URL", "");
  const fetchMock = vi.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => new Response("{}", { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

const bodyOf = (fetchMock: ReturnType<typeof stubResend>) => JSON.parse(fetchMock.mock.calls[0][1].body as string);

describe("sendEmail", () => {
  it("sends attachments base64-encoded, as Resend's JSON API expects", async () => {
    const fetchMock = stubResend();
    const result = await sendEmail({
      to: "a@example.com",
      subject: "S",
      html: "<p>h</p>",
      attachments: [{ filename: "report.pdf", content: Buffer.from("%PDF-1.7") }],
    });

    expect(result).toEqual({ ok: true });
    expect(bodyOf(fetchMock).attachments).toEqual([{ filename: "report.pdf", content: Buffer.from("%PDF-1.7").toString("base64") }]);
  });

  it("leaves the attachments field out when there are none", async () => {
    const fetchMock = stubResend();
    await sendEmail({ to: ["a@example.com"], subject: "S", html: "<p>h</p>", attachments: [] });

    const body = bodyOf(fetchMock);
    expect(body).not.toHaveProperty("attachments");
    expect(body.to).toEqual(["a@example.com"]);
  });

  describe("when Resend doesn't take it", () => {
    beforeEach(() => {
      vi.useFakeTimers();
    });
    afterEach(() => {
      vi.useRealTimers();
    });
    const answer = (status: number, name = "x", headers = {}) => new Response(JSON.stringify({ name, message: "m" }), { status, headers });
    async function send(answers: Array<Response | Error>, input = {}) {
      const fetchMock = stubResend();
      for (const a of answers) {
        if (a instanceof Error) fetchMock.mockRejectedValueOnce(a);
        else fetchMock.mockResolvedValueOnce(a);
      }
      const sending = sendEmail({ to: "a@example.com", subject: "S", html: "h", ...input });
      await vi.runAllTimersAsync();
      return { result: await sending, fetchMock, keys: fetchMock.mock.calls.map((c) => (c[1].headers as Record<string, string>)["Idempotency-Key"]) };
    }

    it.each([
      ["a server error", answer(500)],
      ["too many at once", answer(429, "rate_limit_exceeded")],
      ["a dropped connection", new Error("fetch failed")],
      ["the first try still being dealt with", answer(409, "concurrent_idempotent_requests")],
    ])("tries again after %s, with the same key so it can't arrive twice", async (_why, first) => {
      const { result, keys } = await send([first]);
      expect(result).toEqual({ ok: true });
      expect(keys).toHaveLength(2);
      expect(keys[0]).toMatch(/^[0-9a-f-]{36}$/);
      expect(keys[1]).toBe(keys[0]);
    });

    it("gives up after three tries", async () => {
      const { result, fetchMock } = await send([answer(503), answer(503), answer(503)]);
      expect(result).toEqual({ ok: false, error: expect.stringContaining("Resend responded 503") });
      expect(fetchMock).toHaveBeenCalledTimes(3);
    });

    it("doesn't try again when the day's allowance is used up, or it's asked to wait too long", async () => {
      const quota = await send([answer(429, "daily_quota_exceeded")]);
      expect(quota.fetchMock).toHaveBeenCalledTimes(1);
      expect(quota.result).toEqual({ ok: false, error: expect.stringContaining("429") });
      expect((await send([answer(429, "rate_limit_exceeded", { "retry-after": "60" })])).fetchMock).toHaveBeenCalledTimes(1);
    });

    it("says when the email itself was refused, and doesn't try it again", async () => {
      const { result, fetchMock } = await send([answer(422, "validation_error")]);
      expect(result).toMatchObject({ ok: false, refused: true });
      expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it("doesn't call a problem with our account a refusal", async () => {
      expect((await send([answer(403, "restricted_api_key")])).result).not.toHaveProperty("refused");
    });

    it("uses the caller's key when it has one", async () => {
      expect((await send([], { idempotencyKey: "waiting-v1" })).keys).toEqual(["waiting-v1"]);
    });
  });

  it("does not attempt a send without RESEND_API_KEY", async () => {
    vi.stubEnv("RESEND_API_KEY", "");
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    expect(await sendEmail({ to: "a@example.com", subject: "S", html: "h" })).toEqual({ ok: false, error: "RESEND_API_KEY not configured", unconfigured: true });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
