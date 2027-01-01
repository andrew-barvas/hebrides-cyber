import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { reportSignIn } from "./browserMark";

const token = (session: string) => `x.${btoa(JSON.stringify({ session_id: session }))}.y`;
const fetchMock = vi.fn();
const sent = () => fetchMock.mock.calls.map((c) => JSON.parse(c[1].body).browser as string);
beforeEach(() => {
  localStorage.clear();
  vi.stubGlobal("fetch", fetchMock.mockReset().mockResolvedValue(new Response("{}")));
});
afterEach(() => vi.unstubAllGlobals());

describe("reportSignIn", () => {
  it("sends the same mark once for each sign-in, however many parts of the page ask", async () => {
    await Promise.all([reportSignIn(token("a")), reportSignIn(token("a"))]);
    await reportSignIn(token("a"));
    expect(fetchMock).toHaveBeenCalledOnce();
    await reportSignIn(token("b"));
    expect(sent()).toHaveLength(2);
    expect(sent()[0]).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(sent()[1]).toBe(sent()[0]);
  });

  it("tries again with the same mark when it didn't get through", async () => {
    fetchMock.mockRejectedValueOnce(new Error("offline")).mockResolvedValueOnce(new Response("{}", { status: 503 }));
    for (let i = 0; i < 4; i++) await reportSignIn(token("a"));
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(new Set(sent()).size).toBe(1);
  });

  it("copes with a token or a saved value it can't read", async () => {
    await reportSignIn("nonsense");
    expect(fetchMock).not.toHaveBeenCalled();
    localStorage.setItem("hc-browser", "{broken");
    await reportSignIn(token("a"));
    expect(sent()[0]).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });
});
