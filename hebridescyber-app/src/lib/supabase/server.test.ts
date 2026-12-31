// @vitest-environment node
import { afterEach, expect, it, vi } from "vitest";

const held = vi.hoisted(() => ({ browser: null as string | null }));
vi.mock("next/headers", () => ({
  cookies: async () => ({ getAll: () => [{ name: "sb-placeholder-auth-token-code-verifier", value: "base64-InYi" }], set: () => {} }),
  headers: async () => new Headers(held.browser ? { "user-agent": held.browser } : {}),
}));
import { createServerSupabaseClient } from "./server";

afterEach(() => vi.unstubAllGlobals());

it("finishes a sign-in in the browser's name, so the list of signed-in devices names the device", async () => {
  const sent: Array<string | null> = [];
  vi.stubGlobal("fetch", vi.fn(async (_url: unknown, init?: RequestInit) => {
    sent.push(new Headers(init?.headers).get("user-agent"));
    return Response.json({ msg: "expired" }, { status: 400 });
  }));
  for (held.browser of ["Mozilla/5.0 (iPhone)", null]) await (await createServerSupabaseClient()).auth.exchangeCodeForSession("abc");
  expect(sent).toEqual(["Mozilla/5.0 (iPhone)", null]);
});
