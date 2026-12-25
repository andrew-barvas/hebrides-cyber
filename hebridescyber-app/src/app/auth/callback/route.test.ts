import { beforeEach, describe, it, expect, vi } from "vitest";

const { exchange, record } = vi.hoisted(() => ({
  exchange: vi.fn(async (): Promise<{ data: { user: unknown }; error: { message: string } | null }> => ({ data: { user: null }, error: null })),
  record: vi.fn(),
}));
vi.mock("@/lib/supabase/server", () => ({ createServerSupabaseClient: async () => ({ auth: { exchangeCodeForSession: exchange } }) }));

vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
vi.mock("@/lib/terms", async (original) => ({ ...(await original<typeof import("@/lib/terms")>()), recordTermsAcceptance: record }));

import { TERMS_VERSION } from "@/lib/terms";
import { GET } from "./route";

const go = async (query: string) => (await GET(new Request(`https://www.hebridescyber.co.uk/auth/callback?${query}`))).headers.get("location");

const signedIn = (user_metadata: Record<string, unknown>) =>
  exchange.mockResolvedValueOnce({ data: { user: { id: "u1", email: "new@example.test", user_metadata } }, error: null });

beforeEach(() => {
  record.mockReset().mockResolvedValue({ ok: true, recorded: true });
});

describe("GET /auth/callback and the terms", () => {
  it("records the version ticked at sign-up", async () => {
    signedIn({ terms_version: TERMS_VERSION });
    await go("code=abc");
    expect(record).toHaveBeenCalledWith(expect.anything(), { id: "u1", email: "new@example.test" }, "sign_up");
  });

  it("records nothing for an old version, or for someone who never ticked it", async () => {
    signedIn({ terms_version: "2020-01-01" });
    await go("code=abc");
    signedIn({});
    await go("code=abc");
    expect(record).not.toHaveBeenCalled();
  });

  it("still signs the person in when it can't be recorded: the dashboard asks again", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    signedIn({ terms_version: TERMS_VERSION });
    record.mockRejectedValueOnce(new Error("down"));
    expect(await go("code=abc")).toBe("https://www.hebridescyber.co.uk/dashboard");
    vi.restoreAllMocks();
  });
});

describe("GET /auth/callback", () => {
  it("lands on the requested path on this site", async () => {
    expect(await go(`code=abc&next=${encodeURIComponent("/pricing?checkout=pro")}`)).toBe("https://www.hebridescyber.co.uk/pricing?checkout=pro");
  });

  it("never redirects off the site, whatever next says", async () => {
    for (const next of ["@evil.example", "//evil.example", "/\\evil.example", "https://evil.example"]) {
      const location = await go(`code=abc&next=${encodeURIComponent(next)}`);
      expect(new URL(location!).host, next).toBe("www.hebridescyber.co.uk");
      expect(location).toBe("https://www.hebridescyber.co.uk/dashboard");
    }
  });
});
