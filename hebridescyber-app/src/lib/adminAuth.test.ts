import { describe, it, expect, vi, beforeEach } from "vitest";

const { getUserMock } = vi.hoisted(() => ({ getUserMock: vi.fn() }));

// Minimal chainable Supabase query-builder stub, matching the pattern used
// throughout this suite (e.g. src/lib/freeTier.test.ts) — every chain
// method returns itself, and the chain resolves to `result` at
// .maybeSingle().
let profileResult: unknown = { data: null };

vi.mock("./supabaseAdmin", () => ({
  supabaseAdmin: {
    auth: { getUser: getUserMock },
    from: () => ({
      select: () => ({
        eq: () => ({
          maybeSingle: () => Promise.resolve(profileResult),
        }),
      }),
    }),
  },
}));

import { requireAdmin, tokenAssuranceLevel, hasTwoFactorSession } from "./adminAuth";

const b64url = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const jwt = (payload: object) => [b64url({ alg: "none", typ: "JWT" }), b64url(payload), "sig"].join(".");
const AAL1 = jwt({ sub: "admin-1", aal: "aal1" });
const AAL2 = jwt({ sub: "admin-1", aal: "aal2" });

function req(authorization?: string) {
  return { headers: authorization ? { authorization } : {} } as import("next").NextApiRequest;
}

describe("requireAdmin", () => {
  beforeEach(() => {
    getUserMock.mockReset();
    profileResult = { data: null };
  });

  it("returns null when there is no Authorization header", async () => {
    await expect(requireAdmin(req())).resolves.toBeNull();
    expect(getUserMock).not.toHaveBeenCalled();
  });

  it("returns null when the Authorization header isn't a Bearer token", async () => {
    await expect(requireAdmin(req("Basic abc123"))).resolves.toBeNull();
    expect(getUserMock).not.toHaveBeenCalled();
  });

  it("returns null when the token doesn't resolve to a user", async () => {
    getUserMock.mockResolvedValue({ data: { user: null }, error: null });
    await expect(requireAdmin(req("Bearer t"))).resolves.toBeNull();
  });

  it("returns null when getUser errors", async () => {
    getUserMock.mockResolvedValue({ data: { user: null }, error: { message: "invalid token" } });
    await expect(requireAdmin(req("Bearer t"))).resolves.toBeNull();
  });

  // The core of the gate this migration protects: is_admin === false (or
  // missing) must never resolve to an admin id, regardless of who's asking.
  it("returns null for an authenticated user whose profile is not admin", async () => {
    getUserMock.mockResolvedValue({ data: { user: { id: "user-1" } }, error: null });
    profileResult = { data: { is_admin: false } };
    await expect(requireAdmin(req(`Bearer ${AAL2}`))).resolves.toBeNull();
  });

  it("returns null when the profile row is missing entirely", async () => {
    getUserMock.mockResolvedValue({ data: { user: { id: "user-1" } }, error: null });
    profileResult = { data: null };
    await expect(requireAdmin(req(`Bearer ${AAL2}`))).resolves.toBeNull();
  });

  it("returns the user id for a real admin with a two-factor session", async () => {
    getUserMock.mockResolvedValue({ data: { user: { id: "admin-1" } }, error: null });
    profileResult = { data: { is_admin: true } };
    await expect(requireAdmin(req(`Bearer ${AAL2}`))).resolves.toBe("admin-1");
  });

  // Audit gap G-02: a password or magic link alone must not reach admin.
  it("returns null for a real admin whose session is one-factor (aal1)", async () => {
    getUserMock.mockResolvedValue({ data: { user: { id: "admin-1" } }, error: null });
    profileResult = { data: { is_admin: true } };
    await expect(requireAdmin(req(`Bearer ${AAL1}`))).resolves.toBeNull();
  });

  it("returns null for a real admin whose token carries no aal claim", async () => {
    getUserMock.mockResolvedValue({ data: { user: { id: "admin-1" } }, error: null });
    profileResult = { data: { is_admin: true } };
    await expect(requireAdmin(req("Bearer t"))).resolves.toBeNull();
    await expect(requireAdmin(req(`Bearer ${jwt({ sub: "admin-1" })}`))).resolves.toBeNull();
  });

  // A missing SUPABASE_URL/SERVICE_ROLE_KEY throws inside supabaseAdmin's
  // lazy getter (per this function's own comment) — must degrade to "not an
  // admin" rather than an unhandled 500 in every admin route.
  it("returns null (not throwing) when the underlying call throws", async () => {
    getUserMock.mockRejectedValue(new Error("SUPABASE_SERVICE_ROLE_KEY is not set"));
    await expect(requireAdmin(req("Bearer t"))).resolves.toBeNull();
  });
});

describe("tokenAssuranceLevel", () => {
  it("reads the aal claim", () => {
    expect(tokenAssuranceLevel(AAL1)).toBe("aal1");
    expect(tokenAssuranceLevel(AAL2)).toBe("aal2");
  });

  it("is null for a token without a payload, unreadable JSON or no aal string", () => {
    expect(tokenAssuranceLevel("t")).toBeNull();
    expect(tokenAssuranceLevel("a.%%%.c")).toBeNull();
    expect(tokenAssuranceLevel(jwt({ aal: 2 }))).toBeNull();
  });
});

describe("hasTwoFactorSession", () => {
  it("is true only for a session whose token is aal2", () => {
    expect(hasTwoFactorSession(req(`Bearer ${AAL2}`), "session")).toBe(true);
    expect(hasTwoFactorSession(req(`Bearer ${AAL1}`), "session")).toBe(false);
    expect(hasTwoFactorSession(req(), "session")).toBe(false);
  });

  it("is false for an API key, whatever the header holds", () => {
    expect(hasTwoFactorSession(req(`Bearer ${AAL2}`), "key")).toBe(false);
  });
});
