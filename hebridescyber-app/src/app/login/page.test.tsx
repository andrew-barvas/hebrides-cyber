// The demo-accounts hint is for developers and testers: a local dev server or
// the staging site. The live sign-in page showed it to every visitor until
// December 2026.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen } from "@testing-library/react";

const { getSessionMock } = vi.hoisted(() => ({ getSessionMock: vi.fn() }));

vi.mock("@/lib/auth", () => ({
  getSession: getSessionMock,
  signInWithMagicLink: vi.fn(),
  signInWithPassword: vi.fn(),
}));
vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(),
  useRouter: () => ({ replace: vi.fn(), push: vi.fn() }),
}));
vi.mock("@/components/GoogleSignInButton", () => ({ default: () => null }));

import LoginPage from "./page";

async function hintShown(): Promise<boolean> {
  render(<LoginPage />);
  expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
  return screen.queryByText("npm run seed:users") !== null;
}

describe("the demo-accounts hint on the sign-in page", () => {
  beforeEach(() => {
    getSessionMock.mockReset();
    getSessionMock.mockResolvedValue(null);
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("isn't shown on the live site", async () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("NEXT_PUBLIC_SITE_ENV", "");
    expect(await hintShown()).toBe(false);
    expect(screen.queryByText(/Demo accounts/)).toBeNull();
  });

  it("is shown on the staging site", async () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("NEXT_PUBLIC_SITE_ENV", "staging");
    expect(await hintShown()).toBe(true);
    expect(screen.getByText(/SEED_USER_PASSWORD you set/)).toBeInTheDocument();
  });

  it("is shown on a local dev server", async () => {
    vi.stubEnv("NODE_ENV", "development");
    vi.stubEnv("NEXT_PUBLIC_SITE_ENV", "");
    expect(await hintShown()).toBe(true);
  });
});
