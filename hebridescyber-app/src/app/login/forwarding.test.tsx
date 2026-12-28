// Opening a sign-in page with a saved sign-in, and what happens after signing in.
// The saved one may have been ended from another device. Forwarding on it alone
// bounced off the server, and the router then reused that bounce after a real
// sign-in, leaving the person on the form with no message.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";

const { getUser, getSession, signInWithPassword, replace } = vi.hoisted(() => ({
  getUser: vi.fn(),
  getSession: vi.fn(),
  signInWithPassword: vi.fn(),
  replace: vi.fn(),
}));

vi.mock("@/lib/auth", () => ({ getUser, getSession, signInWithPassword, signInWithMagicLink: vi.fn() }));
vi.mock("next/navigation", () => {
  const router = { replace, push: vi.fn() };
  const params = new URLSearchParams("redirect=/dashboard/scans");
  return { useSearchParams: () => params, useRouter: () => router };
});
vi.mock("@/components/GoogleSignInButton", () => ({ default: () => null }));

import LoginPage from "./page";
import SignupPage from "../signup/page";

const originalLocation = window.location;
const assign = vi.fn();

beforeEach(() => {
  vi.clearAllMocks();
  // The browser still holds the sign-in in every case here.
  getSession.mockResolvedValue({ access_token: "saved" });
  Object.defineProperty(window, "location", { configurable: true, value: { ...originalLocation, assign } });
});

afterEach(() => {
  Object.defineProperty(window, "location", { configurable: true, value: originalLocation });
});

describe.each([
  ["sign-in", LoginPage],
  ["create-account", SignupPage],
])("the %s page with a saved sign-in", (_name, Page) => {
  it("stays put when the server says it has ended", async () => {
    getUser.mockResolvedValue(null);
    render(<Page />);
    await act(async () => {});
    expect(replace).not.toHaveBeenCalled();
  });

  it("forwards when the server says it is still good", async () => {
    getUser.mockResolvedValue({ id: "user-1" });
    render(<Page />);
    await waitFor(() => expect(replace).toHaveBeenCalledWith("/dashboard/scans"));
  });
});

describe("signing in with a password", () => {
  async function submit() {
    getUser.mockResolvedValue(null);
    render(<LoginPage />);
    fireEvent.click(await screen.findByRole("button", { name: /Have a password/ }));
    fireEvent.change(screen.getByLabelText("Email address"), { target: { value: "a@example.com" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "example-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  }

  it("loads the next page afresh, so an earlier redirect can't be reused", async () => {
    signInWithPassword.mockResolvedValue({ error: null });
    await submit();
    await waitFor(() => expect(assign).toHaveBeenCalledWith("/dashboard/scans"));
  });

  it("stays on the form and says why when it's refused", async () => {
    signInWithPassword.mockResolvedValue({ error: { message: "Invalid login credentials" } });
    await submit();
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid login credentials");
    expect(assign).not.toHaveBeenCalled();
  });
});
