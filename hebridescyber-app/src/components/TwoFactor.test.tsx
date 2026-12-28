// @vitest-environment jsdom
// Turning two-factor sign-in on or off tells the activity log, and only once
// Supabase has accepted the change.
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const auth = vi.hoisted(() => ({ getSession: vi.fn(), listMfaFactors: vi.fn(), enrollMfaTotp: vi.fn(), challengeMfaFactor: vi.fn(), verifyMfaFactor: vi.fn(), unenrollMfaFactor: vi.fn() }));
vi.mock("@/lib/auth", () => auth);
import TwoFactor from "./TwoFactor";

const fetchMock = vi.fn();
beforeEach(() => {
  vi.resetAllMocks();
  vi.stubGlobal("fetch", fetchMock);
  fetchMock.mockResolvedValue(new Response("{}"));
  auth.getSession.mockResolvedValue({ access_token: "tok" });
  auth.listMfaFactors.mockResolvedValue({ totp: [{ id: "f1", status: "verified" }] });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const sent = () => fetchMock.mock.calls.map((c) => [c[0], JSON.parse((c[1] as { body: string }).body)]);

describe("TwoFactor", () => {
  it("records a removal", async () => {
    auth.unenrollMfaFactor.mockResolvedValue({ error: null });
    render(<TwoFactor />);
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    await waitFor(() => expect(sent()).toEqual([["/api/account/two-factor", { change: "removed", factorId: "f1" }]]));
  });

  it("says when the authenticator couldn't be removed, and records nothing", async () => {
    auth.unenrollMfaFactor.mockResolvedValue({ error: { message: "Sign in with your code first" } });
    render(<TwoFactor />);
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    expect(await screen.findByText("Sign in with your code first")).toBeTruthy();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("records turning it on, and a failed record doesn't get in the way", async () => {
    auth.listMfaFactors.mockResolvedValue({ totp: [] });
    auth.enrollMfaTotp.mockResolvedValue({ data: { id: "f2", totp: { qr_code: "data:image/svg+xml,x", secret: "s" } }, error: null });
    auth.challengeMfaFactor.mockResolvedValue({ data: { id: "c" }, error: null });
    auth.verifyMfaFactor.mockResolvedValue({ error: null });
    fetchMock.mockRejectedValue(new Error("offline"));
    render(<TwoFactor />);
    fireEvent.click(screen.getByRole("button", { name: "Enable two-factor authentication" }));
    fireEvent.change(await screen.findByPlaceholderText("6-digit code"), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));
    expect(await screen.findByText("Two-factor authentication enabled.")).toBeTruthy();
    expect(sent()).toEqual([["/api/account/two-factor", { change: "enabled", factorId: "f2" }]]);
  });
});
