import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { TERMS_VERSION } from "@/lib/terms";

const { magicLink } = vi.hoisted(() => ({ magicLink: vi.fn() }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/lib/auth", () => ({ getSession: async () => null, signInWithMagicLink: magicLink, signInWithGoogle: vi.fn() }));

import SignupPage from "./page";

beforeEach(() => {
  magicLink.mockReset().mockResolvedValue({ error: null });
});

describe("sign-up", () => {
  it("needs the terms ticked before it sends the link", async () => {
    render(<SignupPage />);
    const tick = screen.getByRole("checkbox", { name: /I accept the Terms of Service/ });
    expect(tick).toBeRequired();
    expect(tick).not.toBeChecked();
    expect(screen.getByRole("link", { name: "Terms of Service" })).toHaveAttribute("href", "/terms");
    expect(screen.getByRole("link", { name: "Privacy Policy" })).toHaveAttribute("href", "/privacy");
    await userEvent.type(screen.getByLabelText("Email address"), "new@example.test");
    await userEvent.click(screen.getByRole("button", { name: "Create account" }));
    expect(magicLink).not.toHaveBeenCalled();
  });

  it("sends the accepted version with the sign-up", async () => {
    render(<SignupPage />);
    await userEvent.type(screen.getByLabelText("Email address"), "new@example.test");
    await userEvent.type(screen.getByLabelText("Company name"), " Acme ");
    await userEvent.click(screen.getByRole("checkbox", { name: /I accept the Terms of Service/ }));
    await userEvent.click(screen.getByRole("button", { name: "Create account" }));
    await waitFor(() => expect(magicLink).toHaveBeenCalledWith("new@example.test", { terms_version: TERMS_VERSION, company_name: "Acme" }, "/dashboard"));
  });
});
