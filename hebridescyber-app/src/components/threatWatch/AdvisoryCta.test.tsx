import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import AdvisoryCta from "./AdvisoryCta";

const auth = vi.hoisted(() => ({ session: null as unknown }));
vi.mock("@/lib/auth", () => ({ getSession: () => Promise.resolve(auth.session) }));

beforeEach(() => {
  auth.session = null;
});

describe("AdvisoryCta", () => {
  it("signed out, checkable: says what Threat Watch checks, with both buttons and the free-check caveat", async () => {
    render(<AdvisoryCta slug="nemesiis" checks={["web_host", "device"]} retired={false} />);
    expect(screen.getByRole("heading", { name: "Is your business affected?" })).toBeInTheDocument();
    expect(screen.getByText("Threat Watch checks your own verified websites and devices every day and alerts you if you're exposed.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Start monitoring" })).toHaveAttribute("href", "/signup");
    expect(screen.getByRole("link", { name: "Free website health check" })).toHaveAttribute("href", "/check");
    expect(screen.getByText("A general check of encryption and settings. It does not test for this vulnerability.")).toBeInTheDocument();
  });

  it("signed out, nothing checkable: says so, with sign-up and no free check", () => {
    render(<AdvisoryCta slug="x-threat" checks={[]} retired={false} />);
    expect(screen.getByText("We can't check for this one automatically yet. Follow the fix steps above, and sign up to be alerted about threats we can check.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Start monitoring" })).toHaveAttribute("href", "/signup");
    expect(screen.queryByRole("link", { name: "Free website health check" })).toBeNull();
  });

  it("signed in on a published advisory: links straight to the customer's own result", async () => {
    auth.session = { user: { id: "u1" } };
    render(<AdvisoryCta slug="nemesiis" checks={["web_host"]} retired={false} />);
    await waitFor(() => expect(screen.getByRole("link", { name: "See whether you're affected" })).toHaveAttribute("href", "/dashboard/threats/nemesiis"));
    expect(screen.queryByRole("link", { name: "Start monitoring" })).toBeNull();
  });

  it("signed out on a retired advisory: offers sign-up without claiming we still check for it", () => {
    const { container } = render(<AdvisoryCta slug="old" checks={["web_host"]} retired />);
    expect(screen.getByRole("heading", { name: "Stay ahead of new threats" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Start monitoring" })).toHaveAttribute("href", "/signup");
    expect(container).toHaveTextContent("We no longer check for this one.");
    expect(container).not.toHaveTextContent("Is your business affected?");
    expect(screen.queryByRole("link", { name: "Free website health check" })).toBeNull();
  });

  it("signed in on a retired advisory: shows nothing", async () => {
    auth.session = { user: { id: "u1" } };
    const { container } = render(<AdvisoryCta slug="old" checks={["web_host"]} retired />);
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });
});
