// Lookout's plan cards: the period toggle picks the price, the button sends
// that plan and period to checkout, and a closed checkout offers a contact link.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

const { getSessionMock, pushMock } = vi.hoisted(() => ({ getSessionMock: vi.fn(), pushMock: vi.fn() }));

vi.mock("@/lib/auth", () => ({ getSession: getSessionMock }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: pushMock }) }));

import LookoutCheckout from "./LookoutCheckout";

const ALL = ["monthly", "quarterly", "annual"];
/** Which plans can be bought, then what checkout answers. */
function server(plans: Record<string, string[]> | null, checkout?: Response) {
  const mock = vi.fn(async (url: string) => {
    if (url !== "/api/stripe/open-plans") return checkout ?? new Response("{}", { status: 500 });
    return plans ? Response.json({ plans }) : new Response("", { status: 500 });
  });
  vi.stubGlobal("fetch", mock);
  return mock;
}

describe("LookoutCheckout", () => {
  beforeEach(() => {
    pushMock.mockReset();
    server({ lookout_essentials: ALL, lookout_assured: ALL });
    getSessionMock.mockReset().mockResolvedValue({ access_token: "t" });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("shows the owner's prices for each billing period", () => {
    render(<LookoutCheckout />);
    expect(screen.getByText("£149 / month")).toBeInTheDocument();
    expect(screen.getByText("£299 / month")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Quarterly" }));
    expect(screen.getByText("£399 / quarter")).toBeInTheDocument();
    expect(screen.getByText("£799 / quarter")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Annual" }));
    expect(screen.getByText("£1,490 / year")).toBeInTheDocument();
    expect(screen.getByText("£2,990 / year")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Annual" })).toHaveAttribute("aria-pressed", "true");
  });

  it("says how many sites each plan covers", () => {
    render(<LookoutCheckout />);
    expect(screen.getByText("Up to 3 monitored sites")).toBeInTheDocument();
    expect(screen.getByText("Up to 10 monitored sites")).toBeInTheDocument();
  });

  it("sends the chosen plan and period to checkout, and offers a contact link while sign-up is closed", async () => {
    const fetchMock = server(
      { lookout_essentials: ALL, lookout_assured: ALL },
      new Response(JSON.stringify({ error: "Online sign-up for this plan isn't open yet.", code: "checkout_unavailable" }), { status: 503 }),
    );
    render(<LookoutCheckout />);

    fireEvent.click(screen.getByRole("button", { name: "Annual" }));
    fireEvent.click(await screen.findByRole("button", { name: "Start Lookout Assured" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("isn't open yet");
    expect(screen.getByRole("link", { name: "Contact us" })).toHaveAttribute("href", "/contact");
    const [url, init] = fetchMock.mock.calls[1] as unknown as [string, RequestInit];
    expect(url).toBe("/api/stripe/create-checkout-session");
    expect(JSON.parse(String(init.body))).toEqual({ plan: "lookout_assured", period: "annual" });
  });

  it("takes a signed-out visitor through sign-up and back to these plans", async () => {
    getSessionMock.mockResolvedValue(null);
    render(<LookoutCheckout />);
    fireEvent.click(await screen.findByRole("button", { name: "Start Lookout Essentials" }));
    await waitFor(() => expect(pushMock).toHaveBeenCalledWith("/signup?redirect=%2Fpricing%23lookout"));
  });

  it("offers a call instead of a button that can't work, period by period", async () => {
    server({ lookout_essentials: ["monthly"], lookout_assured: [] });
    render(<LookoutCheckout />);
    expect(await screen.findByRole("button", { name: "Start Lookout Essentials" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Start Lookout Assured" })).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Book a call about Lookout Assured" })).toHaveAttribute("href", "/contact");
    fireEvent.click(screen.getByRole("button", { name: "Annual" }));
    expect(screen.queryByRole("button", { name: /^Start Lookout/ })).not.toBeInTheDocument();
    expect(screen.getAllByRole("link", { name: /^Book a call about/ })).toHaveLength(2);
  });

  it("offers a call when it can't tell what is open", async () => {
    const fetchMock = server(null);
    render(<LookoutCheckout />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(screen.getAllByRole("link", { name: /^Book a call about/ })).toHaveLength(2);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("keeps an Enquire link for invoiced or custom scopes", () => {
    render(<LookoutCheckout />);
    expect(screen.getByRole("link", { name: "Enquire" })).toHaveAttribute("href", "/contact");
  });
});
