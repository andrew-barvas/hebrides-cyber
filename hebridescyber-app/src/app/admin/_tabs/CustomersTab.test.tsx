import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import CustomersTab from "./CustomersTab";

const CUSTOMER = { id: "u1", email: "ann@example.test", company_name: null, is_admin: false, plan: "pro", subscription_status: "active", plan_source: "admin", grant_reason: "beta", scan_count: 0, created_at: "2026-12-01T00:00:00Z" };
const detail = (plan_ends_on: string | null) => ({
  user: CUSTOMER,
  subscription: { plan: "pro", status: "active", source: "admin", grant_reason: "beta", plan_ends_on, stripe_customer_id: null, updated_at: null },
  scans: [],
  scanCount: 0,
  monthly: null,
  usage: { monitoredTargets: { count: 0, cap: 5 }, teamMembers: null, freeScans: null },
});

/** Opens Ann's page; answers what was sent to the plan route. */
async function open(plan_ends_on: string | null) {
  const sent: Record<string, unknown>[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/admin/subscription") {
        sent.push(JSON.parse(String(init?.body)));
        return Response.json({ ok: true });
      }
      return Response.json(url.startsWith("/api/admin/customers/") ? detail(plan_ends_on) : { customers: [CUSTOMER], total: 1 });
    }),
  );
  render(<CustomersTab token="t" />);
  fireEvent.click(await screen.findByRole("button", { name: /view/i }));
  await screen.findByText("Apply override");
  return sent;
}
const apply = () => {
  fireEvent.change(screen.getByPlaceholderText(/Reason/), { target: { value: "beta place" } });
  fireEvent.click(screen.getByText("Apply override"));
};

describe("CustomersTab: a given plan's last day", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("says so when a customer's usage couldn't be read", async () => {
    await open(null);
    expect(screen.getByText("Couldn't load this customer's usage.")).toBeInTheDocument();
  });

  it("sends the day chosen", async () => {
    const sent = await open(null);
    fireEvent.change(screen.getByLabelText("Last day (optional)"), { target: { value: "2027-02-20" } });
    apply();
    await waitFor(() => expect(sent).toEqual([{ ownerId: "u1", plan: "pro", status: "active", reason: "beta place", endsOn: "2027-02-20" }]));
  });

  it("shows the day on file and keeps it when something else changes", async () => {
    const sent = await open("2027-02-20");
    expect(screen.getByText("Last day: 20 February 2027")).toBeInTheDocument();
    expect(screen.getByLabelText("Last day (optional)")).toHaveValue("2027-02-20");
    apply();
    await waitFor(() => expect(sent[0]).toMatchObject({ endsOn: "2027-02-20" }));
  });

  it("offers no last day for a plan being switched off", async () => {
    const sent = await open("2027-02-20");
    fireEvent.change(screen.getByDisplayValue("active"), { target: { value: "cancelled" } });
    expect(screen.queryByLabelText("Last day (optional)")).not.toBeInTheDocument();
    apply();
    await waitFor(() => expect(sent[0]).toMatchObject({ status: "cancelled", endsOn: null }));
  });
});
