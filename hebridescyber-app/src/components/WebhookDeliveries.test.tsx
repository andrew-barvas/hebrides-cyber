import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import WebhookDeliveries from "./WebhookDeliveries";

const fetchMock = vi.fn();
const reply = (status: number, body: unknown) => ({ ok: status < 300, status, json: async () => body });

const delivery = (id: string, over: Record<string, unknown> = {}) => ({
  id,
  event_id: "evt_0123456789ab",
  event_type: "threat.exposure.opened",
  status: "succeeded",
  attempt: 1,
  next_attempt_at: "2026-12-15T10:00:00Z",
  response_code: 200,
  error: null,
  created_at: "2026-12-15T09:00:00Z",
  delivered_at: "2026-12-15T09:00:01Z",
  ...over,
});

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("WebhookDeliveries", () => {
  it("lists deliveries with their status, and filters to failed ones", async () => {
    fetchMock.mockImplementation(async (url: string) =>
      url.includes("status=dead")
        ? reply(200, { deliveries: [delivery("d-dead", { status: "dead", attempt: 6, response_code: 500, error: "HTTP 500" })] })
        : reply(200, {
            deliveries: [
              delivery("d-ok"),
              delivery("d-wait", { status: "pending", attempt: 2, response_code: null, error: "timed out" }),
            ],
          }),
    );
    render(<WebhookDeliveries token="tok" webhookId="wh-1" />);
    expect(await screen.findByText(/Delivered · HTTP 200 · 1 attempt$/)).toBeInTheDocument();
    expect(screen.getByText(/Waiting to retry · timed out · 2 attempts · next/)).toBeInTheDocument();
    expect(screen.getByText("hc-delivery-id d-ok")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Redeliver" })).toHaveLength(1);

    fireEvent.click(screen.getByLabelText("Failed only"));
    expect(await screen.findByText(/Failed, gave up · HTTP 500 · HTTP 500 · 6 attempts/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/webhooks/deliveries?webhook_id=wh-1&status=dead", expect.any(Object));
  });

  it("says when there are none", async () => {
    fetchMock.mockResolvedValue(reply(200, { deliveries: [] }));
    render(<WebhookDeliveries token="tok" webhookId="wh-1" />);
    expect(await screen.findByText("No deliveries.")).toBeInTheDocument();
  });

  it("redelivers one and reloads, and shows a refusal", async () => {
    let posts = 0;
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) => {
      if (init?.method === "POST") {
        posts++;
        return posts === 1 ? reply(202, { ok: true }) : reply(429, { error: "Too many redeliveries. Try again later." });
      }
      return reply(200, { deliveries: [delivery("d-dead", { status: "dead", attempt: 6 })] });
    });
    render(<WebhookDeliveries token="tok" webhookId="wh-1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Redeliver" }));
    await waitFor(() => expect(fetchMock.mock.calls.filter(([u, i]) => u.startsWith("/api/webhooks/deliveries?") && !i?.method)).toHaveLength(2));
    const post = fetchMock.mock.calls.find(([, i]) => (i as RequestInit | undefined)?.method === "POST")!;
    expect(JSON.parse(String((post[1] as RequestInit).body))).toEqual({ id: "d-dead" });

    fireEvent.click(await screen.findByRole("button", { name: "Redeliver" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Too many redeliveries");
  });

  it("shows a load error", async () => {
    fetchMock.mockResolvedValue(reply(500, { error: "Could not load deliveries." }));
    render(<WebhookDeliveries token="tok" webhookId="wh-1" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load deliveries.");
  });
});
