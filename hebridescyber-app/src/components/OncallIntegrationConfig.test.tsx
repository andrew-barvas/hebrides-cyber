import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const answer = vi.hoisted(() => ({ value: { data: null as unknown, error: null as { message: string } | null } }));
vi.mock("@/lib/auth", () => ({ getSession: async () => ({ access_token: "t" }) }));
vi.mock("@/lib/supabaseClient", () => ({ supabase: { from: () => ({ select: () => ({ in: async () => answer.value }) }) } }));

import OncallIntegrationConfig from "./OncallIntegrationConfig";

const row = (over = {}) => ({ provider: "pagerduty", region: null, created_at: "2026-12-01", last_error: null, failing_since: null, ...over });
const api = vi.fn();
const reply = (status: number, body: object) => ({ ok: status < 400, status, json: async () => body });
const sent = () => api.mock.calls.map(([, init]) => [init.method, JSON.parse(init.body)]);
const press = async (name: string | RegExp) => fireEvent.click(await screen.findByRole("button", { name }));

beforeEach(() => {
  api.mockReset().mockResolvedValue(reply(200, { ok: true, closed: true }));
  vi.stubGlobal("fetch", api);
});

describe("OncallIntegrationConfig", () => {
  it("lists what is connected, and offers what isn't", async () => {
    answer.value = { data: [row({ provider: "opsgenie", region: "eu" })], error: null };
    render(<OncallIntegrationConfig />);
    expect(await screen.findByText(/EU region/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Connect PagerDuty" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Connect Opsgenie" })).toBeNull();
  });

  it("says when the connections couldn't be loaded, and doesn't offer to connect", async () => {
    answer.value = { data: null, error: { message: "timeout" } };
    render(<OncallIntegrationConfig />);
    expect(await screen.findByText(/couldn't load your on-call connections/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Connect/ })).toBeNull();
  });

  it("opens by itself and says why when pages aren't accepted", async () => {
    answer.value = { data: [row({ last_error: "PagerDuty 400", failing_since: "2026-12-31T10:00:00Z" })], error: null };
    const { container } = render(<OncallIntegrationConfig />);
    expect(await screen.findByText(/Last problem: PagerDuty 400\. Failing since 31 Dec/)).toBeInTheDocument();
    expect(container.querySelector("details")!.open).toBe(true);
  });

  it("sends a test and says what happened", async () => {
    answer.value = { data: [row()], error: null };
    render(<OncallIntegrationConfig />);
    await press("Send a test");
    expect(await screen.findByText(/accepted a test page and closed it again/)).toBeInTheDocument();
    expect(sent()).toEqual([["PATCH", { provider: "pagerduty", test: true }]]);
    api.mockResolvedValueOnce(reply(200, { ok: true, closed: false }));
    await press("Send a test");
    expect(await screen.findByText(/Close it there yourself/)).toBeInTheDocument();
    api.mockResolvedValueOnce(reply(400, { error: "PagerDuty didn't accept the test: PagerDuty 400" }));
    await press("Send a test");
    expect(await screen.findByRole("alert")).toHaveTextContent("didn't accept the test");
  });

  it("changes a key without disconnecting first, and keeps the form when it is refused", async () => {
    answer.value = { data: [row()], error: null };
    render(<OncallIntegrationConfig />);
    await press("Change key");
    fireEvent.change(screen.getByLabelText(/PagerDuty integration key/), { target: { value: " new-key " } });
    api.mockResolvedValueOnce(reply(400, { error: "PagerDuty returned 400" }));
    await press("Check and save");
    expect(await screen.findByRole("alert")).toHaveTextContent("PagerDuty returned 400");
    await press("Check and save");
    expect(await screen.findByText(/PagerDuty is connected/)).toBeInTheDocument();
    expect(sent().at(-1)).toEqual(["POST", { provider: "pagerduty", routingKey: "new-key" }]);
    expect(screen.queryByLabelText(/PagerDuty integration key/)).toBeNull();
  });

  it("connects Opsgenie in a region, and asks before disconnecting", async () => {
    answer.value = { data: [row()], error: null };
    render(<OncallIntegrationConfig />);
    await press("Connect Opsgenie");
    fireEvent.change(screen.getByLabelText("Opsgenie API key"), { target: { value: "og" } });
    fireEvent.change(screen.getByLabelText("Region"), { target: { value: "eu" } });
    await press("Check and save");
    await screen.findByText(/Opsgenie is connected/);
    await press("Disconnect");
    expect(api).toHaveBeenCalledTimes(1);
    await press("Yes, disconnect");
    expect(await screen.findByText("PagerDuty is disconnected.")).toBeInTheDocument();
    expect(sent()).toEqual([["POST", { provider: "opsgenie", apiKey: "og", region: "eu" }], ["DELETE", { provider: "pagerduty" }]]);
  });
});
