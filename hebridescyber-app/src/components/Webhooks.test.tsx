import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import Webhooks from "./Webhooks";

const fetchMock = vi.fn();
const reply = (status: number, body: unknown) => ({ ok: status < 300, status, json: async () => body });

const hook = (id: string, over: Record<string, unknown> = {}) => ({
  id,
  name: null,
  url: `https://hooks.example.test/${id}`,
  events: ["scan.completed"],
  failure_count: 0,
  last_success_at: null,
  last_failure_at: null,
  disabled_at: null,
  created_at: "2026-12-01T00:00:00Z",
  ...over,
});

type Handler = (url: string, init?: RequestInit) => ReturnType<typeof reply>;
function serve(hooks: unknown[], on: Partial<Record<"POST" | "PATCH" | "DELETE", Handler>> = {}) {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    const method = (init?.method ?? "GET") as "GET" | "POST" | "PATCH" | "DELETE";
    if (/^\/api\/webhooks(\?|\/test|\/secret|$)/.test(url) && method !== "GET") return on[method]?.(url, init) ?? reply(200, { ok: true });
    if (url.startsWith("/api/webhooks/deliveries")) return reply(200, { deliveries: [] });
    return reply(200, { webhooks: hooks });
  });
}

const bodyOf = (method: string) => {
  const call = fetchMock.mock.calls.find(([, init]) => (init as RequestInit | undefined)?.method === method)!;
  return JSON.parse(String((call[1] as RequestInit).body));
};

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("replacing a signing secret", () => {
  const posted = (path: string) => fetchMock.mock.calls.filter(([url]) => url === path).map(([, init]) => JSON.parse(String(init.body)));

  it("makes a new one, shows it once and says it isn't in use yet", async () => {
    serve([hook("a")], { POST: () => reply(201, { secret: "whsec_new" }) });
    render(<Webhooks token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "New secret" }));
    expect(await screen.findByText("whsec_new")).toBeInTheDocument();
    expect(posted("/api/webhooks/secret")).toEqual([{ id: "a", step: "prepare" }]);
  });

  it("tests, switches or cancels a waiting one", async () => {
    serve([hook("a", { next_secret_at: "2026-12-30T00:00:00Z" })]);
    render(<Webhooks token="tok" />);
    expect(await screen.findByText(/new secret was made on 30\/12\/2026 and isn't in use yet/i)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New secret" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Send test with the new secret" }));
    expect(await screen.findByText(/Test sent, signed with the new secret/)).toBeInTheDocument();
    expect(posted("/api/webhooks/test")).toEqual([{ id: "a", new_secret: true }]);
    fireEvent.click(screen.getByRole("button", { name: "Switch to the new secret" }));
    expect(await screen.findByText("Switched. Everything from now on is signed with the new secret.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel the new secret" }));
    await waitFor(() => expect(posted("/api/webhooks/secret").map((b) => b.step)).toEqual(["switch", "cancel"]));
  });

  it("isn't offered for a chat channel, whose messages aren't signed", async () => {
    serve([hook("a", { kind: "slack" })]);
    render(<Webhooks token="tok" />);
    await screen.findByText("Slack channel");
    expect(screen.queryByRole("button", { name: "New secret" })).toBeNull();
  });
});

describe("Webhooks", () => {
  it("says when there are none", async () => {
    serve([]);
    render(<Webhooks token="tok" />);
    expect(await screen.findByText("No webhooks configured.")).toBeInTheDocument();
  });

  it("shows each webhook's state", async () => {
    serve([
      hook("a", { name: "SOC", last_success_at: "2026-12-10T00:00:00Z" }),
      hook("b", { disabled_at: "2026-12-11T00:00:00Z", failure_count: 20 }),
      hook("c", { last_failure_at: "2026-12-12T00:00:00Z" }),
      hook("d"),
    ]);
    render(<Webhooks token="tok" />);
    expect(await screen.findByText(/SOC — https:\/\/hooks\.example\.test\/a/)).toBeInTheDocument();
    expect(screen.getByText(/last delivered/)).toBeInTheDocument();
    expect(screen.getByText("disabled after 20 failed deliveries")).toBeInTheDocument();
    expect(screen.getByText(/last delivery failed/)).toBeInTheDocument();
    expect(screen.getByText("not yet triggered")).toBeInTheDocument();
  });

  it("creates a webhook with the chosen events and shows its secret once", async () => {
    const writeText = vi.fn(async () => {});
    Object.assign(navigator, { clipboard: { writeText } });
    serve([], { POST: () => reply(201, { id: "new", secret: "whsec_fresh" }) });
    render(<Webhooks token="tok" />);
    await screen.findByText("No webhooks configured.");

    fireEvent.change(screen.getByPlaceholderText(/your-server/), { target: { value: "https://hooks.example.test/new" } });
    fireEvent.change(screen.getByPlaceholderText("Label (optional)"), { target: { value: "SOC" } });
    const form = screen.getByRole("group", { name: "Events to send" });
    fireEvent.click(within(form).getByLabelText("Threat Watch: newly exposed"));
    fireEvent.click(within(form).getByLabelText("Scan completed"));
    fireEvent.click(screen.getByRole("button", { name: "Add webhook" }));

    expect(await screen.findByText("whsec_fresh")).toBeInTheDocument();
    expect(bodyOf("POST")).toEqual({ url: "https://hooks.example.test/new", name: "SOC", events: ["threat.exposure.opened"] });

    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("whsec_fresh"));
    expect(await screen.findByRole("button", { name: "Copied" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /dismiss/ }));
    expect(screen.queryByText("whsec_fresh")).toBeNull();
  });

  it("shows a refused create", async () => {
    serve([], { POST: () => reply(403, { error: "Threat Watch webhook events are on the Pro plan and above." }) });
    render(<Webhooks token="tok" />);
    await screen.findByText("No webhooks configured.");
    fireEvent.change(screen.getByPlaceholderText(/your-server/), { target: { value: "https://hooks.example.test/new" } });
    fireEvent.click(screen.getByRole("button", { name: "Add webhook" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Pro plan and above");
  });

  it("changes a webhook's events, but never to none", async () => {
    serve([hook("a")], { PATCH: () => reply(200, { id: "a", events: ["scan.completed", "threat.exposure.changed"] }) });
    render(<Webhooks token="tok" />);
    await screen.findByText(/hooks\.example\.test\/a/);
    const item = screen.getByText(/hooks\.example\.test\/a/).closest("li")!;
    expect(within(item).getByLabelText("Scan completed")).toBeDisabled();
    fireEvent.click(within(item).getByLabelText("Threat Watch: exposure changed"));
    await waitFor(() => expect(bodyOf("PATCH")).toEqual({ id: "a", events: ["scan.completed", "threat.exposure.changed"] }));
  });

  it("shows a refused event change", async () => {
    serve([hook("a", { events: ["scan.completed", "threat.exposure.opened"] })], { PATCH: () => reply(403, { error: "Not on your plan." }) });
    render(<Webhooks token="tok" />);
    await screen.findByText(/hooks\.example\.test\/a/);
    const item = screen.getByText(/hooks\.example\.test\/a/).closest("li")!;
    fireEvent.click(within(item).getByLabelText("Threat Watch: newly exposed"));
    expect(await screen.findByRole("alert")).toHaveTextContent("Not on your plan.");
    expect(bodyOf("PATCH")).toEqual({ id: "a", events: ["scan.completed"] });
  });

  it("opens the deliveries and removes a webhook", async () => {
    serve([hook("a")], { DELETE: () => reply(500, { error: "Could not remove webhook" }) });
    render(<Webhooks token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Deliveries" }));
    expect(await screen.findByText("No deliveries.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Hide deliveries" }));
    expect(screen.queryByText("No deliveries.")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(fetchMock.mock.calls.some(([, init]) => (init as RequestInit | undefined)?.method === "DELETE")).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Keep it" }));
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, remove" }));
    const item = screen.getByText(/hooks\.example\.test\/a/).closest("li")!;
    expect(await within(item).findByRole("alert")).toHaveTextContent("Could not remove webhook");
    expect(fetchMock.mock.calls.find(([, init]) => (init as RequestInit | undefined)?.method === "DELETE")![0]).toBe("/api/webhooks?id=a");
  });

  it("takes a removed channel off the list and says so", async () => {
    let gone = false;
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) => {
      if (init?.method === "DELETE") gone = true;
      return reply(200, gone ? { ok: true, webhooks: [] } : { webhooks: [hook("a", { name: "General Team", kind: "teams" })] });
    });
    render(<Webhooks token="tok" />);
    expect(await screen.findByText("Microsoft Teams channel")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, remove" }));
    expect(await screen.findByText("No webhooks configured.")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Removed General Team.");
  });

  it("says why one was switched off, and turns it back on with a test", async () => {
    serve([hook("a", { kind: "teams", disabled_at: "2026-12-11T00:00:00Z", failure_count: 20, last_error: "HTTP 400" })], { POST: () => reply(200, { ok: true, turned_on: true }) });
    render(<Webhooks token="tok" />);
    expect(await screen.findByText(/HTTP 400/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Test and turn back on" }));
    expect(await screen.findByText(/back on/i, { selector: "[role=status]" })).toHaveTextContent("Check that the message appears in the channel");
    expect(bodyOf("POST")).toEqual({ id: "a" });
  });

  it("shows a failed test beside its webhook", async () => {
    serve([hook("a")], { POST: () => reply(502, { error: "The test wasn't accepted (HTTP 400)." }) });
    render(<Webhooks token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Send test" }));
    const item = screen.getByText(/hooks\.example\.test\/a/).closest("li")!;
    expect(await within(item).findByRole("alert")).toHaveTextContent("HTTP 400");
  });

  it("shows a load error", async () => {
    fetchMock.mockResolvedValue(reply(500, { error: "Could not load webhooks." }));
    render(<Webhooks token="tok" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load webhooks.");
  });
});

describe("the penetration test events", () => {
  const list = (body: object) => fetchMock.mockImplementation(async () => reply(200, body));

  it("aren't offered, or named, to an account without an engagement", async () => {
    list({ webhooks: [hook("a")] });
    const { container } = render(<Webhooks token="tok" />);
    await screen.findByText(/hooks\.example\.test\/a/);
    expect(container.textContent).not.toMatch(/penetration/i);
  });

  it("are offered unticked to one that has one", async () => {
    list({ webhooks: [], engagement_options: true });
    render(<Webhooks token="tok" />);
    const boxes = await screen.findAllByRole("checkbox", { name: /^Penetration test: / });
    expect(boxes).toHaveLength(3);
    for (const box of boxes) expect(box).not.toBeChecked();
  });

  it("can be taken off a webhook that has one, whatever the account has now", async () => {
    list({ webhooks: [hook("a", { events: ["scan.completed", "engagement.report_published"] })] });
    render(<Webhooks token="tok" />);
    expect(await screen.findByRole("checkbox", { name: /report published/ })).toBeChecked();
  });
});
