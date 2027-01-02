import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import SiemConnections from "./SiemConnections";

const base = { id: "c1", name: "SOC", endpoint: "https://siem.example.com/in", format: "cef", event_types: ["scan.completed"], enabled: true, last_sent: null, last_error: null, failing_since: null, activity_from: null };
let list: Array<Record<string, unknown>>;
let sent: Array<{ method: string; body: Record<string, unknown> }>;
let answer: { status: number; json: object } | null;

beforeEach(() => {
  list = [];
  sent = [];
  answer = null;
  vi.stubGlobal("fetch", vi.fn(async (_: string, init: RequestInit) => {
    if (init.method !== "GET") sent.push({ method: init.method!, body: JSON.parse(init.body as string) });
    const r = answer && (init.method !== "GET" || answer.status === 503) ? answer : { status: 200, json: { integrations: list } };
    return { ok: r.status < 400, status: r.status, json: async () => r.json };
  }));
});
afterEach(() => vi.unstubAllGlobals());

describe("SiemConnections", () => {
  it("adds one with the activity log off unless it is ticked", async () => {
    render(<SiemConnections token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Add a connection" }));
    expect(screen.getByLabelText(/Your activity log/)).not.toBeChecked();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "SOC" } });
    fireEvent.change(screen.getByLabelText("Address"), { target: { value: "https://siem.example.com/in" } });
    fireEvent.click(screen.getByLabelText(/Threat Watch alerts/));
    fireEvent.click(screen.getByRole("button", { name: "Test and connect" }));
    expect(await screen.findByText("SOC is connected. A test event reached it.")).toBeInTheDocument();
    expect(sent).toEqual([{ method: "POST", body: { type: "webhook", name: "SOC", endpoint: "https://siem.example.com/in", authHeader: null, format: "json", eventTypes: ["scan.completed"], activity: false } }]);
  });

  it("keeps what was typed when the test event didn't arrive", async () => {
    render(<SiemConnections token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Add a connection" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "SOC" } });
    answer = { status: 400, json: { error: "Webhook validation failed: HTTP 401" } };
    fireEvent.submit(screen.getByLabelText("Name").closest("form")!);
    expect(await screen.findByRole("alert")).toHaveTextContent("HTTP 401");
    expect(screen.getByLabelText("Name")).toHaveValue("SOC");
  });

  it("won't connect with nothing to send", async () => {
    render(<SiemConnections token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Add a connection" }));
    fireEvent.click(screen.getByLabelText(/Completed scans/));
    fireEvent.click(screen.getByLabelText(/Threat Watch alerts/));
    expect(screen.getByRole("button", { name: "Test and connect" })).toBeDisabled();
  });

  it("changes the activity log and the events separately, so one can't reset the other", async () => {
    list = [base];
    render(<SiemConnections token="t" />);
    fireEvent.click(await screen.findByLabelText(/Your activity log/));
    await waitFor(() => expect(sent).toEqual([{ method: "PATCH", body: { id: "c1", activity: true } }]));
    await screen.findByText("Saved for SOC.");
    fireEvent.click(screen.getByLabelText(/Completed scans/));
    await waitFor(() => expect(sent[1]).toEqual({ method: "PATCH", body: { id: "c1", eventTypes: [] } }));
  });

  it("shows what is wrong and since when", async () => {
    list = [{ ...base, last_error: "HTTP 503", failing_since: "2026-12-30T10:00:00Z", activity_from: "2026-12-01T00:00:00Z" }];
    render(<SiemConnections token="t" />);
    expect(await screen.findByText(/Last problem: HTTP 503 Failing since 30 Dec 2026/)).toBeInTheDocument();
  });

  it("pauses, and asks before removing", async () => {
    list = [base];
    render(<SiemConnections token="t" />);
    const item = await screen.findByRole("listitem");
    fireEvent.click(within(item).getByRole("button", { name: "Pause" }));
    expect(await screen.findByText("SOC is paused.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(sent).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Yes, remove" }));
    await waitFor(() => expect(sent[1]).toEqual({ method: "DELETE", body: { id: "c1" } }));
  });

  it("isn't shown on a server without it", async () => {
    answer = { status: 503, json: { error: "not yet" } };
    const { container } = render(<SiemConnections token="t" />);
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });
});
