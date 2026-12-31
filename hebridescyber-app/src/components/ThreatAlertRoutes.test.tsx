import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import ThreatAlertRoutes from "./ThreatAlertRoutes";
import { DEFAULT_ROUTING } from "@/lib/threatWatch/alertRouting";

const fetchMock = vi.fn();
const reply = (status: number, body: unknown) => ({ ok: status < 300, status, json: async () => body, blob: async () => new Blob(["x"]) });

const MEMBER = "11111111-1111-4111-8111-111111111111";
const settings = (plan: Partial<Record<"email" | "chat" | "webhooks" | "siem" | "escalation", boolean>> = {}) => ({
  routing: DEFAULT_ROUTING,
  defaults: DEFAULT_ROUTING,
  extra_recipients: [],
  escalate_first_hours: 24,
  escalate_second_hours: 168,
  email_responsible: false,
  team: [{ user_id: MEMBER, email: "sam@example.com", role: "admin" }],
  plan: { email: true, chat: true, webhooks: true, siem: false, escalation: true, ...plan },
});

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ThreatAlertRoutes", () => {
  it("renders nothing while Threat Watch is off", async () => {
    fetchMock.mockResolvedValue(reply(404, { error: "Not found" }));
    const { container } = render(<ThreatAlertRoutes token="tok" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    await waitFor(() => expect(container.innerHTML).toBe(""));
  });

  it("shows the route table with plan notes, and saves the edited routes", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (init?.method === "PUT") return reply(200, { ...settings(), ...JSON.parse(String(init.body)), routing: JSON.parse(String(init.body)).channels });
      return reply(200, settings());
    });
    render(<ThreatAlertRoutes token="tok" />);
    const siem = await screen.findByLabelText("Exposed, urgent: SIEM");
    expect(siem).toBeDisabled();
    expect(screen.getByText("Agency and up")).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText("Possibly exposed: Slack"));
    fireEvent.click(screen.getByLabelText(/sam@example\.com/));
    fireEvent.click(screen.getByLabelText(/Also email the person responsible/));
    fireEvent.change(screen.getByLabelText(/Escalate if still open and unassigned/), { target: { value: "12" } });
    fireEvent.change(screen.getByLabelText(/Escalate again/), { target: { value: "96" } });
    fireEvent.click(screen.getByRole("button", { name: "Save alert routes" }));

    expect(await screen.findByText("Saved.")).toBeInTheDocument();
    const put = fetchMock.mock.calls.find(([, init]) => (init as RequestInit | undefined)?.method === "PUT")!;
    const body = JSON.parse(String((put[1] as RequestInit).body));
    expect(body.channels.possibly.slack).toBe(!DEFAULT_ROUTING.possibly.slack);
    expect(body).toMatchObject({ extra_recipients: [MEMBER], escalate_first_hours: 12, escalate_second_hours: 96, email_responsible: true });
  });

  it("hides team recipients and escalation on Basic", async () => {
    fetchMock.mockResolvedValue(reply(200, settings({ chat: false, webhooks: false, escalation: false })));
    render(<ThreatAlertRoutes token="tok" />);
    expect(await screen.findByLabelText("Possibly exposed: Email")).toBeEnabled();
    expect(screen.getByLabelText("Possibly exposed: Slack")).toBeDisabled();
    expect(screen.queryByText("Also email these team members")).toBeNull();
    expect(screen.queryByLabelText(/Escalate if still open/)).toBeNull();
  });

  it("shows a load or save error", async () => {
    fetchMock.mockResolvedValueOnce(reply(500, { error: "Could not load." }));
    const { unmount } = render(<ThreatAlertRoutes token="tok" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load.");
    unmount();

    fetchMock.mockReset();
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) =>
      init?.method === "PUT" ? reply(400, { error: "The second escalation must come after the first." }) : reply(200, settings()),
    );
    render(<ThreatAlertRoutes token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Save alert routes" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The second escalation must come after the first.");
  });

  it("downloads the audit export, and reports a refused one", async () => {
    const createObjectURL = vi.fn(() => "blob:x");
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    let exportStatus = 200;
    fetchMock.mockImplementation(async (url: string) =>
      url.startsWith("/api/account/audit-export") ? reply(exportStatus, { error: "Too many exports. Try again later." }) : reply(200, settings()),
    );
    render(<ThreatAlertRoutes token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "CSV" }));
    await waitFor(() => expect(click).toHaveBeenCalled());
    expect(fetchMock).toHaveBeenCalledWith("/api/account/audit-export?prefix=threat&format=csv", expect.any(Object));
    expect(revokeObjectURL).toHaveBeenCalledWith("blob:x");

    exportStatus = 429;
    fireEvent.click(screen.getByRole("button", { name: "JSON" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Too many exports");
    click.mockRestore();
  });
});
