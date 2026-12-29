import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import DeviceAgentDevices, { STATUS_LABELS } from "./DeviceAgentDevices";
import type { AgentRelease } from "@/lib/deviceAgent/agentRelease";

const fetchMock = vi.fn();
const linuxOnly: AgentRelease = { version: "1.2.3", platforms: ["linux"] };
const res = (body: unknown, ok = true) => ({ ok, status: ok ? 200 : 400, json: async () => body });

const failing = {
  id: "d1",
  name: "Reception PC",
  token_prefix: "hcd_abcdefgh",
  created_at: "2026-11-01T00:00:00Z",
  revoked_at: null,
  last_seen_at: "2026-11-19T09:00:00Z",
  hostname: "RECEPTION-PC",
  os: { family: "windows", name: "Microsoft Windows 11 Pro", version: "10.0.22631.3447" },
  agent_version: "0.1.0",
  status: "fails",
  evaluation: {
    summary: "Misses the 14-day rule: 1 item overdue.",
    overdue: [{ kind: "pending_update", key: "wu:KB1", title: "2026-10 Cumulative Update (KB1)", severity: "critical", since: "2026-10-14", sinceBasis: "vendor_release", dueBy: "2026-10-28", overdue: true, detail: null }],
    dueSoon: [{ kind: "cve", key: "CVE-1:Chrome", title: "CVE-1 in Google Chrome 123", severity: "CVSS 8.8", since: "2026-11-15", sinceBasis: "cve_published", dueBy: "2026-11-29", overdue: false, detail: "Fixed in 124" }],
    gaps: ["CVE and end-of-life matching hasn't run on this report yet."],
  },
  match: { cve_count: 1, os_eol: { cycle: "11-23h2-w", state: "supported", eolDate: null }, coverage: { softwareTotal: 80, softwareChecked: 6 } },
  matched_at: "2026-11-19T10:00:00Z",
};
const revoked = { ...failing, id: "d2", name: "Old laptop", revoked_at: "2026-11-10T00:00:00Z", status: "revoked", evaluation: null, match: null };

function serve(devices: unknown[], extra: (url: string, init?: RequestInit) => unknown = () => undefined) {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    const r = extra(url, init);
    if (r) return r;
    if (url.startsWith("/api/agent/history")) return res({ days: [] });
    return res({ devices, enabled: true });
  });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("DeviceAgentDevices", () => {
  it("shows an empty state that says the agent never scans the network", async () => {
    serve([]);
    render(<DeviceAgentDevices token="tok" />);
    expect(await screen.findByText("No devices yet")).toBeInTheDocument();
    expect(screen.getByText(/never scans your network/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/api/agent/devices", { headers: { Authorization: "Bearer tok" } });
  });

  it("says what to do about a token that expired, was reused or isn't renewing", async () => {
    serve([
      { ...failing, id: "d3", name: "Van laptop", status: "token_expired", token_notice: "expired" },
      { ...failing, id: "d4", name: "Till", token_notice: "reused" },
      { ...failing, id: "d5", name: "Server", token_notice: "not_renewing" },
    ]);
    render(<DeviceAgentDevices token="tok" />);
    expect(await screen.findByText("Token expired")).toBeInTheDocument();
    expect(screen.getByText(/sent no report for 30 days/)).toBeInTheDocument();
    expect(screen.getByText(/already replaced, and we refused it/)).toBeInTheDocument();
    expect(screen.getByText(/isn't renewing its token/)).toBeInTheDocument();
  });

  it("shows a device's protection problems, how to fix them, and what couldn't be checked", async () => {
    const posture = {
      problem_count: 1,
      items: [
        { id: "antivirus", label: "Malware protection", state: "ok", detail: "Microsoft Defender", fix: null },
        { id: "disk_encryption", label: "Disk encryption", state: "unknown", detail: null, fix: null },
        { id: "firewall", label: "Firewall", state: "problem", detail: "Off for public networks", fix: "Turn the firewall on." },
      ],
      administrators: 1,
      started_at: null,
      restart_needed: null,
      disks: [{ name: "C:", total_mb: 487085, used_percent: 77 }],
      open_ports: [{ protocol: "tcp", port: 445, program: "System" }],
    };
    serve([{ ...failing, posture }]);
    render(<DeviceAgentDevices token="tok" />);
    expect(await screen.findByText(/1 protection problem: Firewall/)).toBeInTheDocument();
    expect(screen.getByText("The firewall is off")).toBeInTheDocument(); // the overview
    fireEvent.click(screen.getByRole("button", { name: "Details" }));
    expect(screen.getByText("Turn the firewall on.")).toBeInTheDocument();
    expect(screen.getByText("Couldn't check")).toBeInTheDocument();
    expect(screen.getByText(/1 administrator account · C: 77% full of 476 GB/)).toBeInTheDocument();
    expect(screen.getByText(/445 \(System\)\. A firewall may still refuse them/)).toBeInTheDocument();
    const labels = screen.getAllByText(/^(Firewall|Disk encryption|Malware protection)$/).map((e) => e.textContent);
    expect(labels).toEqual(["Firewall", "Disk encryption", "Malware protection"]);
  });

  it("lists devices with their 14-day status, and details on demand", async () => {
    serve([failing, revoked]);
    render(<DeviceAgentDevices token="tok" />);
    expect(await screen.findByText("Reception PC")).toBeInTheDocument();
    expect(screen.getByText("1 device, 1 missing the 14-day patch rule.")).toBeInTheDocument();
    expect(screen.getByText(STATUS_LABELS.fails.label)).toBeInTheDocument();
    expect(screen.queryByText("Old laptop")).not.toBeInTheDocument();

    // Named once in the overview, and again in the device's own details.
    expect(screen.getAllByText("2026-10 Cumulative Update (KB1)")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Details" }));
    expect(screen.getAllByText("2026-10 Cumulative Update (KB1)")).toHaveLength(2);
    expect(screen.getByText(/released 2026-10-14, due by 2026-10-28/)).toBeInTheDocument();
    expect(screen.getByText(/CVE published 2026-11-15/)).toBeInTheDocument();
    expect(screen.getByText("Fixed in 124")).toBeInTheDocument();
    expect(screen.getByText(/matching hasn't run/)).toBeInTheDocument();
    expect(screen.getByText(/6 of 80 packages and programs could be checked/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Show 1 revoked" }));
    expect(screen.getByText("Old laptop")).toBeInTheDocument();
    expect(screen.getAllByText(STATUS_LABELS.revoked.label)).toHaveLength(1);
  });

  it("adds a device and shows its token once, with install steps", async () => {
    serve([], (url, init) => (init?.method === "POST" ? res({ id: "d9", name: "Laptop", token: "hcd_TOKEN" }) : undefined));
    render(<DeviceAgentDevices token="tok" release={linuxOnly} />);
    await screen.findByText("No devices yet");
    fireEvent.change(screen.getByLabelText("Device name"), { target: { value: "Laptop" } });
    fireEvent.click(screen.getByRole("button", { name: "Add device" }));
    expect(await screen.findByText("Token for Laptop: shown once")).toBeInTheDocument();
    expect(screen.getByText("hcd_TOKEN")).toBeInTheDocument();
    expect(screen.getAllByText("sudo hebrides-agent enrol --token hcd_TOKEN && sudo hebrides-agent report")).toHaveLength(2);
    expect(screen.queryByText(/<device token>/)).not.toBeInTheDocument();
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === "POST")!;
    expect(JSON.parse(post[1].body)).toEqual({ name: "Laptop" });
    fireEvent.click(screen.getByRole("button", { name: "I've copied it" }));
    expect(screen.queryByText("hcd_TOKEN")).not.toBeInTheDocument();
  });

  it("revokes a device and reloads", async () => {
    serve([failing], (url, init) => (init?.method === "DELETE" ? res({ ok: true }) : undefined));
    render(<DeviceAgentDevices token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(true));
    const del = fetchMock.mock.calls.find(([, init]) => init?.method === "DELETE")!;
    expect(JSON.parse(del[1].body)).toEqual({ id: "d1" });
  });

  it("shows server errors from each action", async () => {
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (init?.method === "POST") return res({ error: "Device patch reporting needs a Pro plan or above." }, false);
      if (init?.method === "DELETE") return res({ error: "Device not found" }, false);
      if (url.startsWith("/api/agent/history")) return res({ days: [] });
      return res({ devices: [failing], enabled: true });
    });
    render(<DeviceAgentDevices token="tok" />);
    fireEvent.change(await screen.findByLabelText("Device name"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Add device" }));
    expect(await screen.findByText(/needs a Pro plan/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText("Device not found")).toBeInTheDocument();
  });

  it("says when the server hasn't enabled devices, and when loading fails", async () => {
    fetchMock.mockResolvedValueOnce(res({ devices: [], enabled: false }));
    const { unmount } = render(<DeviceAgentDevices token="tok" />);
    expect(await screen.findByText("Not enabled yet")).toBeInTheDocument();
    unmount();
    fetchMock.mockResolvedValueOnce(res({ error: "Could not load devices" }, false));
    render(<DeviceAgentDevices token="tok" />);
    expect(await screen.findByText("Could not load devices")).toBeInTheDocument();
  });

  it("does nothing without a session token", () => {
    render(<DeviceAgentDevices token={null} />);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Add device" })).toBeDisabled();
  });

  it("offers no download and no commands before a release", async () => {
    serve([], (url, init) => (init?.method === "POST" ? res({ id: "d9", name: "Laptop", token: "hcd_TOKEN" }) : undefined));
    const { container } = render(<DeviceAgentDevices token="tok" release={null} />);
    expect(await screen.findByText(/hasn't been released yet/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Device name"), { target: { value: "Laptop" } });
    fireEvent.click(screen.getByRole("button", { name: "Add device" }));
    expect(await screen.findByText("hcd_TOKEN")).toBeInTheDocument();
    expect(screen.getByText(/nothing to download for Linux, Windows or macOS/)).toBeInTheDocument();
    expect(container.querySelector("a")).toBeNull();
    expect(screen.queryByText(/enrol --token/)).not.toBeInTheDocument();
  });

  it("links the Linux packages with how to check them, and says Windows and macOS aren't available", async () => {
    serve([]);
    render(<DeviceAgentDevices token="tok" release={linuxOnly} />);
    await screen.findByText("No devices yet");
    const deb = screen.getByRole("link", { name: "hebrides-agent_1.2.3_amd64.deb" });
    expect(deb).toHaveAttribute("href", "https://github.com/andrew-barvas/hebrides-cyber/releases/download/agent-v1.2.3/hebrides-agent_1.2.3_amd64.deb");
    expect(screen.getByRole("link", { name: "hebrides-agent-1.2.3.aarch64.rpm" })).toBeInTheDocument();
    expect(screen.getAllByText(/^gh attestation verify /)).toHaveLength(2);
    expect(screen.getByRole("link", { name: /^Full guide/ })).toHaveAttribute("href", "https://github.com/andrew-barvas/hebrides-cyber/blob/agent-v1.2.3/agent/INSTALL.md");
    expect(screen.getByText(/^Windows and macOS aren't available yet/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /windows|macos/ })).not.toBeInTheDocument();
  });

  it("drops the not-available note once every platform is released", async () => {
    serve([]);
    render(<DeviceAgentDevices token="tok" release={{ version: "2.0.0", platforms: ["linux", "windows", "macos"] }} />);
    await screen.findByText("No devices yet");
    expect(screen.getByRole("link", { name: "hebrides-agent-2.0.0-windows-amd64.zip" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "hebrides-agent-2.0.0-macos.pkg" })).toBeInTheDocument();
    expect(screen.queryByText(/available yet/)).not.toBeInTheDocument();
  });
});
