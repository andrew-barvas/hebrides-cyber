import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import KitWatch, { itemStatus, type KitAlert, type KitItem } from "./KitWatch";
import { clientCatalogue } from "@/lib/kitWatch/catalogue";
import { CATEGORY_ORDER, KIT_CATEGORY_LABELS } from "@/lib/kitWatch/service";

const fetchMock = vi.fn();
const res = (body: unknown, ok = true) => ({ ok, status: ok ? 200 : 400, json: async () => body });

const openAlert: KitAlert = {
  id: "alert-1",
  cveId: "CVE-2024-21762",
  confidence: "affected",
  vulnerabilityName: "Fortinet FortiOS Out-of-Bound Write",
  ransomware: true,
  kevDateAdded: "2024-02-09",
  matchedAt: "2026-11-25T09:00:00Z",
  detectedVersion: "7.2.4",
  state: "open",
  daysOpen: 8,
  daysToPatch: null,
  patchedOn: null,
  note: null,
  clearedAt: null,
  why: "You told us Office firewall is Fortinet FortiGate firewall (FortiOS) version 7.2.4, which is inside the version range listed as vulnerable.",
  steps: ["Update the firmware from the FortiGate's System > Firmware page.", "Then come back here."],
};

const item = (over: Partial<KitItem> = {}): KitItem => ({
  id: "item-1",
  name: "Office firewall",
  product: "Fortinet FortiGate firewall (FortiOS)",
  catalogueId: "fortinet-fortigate",
  categoryLabel: "Firewall or VPN",
  otherName: null,
  label: "Office firewall",
  model: null,
  version: "7.2.4",
  quantity: 1,
  checkStatus: "checked",
  checkNote: null,
  checkedAt: "2026-12-03T06:00:00Z",
  eol: null,
  alerts: [],
  ...over,
});

const view = (over: Record<string, unknown> = {}) => ({
  enabled: true,
  items: [],
  devices: { total: 0, groups: [] },
  evidence: { itemsTracked: 0, openAlerts: 0, overdueAlerts: 0, patchedInWindow: 0, patchedLate: 0, medianDaysToPatch: null, unsupportedItems: 0, approachingItems: 0 },
  kevAvailable: true,
  catalogue: clientCatalogue(),
  categories: CATEGORY_ORDER.map((id) => ({ id, label: KIT_CATEGORY_LABELS[id] })),
  ...over,
});

function serve(v: ReturnType<typeof view>, extra: (url: string, init?: RequestInit) => unknown = () => undefined) {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => extra(url, init) ?? res(v));
}

const body = (n: number) => JSON.parse(String((fetchMock.mock.calls[n][1] as RequestInit).body));
const writes = () => fetchMock.mock.calls.filter((c) => (c[1] as RequestInit | undefined)?.method && (c[1] as RequestInit).method !== "GET");

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("itemStatus", () => {
  it("never says safe or secure, and puts open alerts and end of life first", () => {
    expect(itemStatus(item()).label).toBe("No known actively exploited issues");
    expect(itemStatus(item({ alerts: [openAlert, { ...openAlert, id: "2", state: "overdue" }] })).label).toBe("2 actively exploited flaws");
    expect(itemStatus(item({ alerts: [{ ...openAlert, state: "patched", daysToPatch: 2 }] })).label).toBe("No known actively exploited issues");
    expect(itemStatus(item({ eol: { product: "fortios", cycle: "7.0", state: "unsupported", eolDate: "2025-09-30" } })).label).toBe("Past end of life");
    expect(itemStatus(item({ eol: { product: "fortios", cycle: "7.2", state: "approaching", eolDate: "2027-01-01" } })).label).toMatch(/^End of life/);
    expect(itemStatus(item({ checkStatus: "version_needed" })).label).toBe("Needs more detail");
    expect(itemStatus(item({ checkStatus: "model_unknown" })).label).toBe("Check the model");
    expect(itemStatus(item({ checkStatus: "not_checked" })).label).toBe("Listed, not checked automatically");
    expect(itemStatus(item({ checkStatus: "pending" })).label).toBe("Check pending");
    expect(itemStatus(item({ checkStatus: "error" })).label).toBe("Check pending");
  });
});

describe("KitWatch", () => {
  it("doesn't suggest the device agent while there's nothing to install", async () => {
    serve(view());
    render(<KitWatch token="tok" agentAvailable={false} />);
    expect(await screen.findByText("Nothing listed yet")).toBeInTheDocument();
    expect(screen.queryByText(/device agent/i)).not.toBeInTheDocument();
  });

  it("shows the empty state and points at the device agent", async () => {
    serve(view());
    render(<KitWatch token="tok" agentAvailable />);
    expect(await screen.findByText("Nothing listed yet")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Set up the device agent" })).toHaveAttribute("href", "/dashboard/cyber-essentials/devices");
    expect(fetchMock).toHaveBeenCalledWith("/api/kit-watch", expect.objectContaining({ method: "GET", headers: { Authorization: "Bearer tok" } }));
  });

  it("adds a model-filed item with its model and version", async () => {
    serve(view(), (url, init) => (init?.method === "POST" ? res({ item: {} }) : undefined));
    render(<KitWatch token="tok" />);
    const form = await screen.findByRole("form", { name: "Add kit" });
    fireEvent.change(within(form).getByLabelText("What is it?"), { target: { value: "draytek-vigor" } });
    fireEvent.change(within(form).getByLabelText("Model"), { target: { value: "Vigor 2865" } });
    fireEvent.change(within(form).getByLabelText("Firmware version"), { target: { value: "4.4.3" } });
    fireEvent.change(within(form).getByLabelText("How many?"), { target: { value: "2" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add and check" }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    const call = fetchMock.mock.calls.findIndex((c) => (c[1] as RequestInit).method === "POST");
    expect(body(call)).toEqual({ catalogueId: "draytek-vigor", model: "Vigor 2865", version: "4.4.3", quantity: 2 });
    await waitFor(() => expect(within(form).getByLabelText("What is it?")).toHaveValue(""));
  });

  it("adds a free-text item and explains it can't be checked yet", async () => {
    serve(view(), (url, init) => (init?.method === "POST" ? res({ error: "Kit Watch holds up to 200 items." }, false) : undefined));
    render(<KitWatch token="tok" />);
    const form = await screen.findByRole("form", { name: "Add kit" });
    fireEvent.change(within(form).getByLabelText("What is it?"), { target: { value: "__other__" } });
    expect(within(form).getByText(/map it by hand/)).toBeInTheDocument();
    fireEvent.change(within(form).getByLabelText("Make and model"), { target: { value: "Buffalo LinkStation" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add and check" }));
    expect(await screen.findByText("Kit Watch holds up to 200 items.")).toBeInTheDocument();
    const call = fetchMock.mock.calls.findIndex((c) => (c[1] as RequestInit).method === "POST");
    expect(body(call)).toMatchObject({ otherName: "Buffalo LinkStation", quantity: 1 });
  });

  it("shows a cloud service's note instead of a version box", async () => {
    serve(view());
    render(<KitWatch token="tok" />);
    const form = await screen.findByRole("form", { name: "Add kit" });
    fireEvent.change(within(form).getByLabelText("What is it?"), { target: { value: "xero" } });
    expect(within(form).queryByLabelText("Version")).toBeNull();
    expect(within(form).getByText(/the provider patches it/)).toBeInTheDocument();
  });

  it("shows an alert with what to do, and records the update date as patch evidence", async () => {
    serve(view({ items: [item({ alerts: [openAlert] })], evidence: { ...view().evidence, itemsTracked: 1, openAlerts: 1 } }), (url, init) => (init?.method === "PATCH" ? res({ item: {} }) : undefined));
    render(<KitWatch token="tok" />);
    expect(await screen.findByText("1 actively exploited flaw")).toBeInTheDocument();
    expect(screen.getByText(/inside the version range listed as vulnerable/)).toBeInTheDocument();
    expect(screen.getByText("Open 8 days of 14")).toBeInTheDocument();
    expect(screen.getByText(/used in ransomware campaigns/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Mark updated" }));
    fireEvent.change(screen.getByLabelText("Updated on"), { target: { value: "2026-12-01" } });
    fireEvent.change(screen.getByLabelText("New version (optional)"), { target: { value: "7.2.9" } });
    fireEvent.change(screen.getByLabelText("Note (optional)"), { target: { value: "IT provider" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    const [url, init] = writes()[0];
    expect(url).toBe("/api/kit-watch/alerts/alert-1");
    expect(JSON.parse(String((init as RequestInit).body))).toEqual({ patchedOn: "2026-12-01", version: "7.2.9", note: "IT provider" });
  });

  it("shows patch history with days to patch, and can undo a mark", async () => {
    const patched = { ...openAlert, state: "patched" as const, daysToPatch: 3, patchedOn: "2026-11-28", note: "done" };
    const cleared = { ...openAlert, id: "alert-2", state: "patched_late" as const, daysToPatch: 20, clearedAt: "2026-12-01T00:00:00Z" };
    serve(view({ items: [item({ alerts: [patched, cleared] })], evidence: { ...view().evidence, itemsTracked: 1, patchedInWindow: 1, patchedLate: 1, medianDaysToPatch: 11 } }), (url, init) => (init?.method === "PATCH" ? res({}) : undefined));
    render(<KitWatch token="tok" />);
    expect(await screen.findByText("Patch history (2)")).toBeInTheDocument();
    expect(screen.getByText("Updated in 3 days")).toBeInTheDocument();
    expect(screen.getByText("Updated in 20 days (over 14)")).toBeInTheDocument();
    expect(screen.getByText(/out of the vulnerable range/)).toBeInTheDocument();
    expect(screen.getByText("median, 1 of 2 within 14 days")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Undo" }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(JSON.parse(String((writes()[0][1] as RequestInit).body))).toEqual({ patchedOn: null });
  });

  it("edits an item's model and version, and removes one after confirming", async () => {
    serve(view({ items: [item({ catalogueId: "draytek-vigor", name: "Shop router", model: "2865", version: null, checkStatus: "version_needed", checkNote: "Add the firmware version." })] }), (url, init) => (init?.method && init.method !== "GET" ? res({ ok: true }) : undefined));
    render(<KitWatch token="tok" />);
    expect(await screen.findByText("Add the firmware version.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    const list = screen.getByRole("list", { name: "Your kit" });
    fireEvent.change(within(list).getByLabelText("Firmware version"), { target: { value: "4.4.5" } });
    fireEvent.click(within(list).getByRole("button", { name: "Save and check" }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(writes()[0][0]).toBe("/api/kit-watch/item-1");
    expect(JSON.parse(String((writes()[0][1] as RequestInit).body))).toEqual({ version: "4.4.5", model: "2865" });

    vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValueOnce(true);
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(writes()).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(writes()).toHaveLength(2));
    expect((writes()[1][1] as RequestInit).method).toBe("DELETE");
  });

  it("shows end of life, device-agent groups, and warnings", async () => {
    serve(
      view({
        enabled: false,
        kevAvailable: false,
        items: [item({ eol: { product: "fortios", cycle: "7.0", state: "unsupported", eolDate: "2025-09-30" } }), item({ id: "item-2", name: "Mac", eol: { product: "macos", cycle: "14", state: "approaching", eolDate: "2027-01-10" }, quantity: 3 })],
        devices: {
          total: 3,
          groups: [
            { os: "Windows 11 Pro 23H2", count: 2, kevCves: ["CVE-1"], osEol: { cycle: "11-23h2-w", state: "unsupported", eolDate: "2025-11-11" }, failing: 1, neverReported: 0, unchecked: 0 },
            { os: "macOS 15.1", count: 1, kevCves: null, osEol: { cycle: "15", state: "approaching", eolDate: "2027-09-01" }, failing: 0, neverReported: 1, unchecked: 0 },
            { os: "Ubuntu 24.04", count: 1, kevCves: [], osEol: null, failing: 0, neverReported: 0, unchecked: 0 },
          ],
        },
      })
    );
    render(<KitWatch token="tok" />);
    expect(await screen.findByText(/stopped getting security updates on 30\/09\/2025/)).toBeInTheDocument();
    expect(screen.getByText(/stops getting security updates on 10\/01\/2027/)).toBeInTheDocument();
    expect(screen.getByText("×3")).toBeInTheDocument();
    expect(screen.getByText("Not enabled yet")).toBeInTheDocument();
    expect(screen.getByText(/couldn't read CISA's known-exploited list/)).toBeInTheDocument();
    expect(screen.getByText("1 actively exploited flaw")).toBeInTheDocument();
    expect(screen.getByText(/past end of life · 1 missing the 14-day rule/)).toBeInTheDocument();
    expect(screen.getByText(/known-exploited check unavailable/)).toBeInTheDocument();
    expect(screen.getByText(/no known actively exploited issues/)).toBeInTheDocument();
    expect(screen.getByText("plus 3 from the device agent")).toBeInTheDocument();
  });

  it("never says there are no known issues for a device that wasn't fully checked", async () => {
    const group = (os: string, over: object) => ({ os, count: 1, kevCves: [], osEol: null, failing: 0, neverReported: 0, unchecked: 0, ...over });
    serve(
      view({
        devices: {
          total: 8,
          groups: [
            group("Fedora 43", { unchecked: 1, failing: 1 }),
            group("Not reported yet", { neverReported: 1 }),
            group("Ubuntu 24.04", { count: 3, unchecked: 1 }),
            group("Debian 12", { count: 3, unchecked: 2, kevCves: ["CVE-1", "CVE-2"] }),
          ],
        },
      })
    );
    render(<KitWatch token="tok" />);
    const line = async (os: string) => (await screen.findByText(os, { exact: false, selector: "li > span:first-child" })).nextElementSibling!.textContent;
    expect(await line("Fedora 43")).toBe("not fully checked for actively exploited issues · 1 missing the 14-day rule");
    expect(await line("Not reported yet")).toBe("1 not reported yet");
    expect(await line("Ubuntu 24.04")).toBe("no known actively exploited issues on 2 · 1 not fully checked");
    expect(await line("Debian 12")).toBe("2 actively exploited flaws · 2 not fully checked");
  });

  it("cancels a half-filled update, and takes a model and a name for new kit", async () => {
    serve(view({ items: [item({ alerts: [openAlert] }), item({ id: "item-2", catalogueId: "draytek-vigor", name: "Shop router", model: "2865", version: "4.4.3" })] }), (url, init) => (init?.method === "PATCH" || init?.method === "POST" ? res({}) : undefined));
    render(<KitWatch token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Mark updated" }));
    expect(screen.getByLabelText("Updated on")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByLabelText("Updated on")).toBeNull();
    expect(screen.getByRole("button", { name: "Mark updated" })).toBeInTheDocument();

    const list = screen.getByRole("list", { name: "Your kit" });
    fireEvent.click(within(list).getAllByRole("button", { name: "Edit" })[1]);
    fireEvent.change(within(list).getByLabelText("Model"), { target: { value: "2927" } });
    fireEvent.click(within(list).getByRole("button", { name: "Save and check" }));
    await waitFor(() => expect(writes()).toHaveLength(1));
    expect(JSON.parse(String((writes()[0][1] as RequestInit).body))).toEqual({ version: "4.4.3", model: "2927" });

    const form = screen.getByRole("form", { name: "Add kit" });
    fireEvent.change(within(form).getByLabelText("What is it?"), { target: { value: "synology-dsm" } });
    fireEvent.change(within(form).getByLabelText("Your name for it (optional)"), { target: { value: "Back-office NAS" } });
    fireEvent.click(within(form).getByRole("button", { name: "Add and check" }));
    await waitFor(() => expect(writes()).toHaveLength(2));
    expect(JSON.parse(String((writes()[1][1] as RequestInit).body))).toMatchObject({ catalogueId: "synology-dsm", label: "Back-office NAS" });
  });

  it("reports a failed load", async () => {
    fetchMock.mockResolvedValue(res({ error: "Kit Watch is on the Pro plan and above." }, false));
    render(<KitWatch token="tok" />);
    expect(await screen.findByText("Kit Watch is on the Pro plan and above.")).toBeInTheDocument();
  });

  it("waits for a token", () => {
    render(<KitWatch token={null} />);
    expect(screen.getByText("Loading Kit Watch…")).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
