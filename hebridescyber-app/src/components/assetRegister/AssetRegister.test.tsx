import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { DEFAULT_REGISTER_FILTERS } from "@/lib/assetRegister/viewSpec";
import AssetRegister, { InternetFacingBadge, registerQuery, shortDate, StatusBadge, type RegisterRow } from "./AssetRegister";

const row = (over: Partial<RegisterRow> = {}): RegisterRow => ({
  id: "11111111-1111-4111-8111-111111111111",
  kind: "web_host",
  asset_key: "shop.example",
  label: "shop.example",
  display_name: null,
  criticality: "high",
  environment: "production",
  status: "active",
  status_reason: "seen",
  reappeared_at: null,
  responsible_label: "ops@shop.example",
  last_seen_at: "2026-12-10T00:00:00Z",
  context_updated_at: "2026-12-01T00:00:00Z",
  seen_by: ["monitored_target", "scan_inventory"],
  internet_facing: { value: "yes", basis: "evidence", conflict: false, evidenceAt: "2026-12-10T00:00:00Z" },
  ownership: "confirmed",
  last_test: null,
  ...over,
});

const listBody = (assets: RegisterRow[], over: Record<string, unknown> = {}) => ({
  assets,
  nextCursor: null,
  summary: { byKind: { web_host: assets.length, device: 0, kit_item: 0 }, unknown: 0, unassigned: 0, noCriticality: 0 },
  kinds: ["web_host", "device", "kit_item"],
  role: "owner",
  readOnly: false,
  kindsComplete: true,
  ...over,
});

type Route = { match: (url: string) => boolean; status?: number; body: unknown };
const fetchMock = vi.fn();
let routes: Route[] = [];

beforeEach(() => {
  routes = [];
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (url: string) => {
    const i = routes.findIndex((r) => r.match(url));
    if (i < 0) return { ok: false, status: 404, json: async () => ({}) };
    const [r] = routes.splice(i, 1);
    return { ok: (r.status ?? 200) < 400, status: r.status ?? 200, json: async () => r.body };
  });
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const on = (prefix: string, body: unknown, status = 200) => routes.push({ match: (u) => u.startsWith(prefix), body, status });

describe("registerQuery", () => {
  it("sends only the filters that are set", () => {
    expect(registerQuery(DEFAULT_REGISTER_FILTERS, "", null)).toBe("");
    expect(registerQuery({ ...DEFAULT_REGISTER_FILTERS, kind: "device", q: "  web ", sort: "criticality" }, "acct", "cur")).toBe("account=acct&kind=device&q=web&sort=criticality&cursor=cur");
  });
});

describe("badges", () => {
  it("shows status as an icon and a word, with the seen-again flag", () => {
    render(<StatusBadge status="retired" reappeared />);
    expect(screen.getByText("Retired")).toBeInTheDocument();
    expect(screen.getByText("Seen again")).toBeInTheDocument();
  });
  it("shows internet-facing in words and a conflict marker", () => {
    render(<InternetFacingBadge value={{ value: "yes", basis: "evidence", conflict: true, evidenceAt: null }} />);
    expect(screen.getByText("Yes")).toBeInTheDocument();
    expect(screen.getByText("Conflict")).toBeInTheDocument();
  });
  it("says Never for a missing date", () => {
    expect(shortDate(null)).toBe("Never");
    expect(shortDate("2026-12-10T00:00:00Z")).toBe("10 Dec 2026");
  });
});

// Rendering the full table with userEvent is slow under a parallel coverage run.
describe("AssetRegister", { timeout: 15_000 }, () => {
  it("lists assets with their context and links each to its detail page", async () => {
    on("/api/findings/accounts", { accounts: [{ ownerId: "me", email: null, role: "owner", own: true }] });
    on("/api/estate/map", { domains: [{ domain: "shop.example", hosts: [{ host: "shop.example", openFindings: { critical: 1, high: 2 } }] }] });
    on("/api/asset-register?", listBody([row(), row({ id: "22222222-2222-4222-8222-222222222222", kind: "device", asset_key: "device:abc", label: "Laptop 1", seen_by: ["agent_device"], status: "unknown", status_reason: "not_seen_recently", responsible_label: null, internet_facing: { value: "unknown", basis: "none", conflict: false, evidenceAt: null } })]));
    render(<AssetRegister token="t" />);

    const table = await screen.findByRole("table");
    const shop = within(table).getByRole("link", { name: "shop.example" });
    expect(shop).toHaveAttribute("href", "/dashboard/assets/register/11111111-1111-4111-8111-111111111111");
    const laptop = within(table).getByRole("row", { name: /Laptop 1/ });
    expect(within(laptop).getAllByText("Unknown")).toHaveLength(2); // status and internet-facing
    expect(within(laptop).getByText("Unassigned")).toBeInTheDocument();
    expect(within(table).getByText("your monitored site list, a scan's subdomain list")).toBeInTheDocument();
    await waitFor(() => expect(within(within(table).getByRole("row", { name: /shop\.example/ })).getByText("3")).toBeInTheDocument());
    expect(screen.getByText("2 assets shown.")).toHaveAttribute("role", "status");
  });

  it("re-queries when a filter changes and a summary count toggles its filter", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([row()], { summary: { byKind: { web_host: 1 }, unknown: 4, unassigned: 2, noCriticality: 1 } }));
    const stats = { summary: { byKind: { web_host: 1 }, unknown: 4, unassigned: 2, noCriticality: 1 } };
    on("/api/asset-register?status=unknown", listBody([], stats));
    on("/api/asset-register?status=unknown&criticality=high", listBody([], stats));
    render(<AssetRegister token="t" />);
    const user = userEvent.setup();

    await user.click(await screen.findByRole("button", { name: "Unknown: 4" }));
    await screen.findByText("No assets match these filters");
    expect(screen.getByRole("button", { name: "Unknown: 4" })).toHaveAttribute("aria-pressed", "true");
    await user.selectOptions(screen.getByRole("combobox", { name: "Criticality" }), "high");
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).includes("criticality=high"))).toBe(true));
  });

  it("starts filtered to the source a link names, and ignores one that isn't real", async () => {
    render(<AssetRegister token="t" initialSeenBy="cloud_account" />);
    expect(await screen.findByRole("combobox", { name: "Seen by" })).toHaveValue("cloud_account");
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u) === "/api/asset-register?seen_by=cloud_account")).toBe(true));
    cleanup();
    render(<AssetRegister token="t" initialSeenBy="nonsense" />);
    expect(await screen.findByRole("combobox", { name: "Seen by" })).toHaveValue("");
  });

  it("searches by name prefix and clears filters", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([row()]));
    on("/api/asset-register?q=shop", listBody([row()]));
    on("/api/asset-register?", listBody([row()]));
    render(<AssetRegister token="t" />);
    const user = userEvent.setup();
    await screen.findByRole("table");
    await user.type(screen.getByLabelText("Name starts with"), "shop{Enter}");
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u) === "/api/asset-register?q=shop")).toBe(true));
    await user.click(await screen.findByRole("button", { name: "Clear filters" }));
    expect(screen.getByLabelText("Name starts with")).toHaveValue("");
  });

  it("loads the next page through the cursor", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([row()], { nextCursor: "abc" }));
    on("/api/asset-register?cursor=abc", listBody([row({ id: "33333333-3333-4333-8333-333333333333", label: "b.example", asset_key: "b.example" })]));
    render(<AssetRegister token="t" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Load 50 more" }));
    expect(await screen.findAllByText("b.example")).not.toHaveLength(0);
    expect(screen.queryByRole("button", { name: "Load 50 more" })).not.toBeInTheDocument();
  });

  it("downloads the filtered list as CSV, and says so when it can't", async () => {
    on("/api/asset-register", listBody([row()]));
    render(<AssetRegister token="tok" />);
    await screen.findByRole("button", { name: "Download CSV" });
    on("/api/asset-register", listBody([row()]));
    await userEvent.selectOptions(screen.getByLabelText("Criticality", { selector: "select" }), "high");
    await userEvent.click(await screen.findByRole("button", { name: "Download these as CSV" }));
    expect(await screen.findByText("The list couldn't be downloaded. Try again in a minute.")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/api/asset-register?criticality=high&format=csv", { headers: { Authorization: "Bearer tok" } });
  });

  it("hides a column on request", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([row()]));
    render(<AssetRegister token="t" />);
    const user = userEvent.setup();
    const table = await screen.findByRole("table");
    expect(within(table).getByRole("columnheader", { name: "Seen by" })).toBeInTheDocument();
    await user.click(screen.getByText("Show or hide columns"));
    await user.click(screen.getByRole("checkbox", { name: "Seen by" }));
    expect(within(table).queryByRole("columnheader", { name: "Seen by" })).not.toBeInTheDocument();
  });

  it("offers next steps when the register is empty", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([]));
    render(<AssetRegister token="t" agentAvailable />);
    await screen.findByText("Nothing here yet");
    expect(screen.getByRole("link", { name: "Assets page" })).toHaveAttribute("href", "/dashboard/assets");
    expect(screen.getByRole("link", { name: "office kit" })).toHaveAttribute("href", "/dashboard/cyber-essentials/kit");
    expect(screen.getByRole("link", { name: "device agent" })).toHaveAttribute("href", "/dashboard/cyber-essentials/devices");
  });

  it("leaves the device agent out while there's nothing to install", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([]));
    render(<AssetRegister token="t" agentAvailable={false} />);
    await screen.findByText("Nothing here yet");
    expect(screen.getByRole("link", { name: "office kit" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "device agent" })).not.toBeInTheDocument();
  });

  it("switches account and links detail pages to it", async () => {
    on("/api/findings/accounts", {
      accounts: [
        { ownerId: "me", email: null, role: "owner", own: true },
        { ownerId: "team-owner", email: "boss@team.example", role: "admin", own: false },
      ],
    });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([row()]));
    on("/api/asset-register?account=team-owner", listBody([row()], { kinds: ["web_host"] }));
    render(<AssetRegister token="t" />);
    const user = userEvent.setup();
    await screen.findByRole("table");
    await user.selectOptions(await screen.findByRole("combobox", { name: "Account" }), "team-owner");
    await waitFor(() => expect(within(screen.getByRole("table")).getByRole("link", { name: "shop.example" })).toHaveAttribute("href", expect.stringContaining("?account=team-owner")));
  });

  it("shows the route's error and the plan-check warning", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", { error: "Your plan doesn't include the asset register." }, 403);
    render(<AssetRegister token="t" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Your plan doesn't include the asset register.");
  });

  it("warns when device and kit rows couldn't be checked", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([row()], { kindsComplete: false, kinds: ["web_host"] }));
    render(<AssetRegister token="t" />);
    expect(await screen.findByText(/couldn't check your plan for devices and office kit/)).toBeInTheDocument();
  });

  it("offers importing a list to someone who can edit, and not to a viewer", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([row()]));
    const { unmount } = render(<AssetRegister token="t" />);
    await userEvent.setup().click(await screen.findByRole("button", { name: "Import a list" }));
    expect(screen.getByLabelText(/Spreadsheet/)).toBeInTheDocument();
    unmount();
    on("/api/asset-register?", listBody([row()], { role: "member", readOnly: true }));
    render(<AssetRegister token="t" />);
    await screen.findByRole("table");
    expect(screen.queryByRole("button", { name: "Import a list" })).not.toBeInTheDocument();
  });

  it("changes the selected assets together, then loads the list again with nothing selected", async () => {
    const other = row({ id: "22222222-2222-4222-8222-222222222222", label: "api.shop.example", asset_key: "api.shop.example" });
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([row(), other]));
    on("/api/asset-register/bulk", { editable: ["criticality", "status"], people: [] });
    render(<AssetRegister token="t" />);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("checkbox", { name: "Select all 2 shown" }));
    const bar = await screen.findByRole("region", { name: "Change selected assets" });
    await waitFor(() => expect(within(bar).getByRole("combobox", { name: "Change" })).toBeEnabled());
    expect(within(bar).queryByRole("option", { name: "Owner" })).not.toBeInTheDocument();
    await user.selectOptions(within(bar).getByRole("combobox", { name: "Change" }), "status");
    await user.selectOptions(within(bar).getByRole("combobox", { name: "To" }), "retired");
    on("/api/asset-register/bulk", { results: [{ id: row().id, ok: true, changed: true }, { id: other.id, ok: false, error: "Asset not found." }] });
    on("/api/asset-register?", listBody([other]));
    await user.click(within(bar).getByRole("button", { name: "Change 2 assets" }));
    expect(await screen.findByText("1 asset changed. 1 couldn't be changed.")).toBeInTheDocument();
    expect(screen.getByRole("list", { name: "What couldn't be changed" })).toHaveTextContent("api.shop.example: Asset not found.");
    const sent = fetchMock.mock.calls.find(([, init]) => init?.method === "POST")!;
    expect(JSON.parse(sent[1].body)).toEqual({ ids: [row().id, other.id], edit: { status: "retired" } });
    expect(await screen.findByRole("checkbox", { name: "Select all 1 shown" })).not.toBeChecked();
    expect(screen.queryByText("2 selected")).not.toBeInTheDocument();
  });

  it("gives a viewer nothing to select", async () => {
    on("/api/findings/accounts", { accounts: [] });
    on("/api/estate/map", { domains: [] });
    on("/api/asset-register?", listBody([row()], { role: "member", readOnly: true }));
    render(<AssetRegister token="t" />);
    await screen.findByRole("table");
    expect(screen.queryByRole("checkbox", { name: /Select/ })).not.toBeInTheDocument();
  });

  it("does nothing without a session", () => {
    render(<AssetRegister token={null} />);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
