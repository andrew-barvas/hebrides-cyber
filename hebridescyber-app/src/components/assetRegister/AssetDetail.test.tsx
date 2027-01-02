import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import AssetDetail, { editBody, eventText, type DetailResponse } from "./AssetDetail";

const ID = "11111111-1111-4111-8111-111111111111";
const USER = "22222222-2222-4222-8222-222222222222";

const detail = (over: Partial<DetailResponse> = {}, asset: Partial<DetailResponse["asset"]> = {}): DetailResponse => ({
  asset: {
    id: ID,
    kind: "web_host",
    asset_key: "shop.example",
    label: "shop.example",
    display_name: null,
    criticality: "normal",
    environment: null,
    internet_facing_manual: null,
    ownership_mark: null,
    ownership_set_at: null,
    ownership_set_by: null,
    internet_facing_note: null,
    status: "active",
    status_reason: "seen",
    reappeared_at: null,
    responsible_user: null,
    responsible_name: null,
    first_seen_at: "2026-11-01T00:00:00Z",
    last_seen_at: "2026-12-10T00:00:00Z",
    notes: null,
    retired_at: null,
    ...asset,
  },
  internet_facing: { value: "yes", basis: "evidence", conflict: false, evidenceAt: "2026-12-10T00:00:00Z" },
  ownership: "confirmed",
  responsible_label: null,
  last_test: null,
  sources: [
    { source: "monitored_target", discovered_via: null, first_linked_at: "2026-11-01T00:00:00Z", last_seen_at: null, removed_at: null, removed_reason: null },
    { source: "scan_inventory", discovered_via: "crt.sh", first_linked_at: "2026-11-02T00:00:00Z", last_seen_at: "2026-12-10T00:00:00Z", removed_at: null, removed_reason: null },
  ],
  events: [
    { id: 2, at: "2026-12-01T00:00:00Z", kind: "context_changed", from_value: "normal", to_value: "high", actor: USER, detail: { field: "criticality" } },
    { id: 1, at: "2026-11-01T00:00:00Z", kind: "first_seen", from_value: null, to_value: null, actor: null, detail: null },
  ],
  editable: ["criticality", "environment", "internet_facing", "status", "responsible", "display_name", "notes"],
  people: [{ id: USER, email: "ops@shop.example", role: "admin" }],
  known: { kind: "web_host", host: { web: { statusCode: 200, title: "Shop" }, certificate: { expiresAt: "2027-02-01T00:00:00Z", issuer: "R11" }, exposedPorts: ["22"], openFindings: { high: 2 }, scanId: "scan-1" } },
  role: "owner",
  ...over,
});

const fetchMock = vi.fn();
const respond = (status: number, body: unknown) => fetchMock.mockResolvedValueOnce({ ok: status < 400, status, json: async () => body });

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the last penetration test", () => {
  const shown = async (over: Partial<DetailResponse>, asset: Partial<DetailResponse["asset"]> = {}) => {
    respond(200, detail(over, asset));
    render(<AssetDetail token="t" id={ID} />);
    await screen.findByText("History");
  };

  it("gives the dates, and a way to open the test", async () => {
    await shown({ last_test: { on: "2026-11-05", retestedOn: "2026-12-20", reference: "ENG-2", engagementId: "e2" } });
    expect(screen.getByRole("link", { name: "ENG-2" })).toHaveAttribute("href", "/dashboard/engagements/e2");
    expect(screen.getByText("Fixes retested on")).toBeInTheDocument();
  });

  it("never says a site is untested, only that we haven't tested it", async () => {
    await shown({});
    expect(screen.getByText(/We don't know about tests by anyone else/)).toBeInTheDocument();
  });

  it("says when it couldn't be read, and leaves it out for a device", async () => {
    await shown({ last_test: "unread" });
    expect(screen.getByText(/couldn't read your tests/)).toBeInTheDocument();
  });

  it("isn't shown for a device", async () => {
    await shown({ known: null }, { kind: "device", asset_key: "device:1" });
    expect(screen.queryByText("Penetration tests")).toBeNull();
  });
});

describe("eventText", () => {
  it("describes each event kind without repeating free text", () => {
    expect(eventText({ id: 1, at: "", kind: "first_seen", from_value: null, to_value: null, actor: null, detail: null })).toBe("First seen.");
    expect(eventText({ id: 1, at: "", kind: "context_changed", from_value: "normal", to_value: "high", actor: null, detail: { field: "criticality" } })).toBe("Criticality changed from normal to high.");
    expect(eventText({ id: 1, at: "", kind: "context_changed", from_value: null, to_value: null, actor: null, detail: { field: "notes" } })).toBe("Notes changed.");
    expect(eventText({ id: 1, at: "", kind: "status_changed", from_value: "active", to_value: "retired", actor: null, detail: null })).toBe("Status changed from active to retired.");
    expect(eventText({ id: 1, at: "", kind: "reappeared", from_value: null, to_value: null, actor: null, detail: null })).toMatch(/Seen again/);
    expect(eventText({ id: 1, at: "", kind: "source_linked", from_value: null, to_value: null, actor: null, detail: null })).toBe("Seen by another source.");
    expect(eventText({ id: 1, at: "", kind: "source_removed", from_value: null, to_value: null, actor: null, detail: null })).toBe("A source stopped tracking it.");
    expect(eventText({ id: 1, at: "", kind: "tagged", from_value: null, to_value: null, actor: null, detail: null })).toBe("Changed.");
  });
});

describe("editBody", () => {
  it("sends only changed fields the caller may set", () => {
    const d = detail();
    const draft = { criticality: "high" as const, environment: "" as const, internet: "no" as const, internet_facing_note: "VPN only", responsible: `user:${USER}`, responsible_name: "", display_name: "", notes: "" };
    expect(editBody(d, draft)).toEqual({ criticality: "high", internet_facing_manual: false, internet_facing_note: "VPN only", responsible_user: USER, responsible_name: null });
    expect(editBody(detail({ editable: ["responsible", "display_name", "notes"] }), draft)).toEqual({ responsible_user: USER, responsible_name: null });
    expect(editBody(d, { ...draft, criticality: "normal", internet: "auto", internet_facing_note: "", responsible: "name", responsible_name: "Ali" })).toEqual({ responsible_user: null, responsible_name: "Ali" });
  });
  it("clears the owner and the environment", () => {
    const d = detail({}, { responsible_name: "Ali", environment: "staging" });
    const draft = { criticality: "normal" as const, environment: "" as const, internet: "auto" as const, internet_facing_note: "", responsible: "", responsible_name: "Ali", display_name: "", notes: "" };
    expect(editBody(d, draft)).toEqual({ environment: null, responsible_user: null, responsible_name: null });
  });
});

describe("AssetDetail", { timeout: 15_000 }, () => {
  it("shows context, provenance, what we know and history", async () => {
    respond(200, detail());
    render(<AssetDetail token="t" id={ID} />);
    expect(await screen.findByRole("heading", { level: 1, name: "shop.example" })).toBeInTheDocument();
    expect(screen.getByText("Active: seen in the last 14 days.")).toBeInTheDocument();
    expect(screen.getByText("your monitored site list")).toBeInTheDocument();
    expect(screen.getByText("(certificate transparency)")).toBeInTheDocument();
    expect(screen.getByText("200, Shop")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Latest report" })).toHaveAttribute("href", "/dashboard/scans/scan-1");
    expect(screen.getByText("Criticality changed from normal to high.")).toBeInTheDocument();
    expect(screen.getByText("by a person")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to the register" })).toHaveAttribute("href", "/dashboard/assets/register");
    expect(fetchMock).toHaveBeenCalledWith(`/api/asset-register/${ID}`, expect.anything());
  });

  it("says whose the site is, and marks it", async () => {
    respond(200, detail({ ownership: "undecided", editable: ["ownership"] }));
    respond(200, { ok: true, changed: true });
    respond(200, detail({ ownership: "excluded", editable: ["ownership"] }, { ownership_mark: "excluded", ownership_set_at: "2026-12-27T00:00:00Z" }));
    render(<AssetDetail token="t" id={ID} />);
    const user = userEvent.setup();
    expect(await screen.findByText("Not decided")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Leave it alone" }));
    expect(await screen.findByText("Leave alone")).toBeInTheDocument();
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual({ ownership_mark: "excluded" });
    expect(screen.getByText(/Last decided 27 Dec 2026/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Leave it alone" })).not.toBeInTheDocument();
  });

  it("offers no change to someone who can't make one, and nothing for a device", async () => {
    respond(200, detail({ editable: [] }));
    const { unmount } = render(<AssetDetail token="t" id={ID} />);
    expect(await screen.findByText("Proved yours")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Leave it alone" })).not.toBeInTheDocument();
    unmount();
    respond(200, detail({ ownership: null }, { kind: "device" }));
    render(<AssetDetail token="t" id={ID} />);
    await screen.findByRole("heading", { level: 1 });
    expect(screen.queryByText("Whose it is")).not.toBeInTheDocument();
  });

  it("saves an edit with only the changed fields, then reloads", async () => {
    respond(200, detail());
    respond(200, { ok: true, changed: true });
    respond(200, detail({}, { criticality: "high" }));
    render(<AssetDetail token="t" id={ID} account="team-owner" />);
    const user = userEvent.setup();
    const save = await screen.findByRole("button", { name: "Save changes" });
    expect(save).toBeDisabled();
    await user.selectOptions(screen.getByLabelText("Criticality"), "high");
    await user.click(save);
    await screen.findByText("Saved.");
    const [url, init] = fetchMock.mock.calls[1];
    expect(url).toBe(`/api/asset-register/${ID}?account=team-owner`);
    expect(init.method).toBe("PATCH");
    expect(JSON.parse(init.body)).toEqual({ criticality: "high" });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("shows the route's error when a save fails", async () => {
    respond(200, detail());
    respond(403, { error: "Only the account owner or a team admin can change that." });
    render(<AssetDetail token="t" id={ID} />);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Display name"), "Shop");
    await user.click(screen.getByRole("button", { name: "Save changes" }));
    expect(await screen.findByText("Only the account owner or a team admin can change that.")).toBeInTheDocument();
  });

  it("names someone outside the team and discards a draft", async () => {
    respond(200, detail());
    render(<AssetDetail token="t" id={ID} />);
    const user = userEvent.setup();
    await user.selectOptions(await screen.findByLabelText("Owner"), "name");
    await user.type(screen.getByLabelText("Their name"), "Ali");
    await user.click(screen.getByRole("button", { name: "Discard" }));
    expect(screen.queryByLabelText("Their name")).not.toBeInTheDocument();
  });

  it("is read-only for a viewer", async () => {
    respond(200, detail({ editable: [], people: null, responsible_label: "ops@shop.example", role: "member" }));
    render(<AssetDetail token="t" id={ID} />);
    expect(await screen.findByText("You can view this asset but not change it.")).toBeInTheDocument();
    expect(screen.getByLabelText("Criticality")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Save changes" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retire" })).not.toBeInTheDocument();
    expect(screen.getByText("ops@shop.example")).toBeInTheDocument();
  });

  it("offers Retire on a revoked device and sends it", async () => {
    respond(
      200,
      detail(
        { known: { kind: "device", device: { hostname: "LAPTOP-1", os_name: "Windows", os_version: "11", patch_status: "up_to_date", last_seen_at: "2026-12-01T00:00:00Z", revoked_at: "2026-12-05T00:00:00Z" } }, sources: [] },
        { kind: "device", asset_key: "device:abc", label: "Laptop 1", status: "unknown", status_reason: "source_removed" }
      )
    );
    respond(200, { ok: true, changed: true });
    respond(200, detail({}, { kind: "device", status: "retired", retired_at: "2026-12-14T00:00:00Z" }));
    render(<AssetDetail token="t" id={ID} />);
    const user = userEvent.setup();
    expect(await screen.findByText(/agent was revoked or removed/)).toBeInTheDocument();
    expect(screen.getByText("Windows 11")).toBeInTheDocument();
    expect(screen.getByText("No source tracks this any more.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retire" }));
    expect(JSON.parse(fetchMock.mock.calls[1][1].body)).toEqual({ status: "retired" });
    expect(await screen.findByRole("button", { name: "Reactivate" })).toBeInTheDocument();
  });

  it("flags a retired asset that was seen again", async () => {
    respond(200, detail({ known: { kind: "kit_item", item: { model: "RT-AX58U", version: "3.0", quantity: 2, checked_at: null } } }, { kind: "kit_item", status: "retired", reappeared_at: "2026-12-12T00:00:00Z", retired_at: "2026-12-01T00:00:00Z" }));
    render(<AssetDetail token="t" id={ID} />);
    expect(await screen.findByText(/A forgotten system coming back/)).toBeInTheDocument();
    expect(screen.getAllByText(/Seen again/).length).toBeGreaterThan(0);
    expect(screen.getByText("RT-AX58U")).toBeInTheDocument();
    expect(screen.getByText("2")).toBeInTheDocument();
  });

  it("says when an asset can't be found", async () => {
    respond(404, { error: "Asset not found." });
    render(<AssetDetail token="t" id={ID} />);
    expect(await screen.findByText("Asset not found")).toBeInTheDocument();
  });

  it("shows a load error and copes with an unreadable source", async () => {
    respond(500, { error: "Could not load this asset." });
    const { unmount } = render(<AssetDetail token="t" id={ID} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load this asset.");
    unmount();
    respond(200, detail({ known: null }));
    render(<AssetDetail token="t" id={ID} />);
    expect(await screen.findByText(/couldn't read this from its source/)).toBeInTheDocument();
  });

  it("says a host hasn't been scanned yet", async () => {
    respond(200, detail({ known: { kind: "web_host", host: null } }));
    render(<AssetDetail token="t" id={ID} />);
    await waitFor(() => expect(screen.getByText("No scan has looked at this host yet.")).toBeInTheDocument());
  });
});
