import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { DEFAULT_REGISTER_FILTERS, REGISTER_COLUMNS, type SavedRegisterView } from "@/lib/assetRegister/viewSpec";
import AssetRegister from "./AssetRegister";

const saved = (over: Partial<SavedRegisterView> = {}): SavedRegisterView => ({
  id: "v1",
  name: "Live servers",
  shared: false,
  isDefault: false,
  mine: true,
  canEdit: true,
  broken: null,
  updatedAt: "2026-12-30T00:00:00Z",
  filters: { ...DEFAULT_REGISTER_FILTERS, environment: "production", q: "web" },
  columns: REGISTER_COLUMNS.filter((c) => c !== "seen_by"),
  ...over,
});

const fetchMock = vi.fn();
let views: SavedRegisterView[] = [];
const lists = () => fetchMock.mock.calls.map(([u]) => String(u)).filter((u) => u.startsWith("/api/asset-register?"));
const posted = () => fetchMock.mock.calls.filter(([, init]) => init?.method === "POST").map(([u, init]) => ({ url: u, body: JSON.parse(init.body) }));

beforeEach(() => {
  views = [];
  fetchMock.mockReset();
  fetchMock.mockImplementation(async (url: string, init?: { method?: string; body?: string }) => {
    const ok = (body: unknown) => ({ ok: true, status: 200, json: async () => body });
    if (url.startsWith("/api/asset-register/views")) return ok(init?.method === "POST" ? { view: saved({ ...JSON.parse(init.body!), id: "v2" }) } : { views });
    if (url.startsWith("/api/asset-register?")) return ok({ assets: [], nextCursor: null, summary: null, kinds: ["web_host"], role: "owner", readOnly: false, kindsComplete: true });
    return { ok: false, status: 404, json: async () => ({}) };
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("saved views on the register", { timeout: 15_000 }, () => {
  it("opens one with its filters, search words and columns", async () => {
    views = [saved()];
    render(<AssetRegister token="t" />);
    await userEvent.selectOptions(await screen.findByLabelText("View"), await screen.findByRole("option", { name: "Live servers" }));
    await waitFor(() => expect(lists().at(-1)).toBe("/api/asset-register?environment=production&q=web"));
    expect(screen.getByLabelText("Name starts with")).toHaveValue("web");
    expect(screen.getByLabelText("Environment", { selector: "select" })).toHaveValue("production");
    expect(screen.getByLabelText("Seen by", { selector: "input" })).not.toBeChecked();
    expect(screen.queryByRole("button", { name: "Save changes" })).toBeNull();
    await userEvent.selectOptions(screen.getByLabelText("Criticality", { selector: "select" }), "high");
    expect(screen.getByRole("button", { name: "Save changes" })).toBeInTheDocument();
  });

  it("starts on their default view, but not over a link's filter", async () => {
    views = [saved({ isDefault: true })];
    const first = render(<AssetRegister token="t" />);
    await waitFor(() => expect(lists().at(-1)).toContain("environment=production"));
    first.unmount();
    fetchMock.mockClear();
    render(<AssetRegister token="t" initialSeenBy="easm" />);
    await screen.findByRole("option", { name: "Live servers (default)" });
    expect(lists()).toEqual(["/api/asset-register?seen_by=easm"]);
  });

  it("saves the list as it is now", async () => {
    render(<AssetRegister token="t" />);
    await userEvent.selectOptions(await screen.findByLabelText("View"), "starter:high");
    await userEvent.click(screen.getByLabelText("Last seen", { selector: "input[type=checkbox]" }));
    await userEvent.click(screen.getByRole("button", { name: "Save as a view" }));
    await userEvent.type(screen.getByLabelText("Name"), "Crown jewels");
    await userEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText("Saved Crown jewels.");
    expect(posted()).toEqual([
      { url: "/api/asset-register/views", body: { name: "Crown jewels", shared: false, filters: { ...DEFAULT_REGISTER_FILTERS, criticality: "high" }, columns: REGISTER_COLUMNS.filter((c) => c !== "last_seen") } },
    ]);
  });

  it("names a kind the reader can't see instead of claiming to show everything", async () => {
    views = [saved({ name: "Laptops", mine: false, shared: true, canEdit: false, filters: { ...DEFAULT_REGISTER_FILTERS, kind: "device" } })];
    render(<AssetRegister token="t" />);
    await userEvent.selectOptions(await screen.findByLabelText("View"), await screen.findByRole("option", { name: "Laptops" }));
    expect(screen.getByLabelText("Kind", { selector: "select" })).toHaveValue("device");
  });

  // The picker, the import form and the bulk bar once shared a key, and React drew the picker twice.
  it("keeps one of everything when the import form is open and the list changes", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    render(<AssetRegister token="t" />);
    await userEvent.click(await screen.findByRole("button", { name: "Import a list" }));
    await userEvent.selectOptions(screen.getByLabelText("View"), "starter:high");
    await waitFor(() => expect(lists().at(-1)).toContain("criticality=high"));
    expect(screen.getAllByRole("button", { name: "Save as a view" })).toHaveLength(1);
    expect(errors.mock.calls.filter(([m]) => String(m).includes("same key"))).toEqual([]);
    errors.mockRestore();
  });
});
