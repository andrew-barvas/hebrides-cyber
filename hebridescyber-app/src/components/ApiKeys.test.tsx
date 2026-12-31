import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor, within } from "@testing-library/react";
import ApiKeys from "./ApiKeys";

const fetchMock = vi.fn();
const ok = (body: unknown) => ({ ok: true, status: 200, json: async () => body });

const baseKey = {
  id: "k1",
  name: "GitHub Actions",
  key_prefix: "hc_live_abcdefgh",
  last_used_at: null,
  revoked_at: null,
  created_at: "2026-09-01T00:00:00Z",
  allowed_cidrs: [] as string[],
  last_blocked_ip: null as string | null,
  last_blocked_at: null as string | null,
  expires_at: null as string | null,
};

/** Routes by URL + method so call order inside effects doesn't matter. */
function serve(keys: (typeof baseKey)[], ip = "203.0.113.7") {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    if (url === "/api/client-ip") return ok({ ip });
    if (url === "/api/keys" && init?.method === "PATCH") {
      const body = JSON.parse(String(init.body));
      return ok({ id: body.id, allowed_cidrs: body.allowed_cidrs });
    }
    return ok({ keys });
  });
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe("keys for a build", () => {
  const sent = (method: string) => JSON.parse(String(fetchMock.mock.calls.find(([, init]) => init?.method === method)![1].body));

  it("creates a key with only what a scan in a build needs", async () => {
    serve([]);
    render(<ApiKeys token="tok" />);
    await screen.findByText("No active keys.");
    fireEvent.change(screen.getByPlaceholderText(/Key name/), { target: { value: "GitHub Actions" } });
    expect(screen.getByText(/more than our build checks need: Read findings, Read Threat Watch\./)).toBeInTheDocument();

    const choice = screen.getByRole("button", { name: "Scan a site" });
    expect(choice).toHaveAttribute("aria-pressed", "false");
    fireEvent.click(choice);
    expect(choice).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByText(/more than our build checks need/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(sent("POST")).toEqual({ name: "GitHub Actions", scopes: ["scans:read", "scans:write"], expires_in_days: 365 }));
  });

  it("points out a broad build key already made, and narrows it", async () => {
    serve([baseKey, { ...baseKey, id: "k2", name: "Power BI" }]);
    render(<ApiKeys token="tok" />);
    expect(await screen.findAllByText(/more than our build checks need/)).toHaveLength(1);
    fireEvent.click(screen.getAllByRole("button", { name: "Scopes" })[0]);
    fireEvent.click(screen.getAllByRole("button", { name: "Check dependencies" })[1]);
    fireEvent.click(screen.getByRole("button", { name: "Save scopes" }));
    await waitFor(() => expect(sent("PATCH")).toEqual({ id: "k1", scopes: ["scans:read"] }));
  });
});

describe("a key's end date", () => {
  const sent = (method: string) => JSON.parse(String(fetchMock.mock.calls.find(([, init]) => init?.method === method)![1].body));
  const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();

  it("is a year unless another is chosen", async () => {
    serve([]);
    render(<ApiKeys token="tok" />);
    await screen.findByText("No active keys.");
    fireEvent.change(screen.getByPlaceholderText(/Key name/), { target: { value: "Reports" } });
    const choice = screen.getByLabelText("Stops working after");
    expect(choice).toHaveValue("365");
    fireEvent.change(choice, { target: { value: "90" } });
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(sent("POST")).toMatchObject({ name: "Reports", expires_in_days: 90 }));
  });

  it("can be none", async () => {
    serve([]);
    render(<ApiKeys token="tok" />);
    await screen.findByText("No active keys.");
    fireEvent.change(screen.getByPlaceholderText(/Key name/), { target: { value: "Reports" } });
    fireEvent.change(screen.getByLabelText("Stops working after"), { target: { value: "none" } });
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    await waitFor(() => expect(sent("POST")).toMatchObject({ expires_in_days: null }));
  });

  it("shows on each key, and an ended key can only be removed", async () => {
    serve([
      { ...baseKey, id: "a", name: "Never" },
      { ...baseKey, id: "b", name: "Later", expires_at: inDays(60) },
      { ...baseKey, id: "c", name: "Soon", expires_at: inDays(5) },
      { ...baseKey, id: "d", name: "Gone", expires_at: inDays(-5) },
    ]);
    render(<ApiKeys token="tok" />);
    const item = async (name: string) => within((await screen.findByText(name)).closest("li")!);
    expect((await item("Never")).getByText("No end date")).toBeInTheDocument();
    expect((await item("Later")).getByText(/^Stops working on /)).not.toHaveClass("text-warning");
    expect((await item("Soon")).getByText(/^Stops working on /)).toHaveClass("text-warning");
    const gone = await item("Gone");
    expect(gone.getByText(/^Stopped working on .* Make a new key to replace it\.$/)).toBeInTheDocument();
    expect(gone.getAllByRole("button").map((x) => x.textContent)).toEqual(["Revoke"]);
  });

  it("changes on a working key", async () => {
    serve([{ ...baseKey, expires_at: inDays(5) }]);
    render(<ApiKeys token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "End date" }));
    fireEvent.change(screen.getByLabelText("Stops working, counted from today"), { target: { value: "180" } });
    fireEvent.click(screen.getByRole("button", { name: "Save end date" }));
    await waitFor(() => expect(sent("PATCH")).toEqual({ id: "k1", expires_in_days: 180 }));
  });
});

describe("ApiKeys IP allowlist", () => {
  it("says an unrestricted key works from anywhere", async () => {
    serve([baseKey]);
    render(<ApiKeys token="tok" />);
    expect(await screen.findByText("Usable from any IP address")).toBeInTheDocument();
  });

  it("summarises a restricted key and surfaces its last refused request", async () => {
    serve([
      {
        ...baseKey,
        allowed_cidrs: ["203.0.113.0/24", "198.51.100.1", "2001:db8::/48", "192.0.2.1"],
        last_blocked_ip: "198.51.100.99",
        last_blocked_at: "2026-09-20T10:00:00Z",
      },
    ]);
    render(<ApiKeys token="tok" />);
    expect(await screen.findByText("Only from 203.0.113.0/24, 198.51.100.1, 2001:db8::/48 +1 more")).toBeInTheDocument();
    expect(screen.getByText(/Refused a request from 198\.51\.100\.99/)).toBeInTheDocument();
  });

  it("adds the caller's current IP and saves the list", async () => {
    serve([baseKey]);
    render(<ApiKeys token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "IP allowlist" }));

    const field = screen.getByLabelText("Allowed IP addresses and ranges, one per line");
    fireEvent.change(field, { target: { value: "198.51.100.0/24" } });
    fireEvent.click(await screen.findByRole("button", { name: "Add my current IP (203.0.113.7)" }));
    expect(field).toHaveValue("198.51.100.0/24\n203.0.113.7");
    // Already present — the shortcut goes away.
    expect(screen.queryByRole("button", { name: /Add my current IP/ })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Save allowlist" }));
    await waitFor(() => {
      const patch = fetchMock.mock.calls.find(([, init]) => init?.method === "PATCH");
      expect(patch).toBeDefined();
      expect(JSON.parse(String(patch![1].body))).toEqual({ id: "k1", allowed_cidrs: ["198.51.100.0/24", "203.0.113.7"] });
      expect(patch![1].headers).toMatchObject({ Authorization: "Bearer tok" });
    });
    await waitFor(() => expect(screen.queryByLabelText(/Allowed IP addresses/)).not.toBeInTheDocument());
  });

  it("shows the server's validation error and keeps the editor open", async () => {
    serve([baseKey]);
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === "/api/client-ip") return ok({ ip: "203.0.113.7" });
      if (init?.method === "PATCH") return { ok: false, status: 400, json: async () => ({ error: '"office" isn\'t an IP address' }) };
      return ok({ keys: [baseKey] });
    });
    render(<ApiKeys token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "IP allowlist" }));
    fireEvent.change(screen.getByLabelText(/Allowed IP addresses/), { target: { value: "office" } });
    fireEvent.click(screen.getByRole("button", { name: "Save allowlist" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("office");
    expect(screen.getByLabelText(/Allowed IP addresses/)).toBeInTheDocument();
  });
});

describe("ApiKeys scopes, create and revoke", () => {
  const withScopes = { ...baseKey, scopes: ["scans:read", "threats:read"] };
  const route = (handlers: { POST?: () => unknown; PATCH?: () => unknown; DELETE?: () => unknown }) =>
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === "/api/client-ip") return ok({ ip: "203.0.113.7" });
      const m = init?.method as "POST" | "PATCH" | "DELETE" | undefined;
      if (m && handlers[m]) return handlers[m]!();
      return ok({ keys: [withScopes] });
    });
  const sent = (method: string) => JSON.parse(String((fetchMock.mock.calls.find(([, i]) => (i as RequestInit | undefined)?.method === method)![1] as RequestInit).body));

  it("shows each key's scopes and changes them", async () => {
    route({ PATCH: () => ok({ id: "k1", scopes: ["scans:read", "threats:read", "threats:write"] }) });
    render(<ApiKeys token="tok" />);
    expect(await screen.findByText("scans:read · threats:read")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Scopes" }));
    const editor = screen.getAllByRole("group", { name: "What this key can do" }).at(-1)!;
    fireEvent.click(within(editor).getByLabelText("Update Threat Watch"));
    fireEvent.click(screen.getByRole("button", { name: "Save scopes" }));
    await waitFor(() => expect(sent("PATCH")).toEqual({ id: "k1", scopes: ["scans:read", "threats:read", "threats:write"] }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Save scopes" })).toBeNull());
  });

  it("keeps the scope editor open with the server's error, and won't save no scopes", async () => {
    route({ PATCH: () => ({ ok: false, status: 503, json: async () => ({ error: "Key scopes aren't enabled on this server yet." }) }) });
    render(<ApiKeys token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Scopes" }));
    fireEvent.click(screen.getByRole("button", { name: "Save scopes" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Key scopes aren't enabled");
    const editor = screen.getAllByRole("group", { name: "What this key can do" }).at(-1)!;
    fireEvent.click(within(editor).getByLabelText("Read scans"));
    fireEvent.click(within(editor).getByLabelText("Read Threat Watch"));
    expect(screen.getByRole("button", { name: "Save scopes" })).toBeDisabled();
  });

  it("creates a key with the chosen scopes and shows it once", async () => {
    const writeText = vi.fn(async () => {});
    Object.assign(navigator, { clipboard: { writeText } });
    route({ POST: () => ({ ok: true, status: 201, json: async () => ({ id: "k2", key: "hc_live_fresh", scopes: ["threats:read"] }) }) });
    render(<ApiKeys token="tok" />);
    await screen.findByText("scans:read · threats:read");
    fireEvent.change(screen.getByPlaceholderText(/Key name/), { target: { value: "Threat bot" } });
    const form = screen.getAllByRole("group", { name: "What this key can do" })[0];
    for (const label of ["Read scans", "Run scans", "Read findings"]) fireEvent.click(within(form).getByLabelText(label));
    fireEvent.click(screen.getByRole("button", { name: "Create key" }));
    expect(await screen.findByText("hc_live_fresh")).toBeInTheDocument();
    expect(sent("POST")).toEqual({ name: "Threat bot", scopes: ["threats:read"], expires_in_days: 365 });
    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("hc_live_fresh"));
    fireEvent.click(screen.getByRole("button", { name: /dismiss/ }));
    expect(screen.queryByText("hc_live_fresh")).toBeNull();
  });

  it("revokes a key, and shows a refused one", async () => {
    route({ DELETE: () => ({ ok: false, status: 500, json: async () => ({ error: "Could not revoke key" }) }) });
    render(<ApiKeys token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Revoke" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not revoke key");
    expect(sent("DELETE")).toEqual({ id: "k1" });
  });
});

describe("the penetration test scope", () => {
  const list = (body: object) => fetchMock.mockImplementation(async (url: string) => ok(url === "/api/keys" ? body : { ip: null }));

  it("isn't offered, or named, to an account without an engagement", async () => {
    list({ keys: [{ ...baseKey, scopes: ["scans:read"] }] });
    const { container } = render(<ApiKeys token="tok" />);
    await screen.findByText(/GitHub Actions/);
    expect(container.textContent).not.toMatch(/penetration/i);
  });

  it("is offered unticked, saying what it opens, to one that has one", async () => {
    list({ keys: [], engagement_options: true });
    render(<ApiKeys token="tok" />);
    expect(await screen.findByRole("checkbox", { name: "Read penetration tests" })).not.toBeChecked();
    expect(screen.getByText(/more sensitive than scan findings/)).toBeInTheDocument();
  });
});

describe("ApiKeys and AI assistants", () => {
  it("is off to begin with, and says what an assistant sees and where the data goes once ticked", async () => {
    serve([]);
    render(<ApiKeys token="tok" />);
    const box = await screen.findByRole("checkbox", { name: "Connect an AI assistant" });
    expect(box).not.toBeChecked();
    expect(screen.queryByText(/company that runs/)).not.toBeInTheDocument();
    fireEvent.click(box);
    const note = screen.getByRole("note");
    expect(note).toHaveTextContent(/company that runs it/);
    expect(note).toHaveTextContent(/can't start a scan or change anything/);
    expect(note).toHaveTextContent(/separate key/);
    expect(within(note).getByRole("link")).toHaveAttribute("href", "/docs/api#assistant");
  });

  it("says when the key would give an assistant nothing to read", async () => {
    serve([{ ...baseKey, scopes: ["assistant:read", "scans:write"] } as typeof baseKey]);
    render(<ApiKeys token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Scopes" }));
    expect(screen.getByRole("note")).toHaveTextContent(/Also tick at least one Read scope/);
    fireEvent.click(within(screen.getByRole("note").parentElement!).getByRole("checkbox", { name: "Read findings" }));
    expect(screen.getByRole("note")).not.toHaveTextContent(/Also tick/);
  });

  it("doesn't count reading penetration tests, which no assistant tool does", async () => {
    serve([{ ...baseKey, scopes: ["assistant:read", "engagements:read"] } as typeof baseKey]);
    render(<ApiKeys token="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Scopes" }));
    expect(screen.getByRole("note")).toHaveTextContent(/Also tick at least one Read scope/);
  });
});
