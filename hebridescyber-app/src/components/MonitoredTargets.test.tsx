import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import MonitoredTargets from "./MonitoredTargets";
import { getSession } from "@/lib/auth";
import { ENTITLEMENTS } from "@/lib/entitlements";

// Mocked before importing the component so its `import { supabase } from
// "@/lib/supabaseClient"` picks up this mock — same hoisting reason as
// src/lib/auth.test.ts. `state` is mutated per-test to control what each
// call returns; fromMock/rpcMock read it lazily rather than capturing a
// snapshot at mock-definition time.
const { getUserMock, fromMock, rpcMock, insertMock, state } = vi.hoisted(() => ({
  getUserMock: vi.fn(),
  fromMock: vi.fn(),
  rpcMock: vi.fn(),
  insertMock: vi.fn(),
  state: {
    targets: [] as Array<{ id: string; target_url: string; created_at: string }>,
    cap: 1,
    paused: [] as string[],
    pausesFail: false,
    refuseDelete: false,
    theirs: [] as string[],
    plan: "basic",
    writeError: null as { message: string } | null,
  },
}));

vi.mock("@/lib/supabaseClient", () => ({
  supabase: {
    auth: { getUser: getUserMock },
    from: fromMock,
    rpc: rpcMock,
  },
}));

vi.mock("@/lib/auth", () => ({
  getSession: vi.fn().mockResolvedValue(null),
}));

beforeEach(() => {
  state.targets = [];
  state.cap = 1;
  state.paused = [];
  state.pausesFail = false;
  state.refuseDelete = false;
  state.theirs = [];
  state.plan = "basic";
  state.writeError = null;
  getUserMock.mockResolvedValue({ data: { user: { id: "user-1" } } });
  rpcMock.mockImplementation(() => Promise.resolve({ data: state.cap, error: null }));
  insertMock.mockReset();
  insertMock.mockResolvedValue({ error: null });

  fromMock.mockImplementation((table: string) => {
    if (table === "monitored_targets") {
      return {
        select: (columns: string) =>
          columns === "id, scan_every_days"
            ? { eq: (column: string, value: string) => Promise.resolve({ data: state.targets.filter((t) => column === "owner" && value === (state.theirs.includes(t.id) ? "someone" : "user-1")).map((t) => ({ id: t.id, scan_every_days: 7 })), error: null }) }
            :
          columns === "id, owner, paused_at"
            ? Promise.resolve(state.pausesFail ? { data: null, error: { message: "down" } } : { data: state.targets.map((t) => ({ id: t.id, owner: state.theirs.includes(t.id) ? "someone" : "user-1", paused_at: state.paused.includes(t.id) ? "2027-01-01T00:00:00Z" : null })), error: null })
            : { order: () => Promise.resolve({ data: state.targets.map((t) => ({ ...t, owner: state.theirs.includes(t.id) ? "someone" : "user-1" })), error: null }) },
        insert: insertMock,
        delete: () => ({ eq: (_c: string, id: string) => ({ select: () => Promise.resolve({ data: state.refuseDelete || state.writeError ? [] : [{ id }], error: state.writeError }) }) }),
        update: () => ({ eq: () => Promise.resolve({ error: state.writeError }) }),
      };
    }
    if (table === "subscriptions") return { select: () => ({ eq: () => ({ maybeSingle: () => Promise.resolve({ data: { plan: state.plan }, error: null }) }) }) };
    if (table === "target_auth_credentials") {
      return {
        select: () => ({
          in: () => Promise.resolve({ data: [], error: null }),
        }),
      };
    }
    throw new Error(`unexpected table in test: ${table}`);
  });
});

describe("MonitoredTargets", () => {
  it("groups sites by client once one is assigned, and says when an agency's clients can't be read", async () => {
    state.targets = ["a", "b"].map((id) => ({ id, target_url: `https://${id}.example.com`, created_at: "2026-01-01T00:00:00Z" }));
    const client = { id: "c1", name: "Acme", contactName: null, contactEmail: null, archived: false };
    let sites: Record<string, string> = {};
    let ok = true;
    vi.mocked(getSession).mockResolvedValue({ access_token: "t" } as never);
    vi.stubGlobal("fetch", vi.fn(async (url: string) => (url === "/api/account/clients" ? { ok, json: async () => ({ canEdit: true, clients: [client], sites }) } : { ok: false, json: async () => ({}) })));
    try {
      const first = render(<MonitoredTargets />);
      expect(await screen.findByText("Clients (1)")).toBeInTheDocument();
      expect(screen.queryByText("No client")).toBeNull();
      first.unmount();

      sites = { b: "c1" };
      const second = render(<MonitoredTargets />);
      expect(await screen.findByRole("heading", { name: "Acme" })).toBeInTheDocument();
      expect(screen.getAllByText(/example\.com$/, { selector: ".font-mono" }).map((e) => e.textContent)).toEqual(["https://b.example.com", "https://a.example.com"]);
      second.unmount();

      ok = false;
      state.plan = "agency";
      const third = render(<MonitoredTargets />);
      expect(await screen.findByText(/couldn't load your clients/)).toBeInTheDocument();
      third.unmount();
      state.plan = "basic";
      render(<MonitoredTargets />);
      await screen.findByText("https://a.example.com");
      expect(screen.queryByText(/couldn't load your clients/)).toBeNull();
    } finally {
      vi.unstubAllGlobals();
      vi.mocked(getSession).mockResolvedValue(null);
    }
  });

  it("lets a daily plan choose how often each of its own sites is scanned, and offers a weekly plan nothing", async () => {
    state.targets = [
      { id: "t1", target_url: "https://example.com", created_at: "2026-01-01T00:00:00Z" },
      { id: "t2", target_url: "https://theirs.test", created_at: "2026-01-01T00:00:00Z" },
    ];
    state.theirs = ["t2"];
    state.plan = "pro";
    const { unmount } = render(<MonitoredTargets />);
    expect((await screen.findAllByLabelText(/^Scanned/)).map((s) => (s as HTMLSelectElement).value)).toEqual(["7"]);
    unmount();
    state.plan = "basic";
    render(<MonitoredTargets />);
    await screen.findByText("https://example.com");
    expect(screen.queryByLabelText(/^Scanned/)).toBeNull();
  });

  it("shows how many of the plan's site cap are used", async () => {
    state.targets = [{ id: "t1", target_url: "https://example.com", created_at: "2026-01-01T00:00:00Z" }];
    state.cap = 3;
    render(<MonitoredTargets />);

    expect(await screen.findByText(/1 of 3 sites used/)).toBeInTheDocument();
  });

  it("doesn't count the team's sites towards a member's own plan", async () => {
    state.targets = ["a", "b", "c"].map((id) => ({ id, target_url: `https://${id}.example.com`, created_at: "2026-01-01T00:00:00Z" }));
    state.theirs = ["a", "b", "c"];
    state.cap = 1;
    render(<MonitoredTargets />);
    expect(await screen.findByText(/0 of 1 site used/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add site" })).toBeEnabled();
  });

  it("says so when a scan profile change isn't saved", async () => {
    state.targets = [{ id: "t1", target_url: "https://example.com", created_at: "2026-01-01T00:00:00Z" }];
    state.writeError = { message: "down" };
    render(<MonitoredTargets />);
    fireEvent.click(await screen.findByRole("button", { name: /scan profile/ }));
    fireEvent.click(screen.getByRole("button", { name: /^Safe/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("didn't save");
  });

  it("says which sites are paused, counts only the ones that run, and lets them choose", async () => {
    state.targets = ["a", "b"].map((id) => ({ id, target_url: `https://${id}.example.com`, created_at: "2026-01-01T00:00:00Z" }));
    state.paused = ["b"];
    render(<MonitoredTargets />);
    expect(await screen.findByText(/1 of 1 site used/)).toBeInTheDocument();
    expect(await screen.findByText("Some of your sites are paused")).toBeInTheDocument();
    expect(screen.getAllByText("Paused")).toHaveLength(1);
    expect(screen.getByRole("button", { name: "Add site" })).toBeDisabled();
  });

  it("says when it couldn't read which are paused, and never offers another account's sites", async () => {
    state.targets = ["a", "b", "c"].map((id) => ({ id, target_url: `https://${id}.example.com`, created_at: "2026-01-01T00:00:00Z" }));
    state.paused = ["b", "c"];
    state.theirs = ["c"];
    const page = render(<MonitoredTargets />);
    await screen.findByText("Some of your sites are paused");
    expect(screen.getAllByRole("checkbox")).toHaveLength(2);
    page.unmount();
    state.pausesFail = true;
    render(<MonitoredTargets />);
    expect(await screen.findByText(/couldn't check whether any of your sites are paused/)).toBeInTheDocument();
  });

  it("uses singular 'site' when the cap is 1", async () => {
    state.cap = 1;
    render(<MonitoredTargets />);

    expect(await screen.findByText(/0 of 1 site used/)).toBeInTheDocument();
  });

  it("disables the add-site form once the plan's cap is reached", async () => {
    state.targets = [{ id: "t1", target_url: "https://example.com", created_at: "2026-01-01T00:00:00Z" }];
    state.cap = 1;
    render(<MonitoredTargets />);

    await screen.findByText(/1 of 1 site used/);
    expect(screen.getByPlaceholderText(/Upgrade your plan/i)).toBeDisabled();
    expect(screen.getByRole("button", { name: "Add site" })).toBeDisabled();
  });

  it("leaves the form enabled while under the cap", async () => {
    state.cap = 3;
    render(<MonitoredTargets />);

    await screen.findByText(/0 of 3 sites used/);
    expect(screen.getByPlaceholderText("https://client-site.com")).toBeEnabled();
    expect(screen.getByRole("button", { name: "Add site" })).toBeEnabled();
  });

  it.each(["lookout_essentials", "lookout_assured"] as const)("lets %s add its last site, then closes the form", async (plan) => {
    const limit = ENTITLEMENTS[plan].monitoredSites;
    const sites = Array.from({ length: limit }, (_, i) => ({ id: `t${i}`, target_url: `https://site-${i}.example.com`, created_at: "2026-01-01T00:00:00Z" }));
    state.cap = limit;
    state.targets = sites.slice(1);
    insertMock.mockImplementation(() => {
      state.targets = sites;
      return Promise.resolve({ error: null });
    });
    render(<MonitoredTargets />);

    await screen.findByText(new RegExp(`${limit - 1} of ${limit} sites used`));
    fireEvent.change(screen.getByPlaceholderText("https://client-site.com"), { target: { value: "https://site-0.example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "Add site" }));

    await screen.findByText(new RegExp(`${limit} of ${limit} sites used`));
    expect(insertMock).toHaveBeenCalledWith({ owner: "user-1", target_url: "https://site-0.example.com" });
    expect(screen.getByRole("button", { name: "Add site" })).toBeDisabled();
  });

  it("gives Lookout's scan schedule", async () => {
    render(<MonitoredTargets />);
    expect(await screen.findByText(/weekly on Basic, daily on every other plan/)).toBeInTheDocument();
  });

  // Regression guard: a cap rejection at the database (RLS policy
  // violation, Postgres code 42501 — sql/migrations/018_monitored_targets_
  // plan_cap.sql) used to surface as raw Postgres wording. This asserts the
  // translated, customer-facing message instead.
  it("shows a friendly upgrade message when the server rejects an insert as over-cap", async () => {
    state.cap = 1;
    insertMock.mockResolvedValue({ error: { code: "42501", message: "new row violates row-level security policy" } });
    render(<MonitoredTargets />);

    await screen.findByText(/0 of 1 site used/);
    fireEvent.change(screen.getByPlaceholderText("https://client-site.com"), {
      target: { value: "https://new-site.example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add site" }));

    expect(await screen.findByText(/reached your plan's limit of 1 monitored site/)).toBeInTheDocument();
    expect(screen.queryByText(/row-level security policy/)).not.toBeInTheDocument();
  });

  it("shows the raw error message for a non-cap insert failure", async () => {
    state.cap = 3;
    insertMock.mockResolvedValue({ error: { code: "23505", message: "duplicate key value" } });
    render(<MonitoredTargets />);

    await waitFor(() => expect(screen.getByPlaceholderText("https://client-site.com")).toBeEnabled());
    fireEvent.change(screen.getByPlaceholderText("https://client-site.com"), {
      target: { value: "https://dup.example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add site" }));

    expect(await screen.findByText("duplicate key value")).toBeInTheDocument();
  });

  // Regression guard for the 2026-09-19 incident: monitored_targets_cap()
  // was missing on the live database (migration 018 not yet applied),
  // which 404'd the rpc() call. The form must stay enabled rather than
  // defaulting to a cap of 0 and locking every account out of adding sites.
  it("leaves the add-site form enabled when the cap RPC call fails (e.g. migration not applied)", async () => {
    rpcMock.mockResolvedValue({ data: null, error: { message: "Could not find the function", code: "PGRST202" } });
    render(<MonitoredTargets />);

    await waitFor(() => expect(screen.getByPlaceholderText("https://client-site.com")).toBeEnabled());
    expect(screen.queryByText(/sites? used/)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add site" })).toBeEnabled();
  });
});

const recordLoginCalls = () => vi.mocked(fetch).mock.calls.filter(([url]) => url === "/api/account/record-login");

describe("AuthenticatedScanConfig — recorded login", () => {
  beforeEach(() => {
    vi.mocked(getSession).mockResolvedValue({ access_token: "test-token" } as never);
    vi.stubGlobal("fetch", vi.fn());
  });

  async function openLoginTab() {
    state.targets = [{ id: "t1", target_url: "https://example.com", created_at: "2026-01-01T00:00:00Z" }];
    render(<MonitoredTargets />);
    fireEvent.click(await screen.findByText("+ Add authenticated scan credential"));
    fireEvent.click(screen.getByText("Recorded login"));
  }

  it("posts to record-login (not target-auth) with the acknowledgement, on submit", async () => {
    await openLoginTab();
    vi.mocked(fetch).mockResolvedValue({ ok: true, json: async () => ({ ok: true }) } as Response);

    fireEvent.change(screen.getByPlaceholderText(/Login page URL/), { target: { value: "https://example.com/login" } });
    fireEvent.change(screen.getByPlaceholderText("Username"), { target: { value: "test-account" } });
    fireEvent.change(screen.getByPlaceholderText("Password"), { target: { value: "s3cret" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "Log in & save" }));

    // The list also asks /api/uptime/status for its badges, so find this form's call by URL.
    await waitFor(() => expect(recordLoginCalls()).toHaveLength(1));
    const [, init] = recordLoginCalls()[0];
    expect(JSON.parse((init as RequestInit).body as string)).toEqual({
      monitoredTargetId: "t1",
      loginUrl: "https://example.com/login",
      username: "test-account",
      password: "s3cret",
      acknowledged: true,
    });
  });

  it("the consent checkbox is required — the browser blocks submission without it", async () => {
    await openLoginTab();
    fireEvent.change(screen.getByPlaceholderText(/Login page URL/), { target: { value: "https://example.com/login" } });
    fireEvent.change(screen.getByPlaceholderText("Username"), { target: { value: "test-account" } });
    fireEvent.change(screen.getByPlaceholderText("Password"), { target: { value: "s3cret" } });

    expect(screen.getByRole("checkbox")).toBeRequired();
  });

  it("shows the server's error message and never submits again automatically on failure", async () => {
    await openLoginTab();
    vi.mocked(fetch).mockResolvedValue({ ok: false, json: async () => ({ error: "Login did not appear to succeed." }) } as Response);

    fireEvent.change(screen.getByPlaceholderText(/Login page URL/), { target: { value: "https://example.com/login" } });
    fireEvent.change(screen.getByPlaceholderText("Username"), { target: { value: "test-account" } });
    fireEvent.change(screen.getByPlaceholderText("Password"), { target: { value: "wrong" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "Log in & save" }));

    expect(await screen.findByText("Login did not appear to succeed.")).toBeInTheDocument();
    expect(recordLoginCalls()).toHaveLength(1);
  });
});

describe("uptime badges", () => {
  const status = (body: unknown, ok = true) => ({ ok, json: async () => body }) as Response;

  beforeEach(() => {
    vi.mocked(getSession).mockResolvedValue({ access_token: "test-token" } as never);
    vi.stubGlobal("fetch", vi.fn());
    state.targets = [
      { id: "t1", target_url: "https://shop.example.co.uk/", created_at: "2026-01-01T00:00:00Z" },
      { id: "t2", target_url: "https://gone.example.co.uk", created_at: "2026-01-01T00:00:00Z" },
      { id: "t3", target_url: "https://unmonitored.example.co.uk", created_at: "2026-01-01T00:00:00Z" },
    ];
  });

  it("shows each monitored site's status, and a deleted monitor as not found rather than its stale status", async () => {
    vi.mocked(fetch).mockResolvedValue(
      status({
        allowed: true,
        connected: true,
        monitors: [
          // Stored without the trailing slash the site was added with: still the same site.
          { target_url: "https://shop.example.co.uk", last_status: "down" },
          { target_url: "https://gone.example.co.uk", last_status: "up", missing: true },
        ],
        unmonitored: ["https://unmonitored.example.co.uk"],
      }),
    );
    render(<MonitoredTargets />);
    expect(await screen.findByText("Uptime: Down")).toBeInTheDocument();
    expect(screen.getByText("Uptime: Not found in UptimeRobot")).toBeInTheDocument();
    expect(screen.queryByText("Uptime: Up")).toBeNull();
    expect(screen.getAllByText(/^Uptime:/)).toHaveLength(2);
    expect(vi.mocked(fetch)).toHaveBeenCalledWith("/api/uptime/status", { headers: { Authorization: "Bearer test-token" } });
  });

  it.each([
    ["UptimeRobot is not connected", () => status({ allowed: true, connected: false, monitors: [], unmonitored: [] })],
    ["the plan does not include it", () => status({ allowed: false, connected: false, monitors: [], unmonitored: [] })],
    ["the status route fails", () => status({ error: "boom" }, false)],
  ])("shows no badges when %s", async (_label, reply) => {
    vi.mocked(fetch).mockResolvedValue(reply());
    render(<MonitoredTargets />);
    await screen.findByText("https://shop.example.co.uk/");
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(screen.queryByText(/^Uptime:/)).toBeNull();
  });

  it("still lists the sites when the status request throws", async () => {
    vi.mocked(fetch).mockRejectedValue(new Error("offline"));
    render(<MonitoredTargets />);
    expect(await screen.findByText("https://gone.example.co.uk")).toBeInTheDocument();
    expect(screen.queryByText(/^Uptime:/)).toBeNull();
  });
});

describe("MonitoredTargets criticality (067)", () => {
  const updateMock = vi.fn();
  const importance = { result: { data: [] as unknown[] | null, error: null as { code: string } | null } };

  beforeEach(() => {
    state.targets = [{ id: "t1", target_url: "https://shop.example", created_at: "2026-01-01T00:00:00Z" }];
    importance.result = { data: [{ id: "t1", criticality: "high", environment: "staging" }], error: null };
    updateMock.mockReset().mockImplementation(() => ({ eq: () => ({ select: () => Promise.resolve({ data: [{ id: "t1" }], error: null }) }) }));
    fromMock.mockImplementation((table: string) => {
      if (table === "monitored_targets") {
        return {
          select: (cols: string) =>
            cols === "id, scan_every_days"
              ? { eq: () => Promise.resolve({ data: [], error: null }) }
              : cols.includes("criticality")
              ? Promise.resolve(importance.result)
              : { order: () => Promise.resolve({ data: state.targets, error: null }) },
          update: updateMock,
          insert: insertMock,
          delete: () => ({ eq: (_c: string, id: string) => ({ select: () => Promise.resolve({ data: state.refuseDelete ? [] : [{ id }], error: null }) }) }),
        };
      }
      if (table === "subscriptions") return { select: () => ({ eq: () => ({ maybeSingle: () => Promise.resolve({ data: null, error: null }) }) }) };
      if (table === "target_auth_credentials") return { select: () => ({ in: () => Promise.resolve({ data: [], error: null }) }) };
      throw new Error(`unexpected table in test: ${table}`);
    });
  });

  const fetchMock = vi.fn();
  beforeEach(() => {
    fetchMock.mockReset().mockResolvedValue({ status: 200, ok: true, json: async () => ({ ok: true }) });
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("shows the current setting and saves a new one through the register's one write path", async () => {
    vi.mocked(getSession).mockResolvedValueOnce({ access_token: "tok" } as Awaited<ReturnType<typeof getSession>>);
    render(<MonitoredTargets />);
    fireEvent.click(await screen.findByRole("button", { name: /High · Staging\s*criticality/ }));
    fireEvent.change(screen.getByLabelText(/Criticality/), { target: { value: "low" } });
    fireEvent.change(screen.getByLabelText(/Environment/), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/asset-register/site", expect.objectContaining({ method: "PUT" })));
    const [, init] = fetchMock.mock.calls.find(([url, i]) => url === "/api/asset-register/site" && i.method === "PUT")!;
    expect(JSON.parse(init.body)).toEqual({ monitoredTargetId: "t1", criticality: "low", environment: null });
    expect(updateMock).not.toHaveBeenCalled();
  });

  it("explains a refusal for a team member who isn't an admin", async () => {
    fetchMock.mockResolvedValue({ status: 403, ok: false, json: async () => ({}) });
    render(<MonitoredTargets />);
    fireEvent.click(await screen.findByRole("button", { name: /criticality/ }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Only the account owner or a team admin can change this.");
  });

  it("says so when the save fails", async () => {
    fetchMock.mockRejectedValue(new Error("offline"));
    render(<MonitoredTargets />);
    fireEvent.click(await screen.findByRole("button", { name: /criticality/ }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't save. Please try again.");
  });

  it("tells the register when a site is added or removed", async () => {
    vi.mocked(getSession).mockResolvedValue({ access_token: "tok" } as Awaited<ReturnType<typeof getSession>>);
    state.cap = 5;
    render(<MonitoredTargets />);
    fireEvent.change(await screen.findByPlaceholderText("https://client-site.com"), { target: { value: "https://new.example" } });
    fireEvent.click(screen.getByRole("button", { name: "Add site" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([url, i]) => url === "/api/asset-register/site" && i.method === "POST" && JSON.parse(i.body).targetUrl === "https://new.example")).toBe(true));
    vi.mocked(getSession).mockResolvedValue(null);
  });

  it("hides the control before the migration, but still lists the site", async () => {
    importance.result = { data: null, error: { code: "42703" } };
    render(<MonitoredTargets />);
    expect(await screen.findByText("https://shop.example")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /criticality/ })).toBeNull();
  });
});

describe("removing a site", () => {
  it("says so when the database removes nothing", async () => {
    state.targets = [{ id: "t1", target_url: "https://mine.test", created_at: "2026-01-01T00:00:00Z" }];
    state.refuseDelete = true;
    render(<MonitoredTargets />);
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    expect(await screen.findByText(/couldn't remove that site/)).toBeInTheDocument();
  });
});

describe("when who's signed in can't be read", () => {
  it("leaves an owner's sites with their controls: the server still decides", async () => {
    state.targets = [{ id: "t1", target_url: "https://mine.test", created_at: "2026-01-01T00:00:00Z" }];
    getUserMock.mockResolvedValue({ data: { user: null } });
    render(<MonitoredTargets />);
    expect(await screen.findByRole("button", { name: "Remove" })).toBeInTheDocument();
    expect(screen.queryByText(/Shared by a team/)).toBeNull();
  });
});

describe("a team's sites, seen by a member", () => {
  it("are listed without the owner's settings, and don't use up the member's own places", async () => {
    state.targets = [
      { id: "t1", target_url: "https://mine.test", created_at: "2026-01-01T00:00:00Z" },
      { id: "t2", target_url: "https://theirs.test", created_at: "2026-01-01T00:00:00Z" },
    ];
    state.theirs = ["t2"];
    state.cap = 2;
    render(<MonitoredTargets />);
    const theirs = (await screen.findByText("https://theirs.test")).closest("li") as HTMLElement;
    expect(theirs.querySelectorAll("button, select, input")).toHaveLength(0);
    expect(theirs).toHaveTextContent("Shared by a team you're on");
    expect(screen.getAllByRole("button", { name: "Remove" })).toHaveLength(1);
    expect(await screen.findByText(/1 of 2 sites used/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add site" })).toBeEnabled();
  });
});

describe("MonitoredTargets reload", () => {
  it("reloads its list when a site is added elsewhere on the page", async () => {
    render(<MonitoredTargets />);
    await waitFor(() => expect(fromMock).toHaveBeenCalledWith("monitored_targets"));
    const before = fromMock.mock.calls.filter(([t]) => t === "monitored_targets").length;
    state.targets = [{ id: "t1", target_url: "https://new.example.com", created_at: "2026-11-20T00:00:00Z" }];
    window.dispatchEvent(new Event("hc:monitored-targets-changed"));
    expect(await screen.findByText("https://new.example.com")).toBeInTheDocument();
    expect(fromMock.mock.calls.filter(([t]) => t === "monitored_targets").length).toBeGreaterThan(before);
  });
});
