import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import ClientsPanel, { signalLines, softwareLine } from "./ClientsPanel";

const none = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
const site = (host: string, over: object = {}) => ({ host, scanId: `scan-${host}`, completedAt: "2026-12-20T00:00:00Z", score: 80, counts: none, exploited: 0, stale: false, ...over });
const NO_REPORT = { report: null, software: null };
const GARAGE = { ...NO_REPORT, id: "c-garage", name: "Garage", score: 60, counts: { ...none, critical: 1, high: 2 }, exploited: 1, notScanned: 1, outOfDate: 0, sites: [site("garage.test", { score: 60 }), site("new.test", { scanId: null, score: null, completedAt: null, stale: true })] };
const BAKERY = { ...NO_REPORT, id: "c-bakery", name: "Bakery", score: 90, counts: none, exploited: 0, notScanned: 0, outOfDate: 0, sites: [site("bakery.test")] };
const ANSWER = { clients: [GARAGE, BAKERY], archived: [{ id: "c-old", name: "Old Ltd", hosts: ["old.test"] }, { id: "c-gone", name: "Gone Ltd", hosts: [] }], unassigned: [site("spare.test")], softwareKnown: true };

type Reply = { status?: number; body?: unknown };
let replies: Record<string, Reply>;
const calls: { method: string; url: string; body: unknown }[] = [];
beforeEach(() => {
  calls.length = 0;
  replies = { "GET /api/clients": { body: ANSWER } };
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    const method = init.method ?? "GET";
    calls.push({ method, url, body: init.body ? JSON.parse(init.body as string) : null });
    const r = replies[`${method} ${url}`] ?? { body: { ok: true } };
    return new Response(JSON.stringify(r.body), { status: r.status ?? 200 });
  }));
});
afterEach(() => vi.unstubAllGlobals());
const sent = (method: string) => calls.filter((c) => c.method === method);
const card = async (name: string) => (await screen.findByRole("heading", { name })).closest("li")!;

describe("ClientsPanel", () => {
  it("shows each client in the order given, with what they need and what we don't know", async () => {
    render(<ClientsPanel token="t" />);
    const garage = await card("Garage");
    expect(screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent)).toEqual(["Garage", "Bakery"]);
    expect(garage).toHaveTextContent("60");
    expect(garage).toHaveTextContent("1 critical, 2 high");
    expect(garage).toHaveTextContent("1 finding known to be exploited by attackers");
    expect(garage).toHaveTextContent("1 of 2 sites not scanned yet");
    expect(await card("Bakery")).toHaveTextContent("No critical or high findings");
    expect(screen.getByText(/1 site has no client/)).toHaveTextContent("spare.test");
  });

  it("on a team's account, asks about that account and leaves out what only its owner may do", async () => {
    replies["GET /api/clients?account=o1"] = { body: ANSWER };
    render(<ClientsPanel token="t" account="o1" />);
    const bakery = await card("Bakery");
    expect(within(bakery).queryByRole("button", { name: /schedule/i })).toBeNull();
    fireEvent.click(within(bakery).getByRole("button", { name: "Edit Bakery" }));
    const form = screen.getByRole("form", { name: "Edit Bakery" });
    expect(within(form).queryByRole("button", { name: "Delete client" })).toBeNull();
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent("PATCH").map((c) => c.url)).toEqual(["/api/clients/c-bakery?account=o1"]));
    fireEvent.click(await screen.findByRole("button", { name: "Download report for Bakery" }));
    await waitFor(() => expect(calls.map((c) => c.url)).toContain("/api/portfolio-report?client=c-bakery&account=o1"));
    expect(calls.every((c) => c.url.includes("account=o1"))).toBe(true);
  });

  describe("what is urgent today", () => {
    const quiet = { threats: 0, certsExpired: 0, sitesDown: 0, overdue: 0, certsExpiring: 0 };
    it("is on the client's card, most urgent first, and says nothing for a zero or a part that isn't known", async () => {
      replies["GET /api/clients"] = { body: { ...ANSWER, clients: [{ ...BAKERY, signals: { threats: 2, certsExpired: 1, sitesDown: 1, overdue: 3, certsExpiring: 1 } }, { ...GARAGE, signals: { ...quiet, threats: null } }] } };
      render(<ClientsPanel token="t" />);
      expect(within(await card("Bakery")).getAllByRole("listitem").slice(0, 5).map((l) => l.textContent)).toEqual([
        "2 exposures to tracked threats still to fix", "1 certificate has expired", "1 site is down", "3 findings are past their fix deadline", "1 certificate expires within 30 days",
      ]);
      expect(await card("Garage")).not.toHaveTextContent(/threat|certificate|is down|deadline/);
      expect(screen.queryByText(/We couldn't check/)).toBeNull();
      expect(signalLines(undefined)).toEqual([]);
    });

    it("says what couldn't be read, and what a team member isn't shown", async () => {
      replies["GET /api/clients?account=o1"] = { body: { ...ANSWER, signalsUnread: ["certificates", "fix deadlines"] } };
      render(<ClientsPanel token="t" account="o1" />);
      expect(await screen.findByText(/We couldn't check certificates, fix deadlines just now/)).toBeInTheDocument();
      expect(screen.getByText("Sites that are down are shown only to the account's owner.")).toBeInTheDocument();
    });
  });

  describe("a client's software parts lists", () => {
    const software = { lists: 2, openParts: 3, exploited: 1, notChecked: 0 };
    it("are counted on their card, with a way to see them", async () => {
      replies["GET /api/clients?account=o1"] = { body: { ...ANSWER, clients: [{ ...BAKERY, software }, GARAGE] } };
      render(<ClientsPanel token="t" account="o1" />);
      expect(within(await card("Bakery")).getByRole("link", { name: "2 software parts lists: 3 parts with known flaws, 1 flaw being exploited" })).toHaveAttribute("href", "/dashboard/threats/software?account=o1&client=c-bakery");
      expect(await card("Garage")).not.toHaveTextContent(/parts list/);
    });

    it("never read as clean when they weren't checked or couldn't be read", async () => {
      expect(softwareLine({ lists: 1, openParts: 0, exploited: 0, notChecked: 1 })).toBe("1 software parts list: 1 not checked yet");
      expect(softwareLine({ lists: 2, openParts: 0, exploited: 0, notChecked: 1 })).toBe("2 software parts lists: no known flaws left to look at; 1 not checked yet");
      replies["GET /api/clients"] = { body: { ...ANSWER, softwareKnown: false } };
      render(<ClientsPanel token="t" />);
      expect(await card("Bakery")).toHaveTextContent("Their software parts lists couldn't be read just now");
    });
  });

  describe("a client's logo", () => {
    const open = async (over: object, account = "") => {
      replies[`GET /api/clients${account && `?account=${account}`}`] = { body: { ...ANSWER, clients: [{ ...BAKERY, ...over }] } };
      render(<ClientsPanel token="t" account={account} />);
      fireEvent.click(within(await card("Bakery")).getByRole("button", { name: "Edit Bakery" }));
      return screen.getByRole("form", { name: "Edit Bakery" });
    };
    const choose = (form: HTMLElement, file: File) => fireEvent.change(within(form).getByLabelText("Logo"), { target: { files: [file] } });
    const png = new File(["png"], "logo.png", { type: "image/png" });

    it("is sent as soon as it's chosen, for the right account", async () => {
      const form = await open({ logo: null }, "o1");
      expect(within(form).queryByRole("button", { name: "Remove logo" })).toBeNull();
      choose(form, png);
      await waitFor(() => expect(sent("PUT")).toEqual([{ method: "PUT", url: "/api/clients/c-bakery/logo?account=o1", body: { dataUrl: "data:image/png;base64,cG5n" } }]));
    });

    it("refuses the wrong kind or size before sending, and shows the server's reason", async () => {
      replies["PUT /api/clients/c-bakery/logo"] = { status: 400, body: { error: "That file isn't a picture we can use." } };
      const form = await open({ logo: null });
      choose(form, new File(["x"], "logo.svg", { type: "image/svg+xml" }));
      expect(await within(form).findByRole("alert")).toHaveTextContent("PNG or JPG");
      choose(form, new File([new Uint8Array(1024 * 1024 + 1)], "big.png", { type: "image/png" }));
      await waitFor(() => expect(within(form).getByRole("alert")).toHaveTextContent("1 MB"));
      expect(sent("PUT")).toEqual([]);
      choose(form, png);
      await waitFor(() => expect(within(form).getByRole("alert")).toHaveTextContent("isn't a picture we can use"));
    });

    it("can be seen and removed", async () => {
      vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:logo", revokeObjectURL: () => {} }));
      const form = await open({ logo: "https://files.test/a.png" });
      expect(await within(form).findByRole("img", { name: "Bakery's logo" })).toHaveAttribute("src", "blob:logo");
      fireEvent.click(within(form).getByRole("button", { name: "Remove logo" }));
      await waitFor(() => expect(sent("DELETE").map((c) => c.url)).toEqual(["/api/clients/c-bakery/logo"]));
    });
  });

  it("never calls a client with nothing scanned clear", async () => {
    replies["GET /api/clients"].body = { ...ANSWER, clients: [{ ...BAKERY, score: null, notScanned: 1, sites: [site("bakery.test", { scanId: null, score: null })] }, { ...BAKERY, id: "c-none", name: "Empty", score: null, sites: [] }] };
    render(<ClientsPanel token="t" />);
    expect(await card("Bakery")).not.toHaveTextContent("No critical or high findings");
    expect(await card("Empty")).toHaveTextContent("No sites yet");
    expect(within(await card("Empty")).queryByRole("button", { name: /report/i })).toBeNull();
  });

  it("says when a client's report goes, and sends the change", async () => {
    replies["GET /api/clients"].body = { ...ANSWER, clients: [{ ...GARAGE, report: { frequency: "monthly", recipients: ["a@garage.test", "b@garage.test"], lastSent: "2099-01-04T09:00:00Z", nextDue: "2099-02-04T09:00:00Z" } }, BAKERY] };
    render(<ClientsPanel token="t" />);
    expect(await card("Garage")).toHaveTextContent("Report emailed every month to 2 people. Next: 4 Feb 2099");
    expect(await card("Bakery")).not.toHaveTextContent("Report emailed");
    fireEvent.click(screen.getByRole("button", { name: "Schedule report for Bakery" }));
    fireEvent.change(screen.getByLabelText("Who gets it"), { target: { value: "ann@bakery.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Start sending" }));
    await waitFor(() => expect(sent("PUT")).toMatchObject([{ url: "/api/clients/c-bakery/report", body: { frequency: "monthly", recipients: ["ann@bakery.test"] } }]));
  });

  it("doesn't promise a date while there is nothing to report", async () => {
    const report = { frequency: "weekly", recipients: ["a@garage.test"], lastSent: null, nextDue: "2020-01-01T00:00:00Z" };
    replies["GET /api/clients"].body = { ...ANSWER, clients: [{ ...BAKERY, report }, { ...GARAGE, report, notScanned: 2 }] };
    render(<ClientsPanel token="t" />);
    expect(await card("Bakery")).toHaveTextContent("every week to 1 person. Next: within a few hours");
    expect(await card("Garage")).toHaveTextContent("none of their sites has been scanned yet");
  });

  it("adds a client, and says why when it can't", async () => {
    render(<ClientsPanel token="t" />);
    await card("Garage");
    replies["POST /api/clients"] = { status: 409, body: { error: "You already have a client with that name." } };
    fireEvent.change(screen.getByLabelText("Client name"), { target: { value: "Garage" } });
    fireEvent.click(screen.getByRole("button", { name: "Add client" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("You already have a client with that name.");
    expect(screen.getByLabelText("Client name")).toHaveValue("Garage");
    expect(sent("POST")[0].body).toEqual({ name: "Garage" });
  });

  it("sets a client's name and sites together, showing where a site is now", async () => {
    render(<ClientsPanel token="t" />);
    fireEvent.click(within(await card("Bakery")).getByRole("button", { name: "Edit Bakery" }));
    const form = screen.getByRole("form", { name: "Edit Bakery" });
    expect(within(form).getByRole("checkbox", { name: "bakery.test" })).toBeChecked();
    fireEvent.click(within(form).getByRole("checkbox", { name: "garage.test (now Garage)" }));
    fireEvent.change(within(form).getByLabelText("Name"), { target: { value: "Bakery Ltd" } });
    fireEvent.click(within(form).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(sent("PATCH")).toEqual([{ method: "PATCH", url: "/api/clients/c-bakery", body: { name: "Bakery Ltd", hosts: ["bakery.test", "garage.test"] } }]));
    await waitFor(() => expect(sent("GET")).toHaveLength(2));
  });

  it("asks before deleting, and says what stays", async () => {
    render(<ClientsPanel token="t" />);
    fireEvent.click(within(await card("Bakery")).getByRole("button", { name: "Edit Bakery" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete client" }));
    expect(sent("DELETE")).toHaveLength(0);
    expect(screen.getByText(/sites, scans and findings stay/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Yes, delete Bakery" }));
    await waitFor(() => expect(sent("DELETE").map((c) => c.url)).toEqual(["/api/clients/c-bakery"]));
  });

  it("brings an archived client back", async () => {
    render(<ClientsPanel token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Bring back Old Ltd" }));
    await waitFor(() => expect(sent("PATCH")).toMatchObject([{ url: "/api/clients/c-old", body: { archived: false } }]));
  });

  describe("handing a client over", () => {
    const open = async (name: string) => {
      render(<ClientsPanel token="t" />);
      fireEvent.click(await screen.findByRole("button", { name: `Hand over ${name}` }));
      return screen.getByRole("region", { name: `Hand over ${name}` });
    };

    it("offers their records, and says what the files hold and leave out", async () => {
      const save = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
      vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL: () => {} }));
      const panel = await open("Garage");
      expect(panel).toHaveTextContent("reasons your team gave");
      expect(panel).toHaveTextContent("Comments and who worked on what are left out");
      fireEvent.click(within(panel).getByRole("button", { name: "Download findings" }));
      await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
      fireEvent.click(within(panel).getByRole("button", { name: "Download scans" }));
      await waitFor(() => expect(save).toHaveBeenCalledTimes(2));
      fireEvent.click(within(panel).getByRole("button", { name: "Download parts lists" }));
      await waitFor(() => expect(save).toHaveBeenCalledTimes(3));
      expect(sent("GET").slice(1).map((c) => c.url)).toEqual(["findings", "scans", "software"].map((f) => `/api/clients/c-garage/handover?file=${f}`));
      save.mockRestore();
    });

    it("says when a file couldn't be prepared", async () => {
      replies["GET /api/clients/c-garage/handover?file=findings"] = { status: 500, body: { error: "x" } };
      const panel = await open("Garage");
      fireEvent.click(within(panel).getByRole("button", { name: "Download findings" }));
      expect(await within(panel).findByRole("alert")).toHaveTextContent("We couldn't prepare that file");
    });

    it("asks before stopping their sites, naming each one, and sends just those", async () => {
      const panel = await open("Garage");
      fireEvent.click(within(panel).getByRole("button", { name: "Stop monitoring and archive" }));
      expect(sent("POST")).toEqual([]);
      expect(panel).toHaveTextContent("garage.test, new.test");
      expect(panel).toHaveTextContent("Any saved sign-ins for them are deleted");
      fireEvent.click(within(panel).getByRole("button", { name: "Yes, stop and archive Garage" }));
      await waitFor(() => expect(sent("POST")).toEqual([{ method: "POST", url: "/api/clients/c-garage/handover", body: { hosts: ["garage.test", "new.test"] } }]));
      await waitFor(() => expect(sent("GET")).toHaveLength(2));
    });

    it("keeps the panel open with the reason when it's refused", async () => {
      replies["POST /api/clients/c-garage/handover"] = { status: 409, body: { error: "This client's sites have changed. Reload the page and check them again." } };
      const panel = await open("Garage");
      fireEvent.click(within(panel).getByRole("button", { name: "Stop monitoring and archive" }));
      fireEvent.click(within(panel).getByRole("button", { name: "Yes, stop and archive Garage" }));
      expect(await within(panel).findByRole("alert")).toHaveTextContent("sites have changed");
    });

    it("warns that an archived client's site is still scanned, and can stop it", async () => {
      const panel = await open("Old Ltd");
      expect(screen.getByText("Still monitored: old.test")).toBeInTheDocument();
      fireEvent.click(within(panel).getByRole("button", { name: "Stop monitoring" }));
      fireEvent.click(within(panel).getByRole("button", { name: "Yes, stop monitoring for Old Ltd" }));
      await waitFor(() => expect(sent("POST").map((c) => [c.url, c.body])).toEqual([["/api/clients/c-old/handover", { hosts: ["old.test"] }]]));
    });

    it("has nothing to stop for an archived client with no monitored sites, only records", async () => {
      const panel = await open("Gone Ltd");
      expect(within(panel).getByRole("button", { name: "Download findings" })).toBeInTheDocument();
      expect(within(panel).queryByRole("button", { name: /stop/i })).toBeNull();
    });

    it("isn't offered on a team's account", async () => {
      replies["GET /api/clients?account=o1"] = { body: ANSWER };
      render(<ClientsPanel token="t" account="o1" />);
      await card("Garage");
      expect(screen.queryByRole("button", { name: /hand over/i })).toBeNull();
      expect(screen.getByText("Still monitored: old.test")).toBeInTheDocument();
    });
  });

  it("says when the list couldn't be loaded, not that there are no clients", async () => {
    replies["GET /api/clients"] = { status: 500, body: { error: "Could not load your clients. Try again." } };
    render(<ClientsPanel token="t" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load your clients");
    expect(screen.queryByText(/Add your first client/)).toBeNull();
  });

  it("explains itself before there are any clients", async () => {
    replies["GET /api/clients"].body = { clients: [], archived: [], unassigned: [site("spare.test")], softwareKnown: true };
    render(<ClientsPanel token="t" />);
    expect(await screen.findByText("Add your first client")).toBeInTheDocument();
  });
});
