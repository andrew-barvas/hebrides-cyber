import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { SoftwareLists } from "./SoftwareLists";

const skipped = { unidentified: 2, noVersion: 0, unsupported: 0, overLimit: 0 };
const flaw = { id: "GHSA-1", cves: ["CVE-2026-1"], severity: "high", exploited: true, summary: "Bad thing" };
const list = {
  id: "l1", name: "Till", format: "spdx", total_parts: 5, skipped, checked_at: "2026-12-27T10:00:00Z", check_failed_at: null, created_at: "", updated_at: "",
  result: { checked: 3, affected: [{ e: "npm", n: "a", v: "1", flaws: ["GHSA-1"], fixed: "2" }], flaws: { "GHSA-1": flaw }, exploitedKnown: true, withoutDetails: 0 },
};
const fetchMock = vi.fn();
const reply = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body });
const file = (text: string, name = "till.cdx.json") => Object.assign(new File([text], name), { text: async () => text });

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("SoftwareLists", () => {
  it("shows what has known flaws, the fix, and what wasn't checked", async () => {
    fetchMock.mockResolvedValue(reply(200, { canAct: true, lists: [list] }));
    render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/1 of the 3 parts checked has known flaws/)).toBeInTheDocument();
    expect(screen.getByText(/One flaw is being exploited/)).toBeInTheDocument();
    expect(screen.getByText(/fixed in 2/)).toBeInTheDocument();
    expect(screen.getByText("Not checked: 2 don't say exactly what they are.")).toBeInTheDocument();
  });

  it("never reads a check that hasn't worked as all clear", async () => {
    fetchMock.mockResolvedValue(reply(200, { canAct: true, lists: [{ ...list, result: null, checked_at: null, check_failed_at: "2026-12-27T10:00:00Z" }, { ...list, id: "l2", name: "Old", check_failed_at: "2026-12-28T10:00:00Z" }] }));
    render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/doesn't mean the parts are safe/)).toBeInTheDocument();
    expect(screen.queryByText(/No known flaws/)).toBeNull();
    expect(screen.getByText(/couldn't be completed. This is the result from/)).toBeInTheDocument();
  });

  it("reads the file here and sends only names and versions", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { canAct: true, lists: [] })).mockResolvedValueOnce(reply(201, { list }));
    render(<SoftwareLists token="t" />);
    await screen.findByText(/No lists yet/);
    const doc = { bomFormat: "CycloneDX", metadata: { authors: [{ email: "private@example.test" }] }, components: [{ purl: "pkg:npm/a@1", description: "secret" }] };
    fireEvent.change(screen.getByLabelText("Parts list"), { target: { files: [file(JSON.stringify(doc))] } });
    expect(await screen.findByText(/1 part to check, of 1 listed/)).toBeInTheDocument();
    expect(screen.getByLabelText("Name")).toHaveValue("till");
    fireEvent.click(screen.getByRole("button", { name: "Upload and check" }));
    expect(await screen.findByText("Till is saved and checked.")).toBeInTheDocument();
    const sent = fetchMock.mock.calls[1][1].body as string;
    expect(JSON.parse(sent)).toMatchObject({ name: "till", parts: [{ e: "npm", n: "a", v: "1" }] });
    expect(sent).not.toMatch(/private|secret/);
  });

  it("says why a file can't be used, and sends nothing", async () => {
    fetchMock.mockResolvedValue(reply(200, { canAct: true, lists: [] }));
    render(<SoftwareLists token="t" />);
    fireEvent.change(await screen.findByLabelText("Parts list"), { target: { files: [file("<bom/>")] } });
    expect(await screen.findByRole("alert")).toHaveTextContent("isn't a JSON file");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("finds a part in every list, and doesn't promise more than it knows", async () => {
    const answer = (found: object) => fetchMock.mockResolvedValueOnce(reply(200, { found }));
    fetchMock.mockResolvedValueOnce(reply(200, { canAct: true, lists: [list] }));
    render(<SoftwareLists token="t" account="acc" />);
    const box = await screen.findByLabelText("Find a part in every list");
    const find = () => fireEvent.submit(box.closest("form")!);
    fireEvent.change(box, { target: { value: "lodash 4" } });
    answer({ total: 1, incomplete: 0, lists: [{ id: "l1", name: "Shop", parts: [{ e: "npm", n: "lodash", v: "4.17.20", flawed: true }] }] });
    find();
    expect(await screen.findByText("1 match for lodash 4, in 1 list.")).toBeInTheDocument();
    expect(screen.getByText("has known flaws")).toBeInTheDocument();
    expect(fetchMock.mock.calls[1][0]).toBe("/api/threats/software?find=lodash+4&account=acc");
    answer({ total: 0, incomplete: 1, lists: [] });
    find();
    expect(await screen.findByText("No list has a part called lodash 4. 1 list had parts we couldn't read, so this can't rule it out.")).toBeInTheDocument();
    fetchMock.mockResolvedValueOnce(reply(500, {}));
    find();
    expect(await screen.findByText("The search didn't work. Try again.")).toBeInTheDocument();
  });

  it("asks before deleting", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { canAct: true, lists: [list] })).mockResolvedValueOnce(reply(204, null));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete Till" }));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Delete for good: Till" }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Till" })).toBeNull());
    expect(fetchMock.mock.calls[1]).toEqual(["/api/threats/software/l1", expect.objectContaining({ method: "DELETE" })]);
  });

  it("says when the lists can't be loaded, and when a check can't be run", async () => {
    fetchMock.mockResolvedValueOnce(reply(500, {}));
    const { unmount } = render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
    unmount();
    fetchMock.mockResolvedValueOnce(reply(200, { canAct: true, lists: [list] })).mockResolvedValueOnce(reply(429, { error: "Too many checks. Try again later." }));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Check again: Till" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Too many checks");
  });

  const said = { id: "s1", list_id: "l1", ecosystem: "npm", part: "a", version: "1", flaw_id: "GHSA-1", justification: "component_not_present", detail: "Only in the test build", review_on: "2099-01-31", exploited_when_set: true, updated_at: "" };

  it("sets a flaw aside with a reason and a date, without calling it fixed", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { canAct: true, lists: [list], statements: [] })).mockResolvedValueOnce(reply(200, { statement: said }));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Doesn't affect us: CVE-2026-1 in a 1" }));
    expect(screen.getByText(/already being used in attacks, so be sure/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Why it doesn't affect you"), { target: { value: "component_not_present" } });
    fireEvent.change(screen.getByLabelText("How you know"), { target: { value: "Only in the test build" } });
    expect(screen.getByLabelText("Look at it again by")).not.toHaveValue("");
    fireEvent.click(screen.getByRole("button", { name: "Set it aside" }));
    expect(await screen.findByText(/Every known flaw in the 3 parts checked is set aside as not affecting you/)).toBeInTheDocument();
    expect(screen.queryByText(/No known flaws|One flaw is being exploited/)).toBeNull();
    expect(screen.getByText(/Set aside until 31 Jan 2099/)).toBeInTheDocument();
    const [url, sent] = fetchMock.mock.calls[1];
    expect([url, sent.method]).toEqual(["/api/threats/software/l1/flaws", "PUT"]);
    expect(JSON.parse(sent.body)).toMatchObject({ e: "npm", n: "a", v: "1", flaw: "GHSA-1", justification: "component_not_present" });
  });

  it("counts it again when withdrawn", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { canAct: true, lists: [list], statements: [said] })).mockResolvedValueOnce(reply(204, null));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Count again CVE-2026-1 in a 1" }));
    expect(await screen.findByText(/1 of the 3 parts checked has known flaws/)).toBeInTheDocument();
  });

  it("says why an old answer no longer holds", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { canAct: true, lists: [list], statements: [{ ...said, exploited_when_set: false }] }));
    const { unmount } = render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/Used in attacks since it was set aside/)).toBeInTheDocument();
    expect(screen.getByText(/One flaw is being exploited/)).toBeInTheDocument();
    unmount();
    fetchMock.mockResolvedValueOnce(reply(200, { canAct: true, lists: [list], statements: [{ ...said, review_on: "2020-01-31" }] }));
    render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/to be looked at again by 31 Jan 2020/)).toBeInTheDocument();
  });

  it("keeps the form open, and the flaw counted, when saving fails", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { canAct: true, lists: [list], statements: [] })).mockResolvedValueOnce(reply(409, { error: "Reload the page." }));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: /Doesn't affect us/ }));
    fireEvent.submit(screen.getByRole("form"));
    expect(await screen.findByRole("alert")).toHaveTextContent("Reload the page.");
    expect(screen.getByText(/1 of the 3 parts checked has known flaws/)).toBeInTheDocument();
  });

  it("lets someone who may only read see the lists and the reasons, with nothing to press", async () => {
    fetchMock.mockResolvedValue(reply(200, { canAct: false, clients: null, lists: [list], statements: [said] }));
    render(<SoftwareLists token="t" account="o 1" />);
    expect(await screen.findByText(/Only in the test build/)).toBeInTheDocument();
    expect(screen.getByText(/can read these lists but not change them/)).toBeInTheDocument();
    // Finding a part changes nothing.
    expect(screen.queryAllByRole("button").map((b) => b.textContent)).toEqual(["Find"]);
    expect(screen.queryByLabelText("Parts list")).toBeNull();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/threats/software?account=o%201");
  });

  describe("for an agency's clients", () => {
    const clients = [{ id: "c1", name: "Bakery", archived: false }, { id: "c2", name: "Old one", archived: true }];
    const both = [{ ...list, client_id: "c1" }, { ...list, id: "l2", name: "Lift", client_id: null }];
    const page = (more: object = {}) => reply(200, { canAct: true, clients, lists: both, statements: [], ...more });

    it("shows one client's lists, from the address or the choice", async () => {
      fetchMock.mockResolvedValue(page());
      render(<SoftwareLists token="t" client="c1" />);
      expect(await screen.findByRole("region", { name: "Till" })).toBeInTheDocument();
      expect(screen.queryByRole("region", { name: "Lift" })).toBeNull();
      fireEvent.change(screen.getByLabelText("Show lists for"), { target: { value: "none" } });
      expect(screen.getByRole("region", { name: "Lift" })).toBeInTheDocument();
      expect(screen.queryByRole("region", { name: "Till" })).toBeNull();
      fireEvent.change(screen.getByLabelText("Show lists for"), { target: { value: "c2" } });
      expect(screen.getByText(/No lists here/)).toBeInTheDocument();
    });

    it("saves whose a list is, and offers no archived client", async () => {
      fetchMock.mockResolvedValueOnce(page()).mockResolvedValueOnce(reply(200, { list: { ...both[1], client_id: "c1" } }));
      render(<SoftwareLists token="t" account="o1" />);
      const choice = await screen.findByLabelText("Client for Lift");
      expect([...choice.querySelectorAll("option")].map((o) => o.textContent)).toEqual(["No client", "Bakery"]);
      fireEvent.change(choice, { target: { value: "c1" } });
      expect(await screen.findByText("Lift is now kept for Bakery.")).toBeInTheDocument();
      expect(fetchMock.mock.calls[1]).toEqual(["/api/threats/software/l2?account=o1", expect.objectContaining({ method: "PATCH", body: JSON.stringify({ clientId: "c1" }) })]);
      expect(screen.getByLabelText("Client for Lift")).toHaveValue("c1");
    });

    it("says so when it can't be saved, and keeps the old one", async () => {
      fetchMock.mockResolvedValueOnce(page()).mockResolvedValueOnce(reply(409, { error: "This client is archived." }));
      render(<SoftwareLists token="t" />);
      fireEvent.change(await screen.findByLabelText("Client for Till"), { target: { value: "" } });
      expect(await screen.findByRole("alert")).toHaveTextContent("archived");
      expect(screen.getByLabelText("Client for Till")).toHaveValue("c1");
    });

    it("asks nobody else about clients", async () => {
      fetchMock.mockResolvedValue(reply(200, { canAct: true, clients: null, lists: [list], statements: [] }));
      render(<SoftwareLists token="t" />);
      await screen.findByRole("region", { name: "Till" });
      expect(screen.queryByLabelText(/Client|Show lists for/)).toBeNull();
    });
  });
});
