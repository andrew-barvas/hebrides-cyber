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
    fetchMock.mockResolvedValue(reply(200, { lists: [list] }));
    render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/1 of the 3 parts checked has known flaws/)).toBeInTheDocument();
    expect(screen.getByText(/One flaw is being exploited/)).toBeInTheDocument();
    expect(screen.getByText(/fixed in 2/)).toBeInTheDocument();
    expect(screen.getByText("Not checked: 2 don't say exactly what they are.")).toBeInTheDocument();
  });

  it("never reads a check that hasn't worked as all clear", async () => {
    fetchMock.mockResolvedValue(reply(200, { lists: [{ ...list, result: null, checked_at: null, check_failed_at: "2026-12-27T10:00:00Z" }, { ...list, id: "l2", name: "Old", check_failed_at: "2026-12-28T10:00:00Z" }] }));
    render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/doesn't mean the parts are safe/)).toBeInTheDocument();
    expect(screen.queryByText(/No known flaws/)).toBeNull();
    expect(screen.getByText(/couldn't be completed. This is the result from/)).toBeInTheDocument();
  });

  it("reads the file here and sends only names and versions", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { lists: [] })).mockResolvedValueOnce(reply(201, { list }));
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
    fetchMock.mockResolvedValue(reply(200, { lists: [] }));
    render(<SoftwareLists token="t" />);
    fireEvent.change(screen.getByLabelText("Parts list"), { target: { files: [file("<bom/>")] } });
    expect(await screen.findByRole("alert")).toHaveTextContent("isn't a JSON file");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("asks before deleting", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { lists: [list] })).mockResolvedValueOnce(reply(204, null));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete Till" }));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Delete Till for good" }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Till" })).toBeNull());
    expect(fetchMock.mock.calls[1]).toEqual(["/api/threats/software/l1", expect.objectContaining({ method: "DELETE" })]);
  });

  it("says when the lists can't be loaded, and when a check can't be run", async () => {
    fetchMock.mockResolvedValueOnce(reply(500, {}));
    const { unmount } = render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
    unmount();
    fetchMock.mockResolvedValueOnce(reply(200, { lists: [list] })).mockResolvedValueOnce(reply(429, { error: "Too many checks. Try again later." }));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Check Till again" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Too many checks");
  });

  const said = { id: "s1", list_id: "l1", ecosystem: "npm", part: "a", version: "1", flaw_id: "GHSA-1", justification: "component_not_present", detail: "Only in the test build", review_on: "2099-01-31", exploited_when_set: true, updated_at: "" };

  it("sets a flaw aside with a reason and a date, without calling it fixed", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { lists: [list], statements: [] })).mockResolvedValueOnce(reply(200, { statement: said }));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Doesn't affect us: CVE-2026-1 in a 1" }));
    expect(screen.getByText(/already being used in attacks, so be sure/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Why it doesn't affect you"), { target: { value: "component_not_present" } });
    fireEvent.change(screen.getByLabelText("How you know"), { target: { value: "Only in the test build" } });
    expect(screen.getByLabelText("Look at it again by")).not.toHaveValue("");
    fireEvent.click(screen.getByRole("button", { name: "Set it aside" }));
    expect(await screen.findByText(/Every known flaw in the 3 parts checked is one you said doesn't affect you/)).toBeInTheDocument();
    expect(screen.queryByText(/No known flaws|One flaw is being exploited/)).toBeNull();
    expect(screen.getByText(/Set aside until 31 Jan 2099/)).toBeInTheDocument();
    const [url, sent] = fetchMock.mock.calls[1];
    expect([url, sent.method]).toEqual(["/api/threats/software/l1/flaws", "PUT"]);
    expect(JSON.parse(sent.body)).toMatchObject({ e: "npm", n: "a", v: "1", flaw: "GHSA-1", justification: "component_not_present" });
  });

  it("counts it again when withdrawn", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { lists: [list], statements: [said] })).mockResolvedValueOnce(reply(204, null));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Count again CVE-2026-1 in a 1" }));
    expect(await screen.findByText(/1 of the 3 parts checked has known flaws/)).toBeInTheDocument();
  });

  it("says why an old answer no longer holds", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { lists: [list], statements: [{ ...said, exploited_when_set: false }] }));
    const { unmount } = render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/Used in attacks since you said/)).toBeInTheDocument();
    expect(screen.getByText(/One flaw is being exploited/)).toBeInTheDocument();
    unmount();
    fetchMock.mockResolvedValueOnce(reply(200, { lists: [list], statements: [{ ...said, review_on: "2020-01-31" }] }));
    render(<SoftwareLists token="t" />);
    expect(await screen.findByText(/to be looked at again by 31 Jan 2020/)).toBeInTheDocument();
  });

  it("keeps the form open, and the flaw counted, when saving fails", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { lists: [list], statements: [] })).mockResolvedValueOnce(reply(409, { error: "Reload the page." }));
    render(<SoftwareLists token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: /Doesn't affect us/ }));
    fireEvent.submit(screen.getByRole("form"));
    expect(await screen.findByRole("alert")).toHaveTextContent("Reload the page.");
    expect(screen.getByText(/1 of the 3 parts checked has known flaws/)).toBeInTheDocument();
  });
});
