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
});
