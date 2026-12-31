import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

const { prepare } = vi.hoisted(() => ({ prepare: vi.fn() }));
vi.mock("@/lib/screenshotPrep", () => ({ prepareScreenshot: prepare }));
import { FindingFiles } from "./FindingFiles";

const file = (over: object = {}) => ({ id: "f1", name: "change-request.pdf", size: 1536, createdAt: "2026-12-30T10:00:00Z", addedByEmail: "dev@shop.example", canDelete: true, ...over });
const fetchMock = vi.fn();
const counted = vi.fn();
let listed: object;
const answer = (body: unknown, ok = true) => ({ ok, status: ok ? 200 : 400, json: async () => body, blob: async () => new Blob(["x"]) });

beforeEach(() => {
  listed = { available: true, canAct: true, items: [file()] };
  counted.mockReset();
  prepare.mockReset();
  fetchMock.mockReset().mockImplementation(async (_url: string, init?: RequestInit) => (init?.method === "POST" ? answer({ item: file({ id: "f2", name: "firewall.log" }) }) : init?.method === "DELETE" ? answer({ deleted: 1 }) : answer(listed)));
  vi.stubGlobal("fetch", fetchMock);
});

const show = (account?: string) => render(<FindingFiles token="t" account={account} host="shop.example" checkId="headers.csp" title="No CSP" onCountChange={counted} />);
const choose = (...chosen: File[]) => fireEvent.change(screen.getByLabelText("Attach a file"), { target: { files: chosen } });
const posts = () => fetchMock.mock.calls.filter(([, i]) => i?.method === "POST").map(([, i]) => JSON.parse(i.body));

describe("FindingFiles", () => {
  it("lists each file with who added it and how big it is", async () => {
    show("o1");
    expect(await screen.findByRole("button", { name: "Download change-request.pdf" })).toBeInTheDocument();
    expect(screen.getByText(/2 KB/)).toHaveTextContent("dev@shop.example");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/findings/files?host=shop.example&checkId=headers.csp&account=o1");
  });

  it("attaches a text file as it is", async () => {
    show("o1");
    await screen.findByRole("button", { name: "Download change-request.pdf" });
    choose(new File(["rule added"], "firewall.log", { type: "" }));
    expect(await screen.findByRole("button", { name: "Download firewall.log" })).toBeInTheDocument();
    expect(posts()).toEqual([{ targetHost: "shop.example", checkId: "headers.csp", account: "o1", name: "firewall.log", dataUrl: expect.stringMatching(/;base64,cnVsZSBhZGRlZA==$/) }]);
    expect(counted).toHaveBeenLastCalledWith(2);
    expect(prepare).not.toHaveBeenCalled();
  });

  it("redraws a picture first, and says so when it can't", async () => {
    prepare.mockResolvedValueOnce({ ok: true, dataUrl: "data:image/jpeg;base64,AAAA" }).mockResolvedValueOnce({ ok: false, error: "That file couldn't be read as a picture." });
    show();
    await screen.findByRole("button", { name: "Download change-request.pdf" });
    choose(new File(["x"], "screen.PNG"));
    await waitFor(() => expect(posts()).toMatchObject([{ name: "screen.PNG", dataUrl: "data:image/jpeg;base64,AAAA" }]));
    await screen.findByText("File attached.");
    choose(new File(["x"], "broken.png"));
    expect(await screen.findByText("That file couldn't be read as a picture.")).toBeInTheDocument();
    expect(posts()).toHaveLength(1);
  });

  it("doesn't send one that is too big", async () => {
    show();
    await screen.findByRole("button", { name: "Download change-request.pdf" });
    choose(new File([new Uint8Array(2 * 1024 * 1024 + 1)], "big.log"));
    expect(await screen.findByText("A file can be 2 MB at most.")).toBeInTheDocument();
    expect(posts()).toEqual([]);
  });

  it("asks before deleting, and offers it only where it is allowed", async () => {
    listed = { available: true, canAct: true, items: [file(), file({ id: "f3", name: "theirs.pdf", canDelete: false })] };
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Delete change-request.pdf" }));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("button", { name: "Delete theirs.pdf" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Yes, delete change-request.pdf" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Download change-request.pdf" })).not.toBeInTheDocument());
    expect(fetchMock.mock.calls[1]).toEqual(["/api/findings/files?id=f1", expect.objectContaining({ method: "DELETE" })]);
  });

  it("shows why a file wasn't saved", async () => {
    show();
    await screen.findByRole("button", { name: "Download change-request.pdf" });
    fetchMock.mockResolvedValueOnce(answer({ error: "Attaching files is on the Pro plan and above." }, false));
    choose(new File(["x"], "a.txt"));
    expect(await screen.findByText("Attaching files is on the Pro plan and above.")).toBeInTheDocument();
  });

  it("lets a viewer download but not attach, and hides itself before the migration", async () => {
    listed = { available: true, canAct: false, items: [] };
    const { unmount } = show();
    expect(await screen.findByText("No files yet.")).toBeInTheDocument();
    expect(screen.queryByLabelText("Attach a file")).not.toBeInTheDocument();
    unmount();
    listed = { available: false, canAct: false, items: [] };
    const { container } = show();
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });

  it("says when the list couldn't be loaded, rather than that there is none", async () => {
    fetchMock.mockResolvedValueOnce(answer({ error: "Could not load the files. Try again." }, false));
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the files.");
    expect(screen.queryByText("No files yet.")).not.toBeInTheDocument();
  });
});
