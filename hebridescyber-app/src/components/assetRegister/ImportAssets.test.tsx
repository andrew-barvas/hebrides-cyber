import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import ImportAssets from "./ImportAssets";

const cells = { kind: "", your_name: "", owner: "", criticality: "", environment: "", notes: "", model: "", version: "", quantity: "" };
const planned = (line: number, name: string, outcome: string, more: Record<string, unknown> = {}) => ({ row: { line, name, ...cells }, outcome, changes: [], reason: null, ...more });
const fetchMock = vi.fn();
const answer = (body: unknown, status = 200) => fetchMock.mockResolvedValueOnce({ ok: status < 400, status, json: async () => body });
const csv = (name = "kit.csv") => new File(["Name\nNAS\n"], name, { type: "text/csv" });
const sent = (n: number) => JSON.parse(fetchMock.mock.calls[n][1].body);

function show(account = "") {
  const onSaved = vi.fn();
  render(<ImportAssets token="t" account={account} onSaved={onSaved} onClose={vi.fn()} />);
  return { onSaved, user: userEvent.setup({ applyAccept: false }), input: screen.getByLabelText(/Spreadsheet/) };
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

describe("ImportAssets", () => {
  it("shows what would change, then saves only those rows", async () => {
    const { user, input, onSaved } = show("team-owner");
    answer({
      rows: [
        planned(2, "shop.example", "update", { changes: [{ field: "Criticality", from: "Normal", to: "High" }] }),
        planned(3, "NAS", "add"),
        planned(4, "same.example", "same"),
        planned(5, "new.example", "problem", { reason: "Add it as a site to monitor first." }),
      ],
      ignored: ["Serial"],
    });
    await user.upload(input, csv());
    expect(await screen.findByText(/1 will change, 1 will be added, 1 already match and 1 can't be saved/)).toBeInTheDocument();
    expect(screen.getByText(/Criticality: Normal → High/)).toBeInTheDocument();
    expect(screen.getByText("Add it as a site to monitor first.")).toBeInTheDocument();
    expect(screen.getByText(/Columns we don't use: Serial/)).toBeInTheDocument();
    expect(fetchMock.mock.calls[0][0]).toBe("/api/asset-register/import?account=team-owner");
    expect(onSaved).not.toHaveBeenCalled();

    answer({ results: [{ line: 2, name: "shop.example", outcome: "updated", reason: null }, { line: 3, name: "NAS", outcome: "problem", reason: "Couldn't be saved." }] });
    await user.click(screen.getByRole("button", { name: "Save 2 rows" }));
    expect(await screen.findByText("1 row saved.")).toBeInTheDocument();
    expect(screen.getByText(/Row 3, NAS: Couldn't be saved/)).toBeInTheDocument();
    expect(sent(1).rows.map((r: { line: number }) => r.line)).toEqual([2, 3]);
    expect(onSaved).toHaveBeenCalledOnce();
  });

  it("saves a long list in parts and says how far it got when one fails", async () => {
    const { user, input, onSaved } = show();
    answer({ rows: Array.from({ length: 30 }, (_, i) => planned(i + 2, `kit ${i}`, "add")), ignored: [] });
    await user.upload(input, csv());
    answer({ results: Array.from({ length: 25 }, (_, i) => ({ line: i + 2, name: `kit ${i}`, outcome: "added", reason: null })) });
    answer({ error: "Could not save these rows." }, 500);
    await user.click(await screen.findByRole("button", { name: "Save 30 rows" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not save these rows. 25 rows of 30 had been dealt with.");
    expect([sent(1).rows.length, sent(2).rows.length]).toEqual([25, 5]);
    expect(onSaved).toHaveBeenCalledOnce();
  });

  it("offers no save when nothing would change, and explains a file it can't use", async () => {
    const { user, input } = show();
    await user.upload(input, csv("kit.pdf"));
    expect(await screen.findByRole("alert")).toHaveTextContent(".xlsx or .csv");
    expect(fetchMock).not.toHaveBeenCalled();
    answer({ error: "We couldn't find a column called Name." }, 400);
    await user.upload(input, csv());
    expect(await screen.findByText(/couldn't find a column called Name/)).toBeInTheDocument();
    answer({ rows: [planned(2, "same.example", "same")], ignored: [] });
    await user.upload(input, csv());
    expect(await screen.findByText(/nothing to save/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Save/ })).not.toBeInTheDocument();
  });
});
