import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import AssetBulkBar from "./AssetBulkBar";

const fetchMock = vi.fn();
const answer = (body: unknown, status = 200) => fetchMock.mockResolvedValueOnce({ ok: status < 400, status, json: async () => body });
const picked = (n: number) => new Map(Array.from({ length: n }, (_, i) => [`id-${i}`, `asset ${i}`]));
const sent = (n: number) => JSON.parse(fetchMock.mock.calls[n][1].body);

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

async function choose(n: number, what: string, to: string) {
  answer({ editable: ["criticality", "environment", "responsible", "status"], people: [{ id: "p1", email: "ann@shop.example", role: "admin" }] });
  const onDone = vi.fn();
  render(<AssetBulkBar token="t" account="team-owner" selected={picked(n)} onClear={vi.fn()} onDone={onDone} />);
  const user = userEvent.setup();
  await waitFor(() => expect(screen.getByRole("combobox", { name: "Change" })).toBeEnabled());
  await user.selectOptions(screen.getByRole("combobox", { name: "Change" }), what);
  await user.selectOptions(screen.getByRole("combobox", { name: "To" }), to);
  return { user, onDone };
}

describe("AssetBulkBar", () => {
  it("sends a long selection in parts, and says how many a failure left out", async () => {
    const { user, onDone } = await choose(30, "Owner", "ann@shop.example");
    answer({ results: Array.from({ length: 25 }, (_, i) => ({ id: `id-${i}`, ok: true, changed: i > 0 })) });
    answer({ error: "Too many changes." }, 429);
    await user.click(screen.getByRole("button", { name: "Change 30 assets" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Too many changes. 5 assets of 30 weren't reached.");
    expect(screen.getByRole("status")).toHaveTextContent("24 assets changed. 1 needed no change.");
    expect(fetchMock.mock.calls[1][0]).toBe("/api/asset-register/bulk?account=team-owner");
    expect(sent(1).edit).toEqual({ responsible_user: "p1" });
    expect([sent(1).ids.length, sent(2).ids.length]).toEqual([25, 5]);
    expect(onDone).toHaveBeenCalledOnce();
  });

  it("clears an owner or an environment", async () => {
    const { user } = await choose(1, "Owner", "Unassigned");
    answer({ results: [{ id: "id-0", ok: true, changed: true }] });
    await user.click(screen.getByRole("button", { name: "Change 1 asset" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(sent(1).edit).toEqual({ responsible_user: null, responsible_name: null });
    await user.selectOptions(screen.getByRole("combobox", { name: "Change" }), "Environment");
    await user.selectOptions(screen.getByRole("combobox", { name: "To" }), "Not set");
    answer({ results: [{ id: "id-0", ok: true, changed: true }] });
    await user.click(screen.getByRole("button", { name: "Change 1 asset" }));
    await waitFor(() => expect(sent(2).edit).toEqual({ environment: null }));
  });

  it("won't take more than 500", async () => {
    await choose(501, "Status", "Retired");
    expect(screen.getByText("Choose at most 500 at a time.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Change 501 assets" })).toBeDisabled();
  });
});
