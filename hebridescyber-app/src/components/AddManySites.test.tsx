import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";

const m = vi.hoisted(() => ({ user: vi.fn(), insert: vi.fn() }));
vi.mock("@/lib/supabaseClient", () => ({ supabase: { auth: { getUser: m.user }, from: () => ({ insert: m.insert }) } }));
import { AddManySites } from "./AddManySites";

const onAdded = vi.fn();
const onDone = vi.fn(async () => {});
const show = (room: number | null = 10) => render(<AddManySites existing={["https://old.example"]} room={room} onAdded={onAdded} onDone={onDone} />);
const box = () => screen.getByLabelText("Sites, one on each line") as HTMLTextAreaElement;
const check = (text: string) => {
  fireEvent.change(box(), { target: { value: text } });
  fireEvent.click(screen.getByText("Check the list"));
};

beforeEach(() => {
  m.user.mockReset().mockResolvedValue({ data: { user: { id: "me" } } });
  m.insert.mockReset().mockResolvedValue({ error: null });
  onAdded.mockClear();
  onDone.mockClear();
});

describe("AddManySites", () => {
  it("adds nothing until the list has been seen and accepted", async () => {
    show();
    check("a.example\nold.example\nnonsense");
    const rows = within(screen.getByRole("list", { name: "What will happen", hidden: true })).getAllByRole("listitem", { hidden: true });
    expect(rows.map((r) => r.textContent)).toEqual(["https://a.exampleWill be added", "https://old.exampleAlready on your list", "nonsenseNot a site address"]);
    expect(screen.getByText(/doesn't prove it's yours/)).toBeInTheDocument();
    expect(m.insert).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("Add 1 site"));
    expect(await screen.findByText("1 site added.")).toBeInTheDocument();
    expect(m.insert.mock.calls).toEqual([[{ owner: "me", target_url: "https://a.example" }]]);
    expect(onAdded.mock.calls).toEqual([["https://a.example"]]);
    expect(onDone).toHaveBeenCalledTimes(1);
  });

  it("gives the sites it added, and no others, to the client chosen", async () => {
    const save = vi.fn(async () => null as string | null);
    m.insert.mockResolvedValueOnce({ error: null }).mockResolvedValueOnce({ error: { code: "23505", message: "no" } });
    render(<AddManySites existing={[]} room={10} onAdded={onAdded} onDone={onDone} clients={[{ id: "c1", name: "Bakery" }]} chooseClient={save} />);
    fireEvent.change(screen.getByLabelText("Client for these sites"), { target: { value: "c1" } });
    check("a.example\nb.example");
    fireEvent.click(screen.getByText("Add 2 sites"));
    expect(await screen.findByText("1 site added.")).toBeInTheDocument();
    expect(save.mock.calls).toEqual([[["https://a.example"], "c1"]]);
  });

  it("says when the sites were added but not given to the client", async () => {
    render(<AddManySites existing={[]} room={10} onAdded={onAdded} onDone={onDone} clients={[{ id: "c1", name: "Bakery" }]} chooseClient={async () => "Something went wrong. Try again."} />);
    fireEvent.change(screen.getByLabelText("Client for these sites"), { target: { value: "c1" } });
    check("a.example");
    fireEvent.click(screen.getByText("Add 1 site"));
    expect(await screen.findByText(/weren't given to Bakery/)).toBeInTheDocument();
    expect(screen.getByText("1 site added.")).toBeInTheDocument();
  });

  it("drops the preview when the list is changed", () => {
    show();
    check("a.example");
    fireEvent.change(box(), { target: { value: "b.example" } });
    expect(screen.queryByText("Add 1 site")).toBeNull();
  });

  it("stops at the plan's limit and keeps the rest to try again", async () => {
    m.insert.mockResolvedValueOnce({ error: null }).mockResolvedValue({ error: { code: "42501", message: "row-level security" } });
    show(null);
    check("a.example\nb.example\nc.example");
    fireEvent.click(screen.getByText("Add 3 sites"));
    expect(await screen.findByText(/2 sites weren't added because your plan's limit was reached/)).toBeInTheDocument();
    expect(m.insert).toHaveBeenCalledTimes(2);
    expect(box().value).toBe("https://b.example\nhttps://c.example");
    expect(screen.queryByText(/row-level/)).toBeNull();
  });

  it("runs once however often the button is clicked, and keeps the keyboard's place", async () => {
    show();
    check("a.example");
    expect(screen.getByRole("status", { hidden: true })).toHaveTextContent("1 of 1 would be added.");
    const button = screen.getByText("Add 1 site");
    fireEvent.click(button);
    fireEvent.click(button);
    expect(await screen.findByText("1 site added.")).toBeInTheDocument();
    expect(m.insert).toHaveBeenCalledTimes(1);
  });

  it("carries on past one that failed", async () => {
    m.insert.mockResolvedValueOnce({ error: { code: "XX000", message: "down" } });
    show();
    check("a.example\nb.example");
    fireEvent.click(screen.getByText("Add 2 sites"));
    expect(await screen.findByText("1 site added.")).toBeInTheDocument();
    expect(box().value).toBe("https://a.example");
  });

  it("says so, and adds nothing, when it can't tell who is signed in", async () => {
    m.user.mockResolvedValue({ data: { user: null } });
    show();
    check("a.example");
    fireEvent.click(screen.getByText("Add 1 site"));
    expect(await screen.findByText(/Nothing was added/)).toBeInTheDocument();
    expect(m.insert).not.toHaveBeenCalled();
  });

  it("reads a chosen file, and refuses one that is too big", async () => {
    show();
    const pick = (file: File) => fireEvent.change(screen.getByLabelText("Choose a CSV file of sites"), { target: { files: [file] } });
    const good = new File(["x"], "sites.csv");
    Object.defineProperty(good, "text", { value: async () => "Client,Site\nAcme,acme.example" });
    pick(good);
    await waitFor(() => expect(box().value).toContain("acme.example"));
    const big = new File(["x"], "big.csv");
    Object.defineProperty(big, "size", { value: 2_000_000 });
    pick(big);
    expect(await screen.findByText(/too big/)).toBeInTheDocument();
    expect(box().value).toContain("acme.example");
  });
});
