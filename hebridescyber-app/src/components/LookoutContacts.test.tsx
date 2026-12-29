import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { LookoutContacts } from "./LookoutContacts";

const ann = { id: "c1", name: "Ann", role: "Director", email: "ann@firm.test", phone: "01851 700000", gets_reports: true, urgent_order: 1 };
const fetchMock = vi.fn();
const reply = (status: number, body: unknown = null) => ({ ok: status < 400, status, json: async () => body });
const sent = (n: number) => {
  const [url, init] = fetchMock.mock.calls[n] as [string, { method: string; body?: string }];
  return { url, method: init.method, body: init.body ? (JSON.parse(init.body) as unknown) : undefined };
};
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("LookoutContacts", () => {
  it("lists who gets reports and who is rung, and promises no response time", async () => {
    fetchMock.mockResolvedValue(reply(200, { contacts: [ann, { ...ann, id: "c2", name: "Bob", gets_reports: false, urgent_order: null }] }));
    render(<LookoutContacts token="t" />);
    expect(await screen.findByText("Emailed when a report is ready. Ring 1st.")).toBeInTheDocument();
    expect(screen.getByText("Not emailed about reports. Not on the call list.")).toBeInTheDocument();
    expect(screen.getByText(/can't promise when we'd ring/)).toBeInTheDocument();
  });

  it("says when the list couldn't be loaded, and doesn't offer to add to it", async () => {
    fetchMock.mockResolvedValue(reply(500, { error: "x" }));
    render(<LookoutContacts token="t" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("couldn't be loaded");
    expect(screen.queryByText(/Nobody listed yet/)).toBeNull();
    expect(screen.queryByRole("button", { name: "Add a contact" })).toBeNull();
  });

  it("adds a contact, after checking the details here", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { contacts: [ann] })).mockResolvedValueOnce(reply(201, { contact: { ...ann, id: "c2", name: "Bob", urgent_order: 2 } }));
    render(<LookoutContacts token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Add a contact" }));
    expect(screen.getByLabelText("Name")).toHaveFocus();
    expect(within(screen.getByLabelText("Urgent calls")).queryByRole("option", { name: "Ring 1st" })).toBeNull();
    type("Name", "Bob");
    type("Urgent calls", "2");
    type("Email", "bob@firm.test");
    fireEvent.click(screen.getByRole("button", { name: "Save contact" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Add a phone number");
    expect(fetchMock).toHaveBeenCalledTimes(1);

    type("Phone", "01851 700001");
    fireEvent.click(screen.getByRole("button", { name: "Save contact" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Bob is saved.");
    expect(sent(1)).toEqual({ url: "/api/lookout/contacts", method: "POST", body: { name: "Bob", role: "", email: "bob@firm.test", phone: "01851 700001", gets_reports: true, urgent_order: 2 } });
    expect(screen.queryByRole("form")).toBeNull();
    await waitFor(() => expect(screen.getByRole("button", { name: "Add a contact" })).toHaveFocus());
  });

  it("edits a contact, and keeps the form open when the server says no", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { contacts: [ann] })).mockResolvedValueOnce(reply(409, { error: "Someone else already has that place." }));
    render(<LookoutContacts token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Edit Ann" }));
    expect(screen.getByLabelText("Urgent calls")).toHaveValue("1");
    type("Role (optional)", "Owner");
    fireEvent.click(screen.getByRole("button", { name: "Save contact" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Someone else already has that place.");
    expect(sent(1)).toMatchObject({ url: "/api/lookout/contacts/c1", method: "PUT", body: { role: "Owner" } });
    expect(screen.getByRole("form", { name: "Edit a contact" })).toBeInTheDocument();
  });

  it("asks before removing someone", async () => {
    fetchMock.mockResolvedValueOnce(reply(200, { contacts: [ann] })).mockResolvedValueOnce(reply(204));
    render(<LookoutContacts token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Remove Ann" }));
    expect(fetchMock).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Yes, remove Ann" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Ann is removed.");
    expect(sent(1)).toMatchObject({ url: "/api/lookout/contacts/c1", method: "DELETE" });
    expect(screen.getByText(/Nobody listed yet/)).toBeInTheDocument();
  });

  it("stops at the most an account can list", async () => {
    fetchMock.mockResolvedValue(reply(200, { contacts: Array.from({ length: 10 }, (_, i) => ({ ...ann, id: `c${i}`, urgent_order: null })) }));
    render(<LookoutContacts token="t" />);
    expect(await screen.findByText(/most you can list/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add a contact" })).toBeNull();
  });
});
