import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

vi.mock("@/lib/auth", () => ({ getSession: vi.fn().mockResolvedValue({ access_token: "t" }) }));
import type { ClientRecords as Records } from "@/lib/clientGroups";
import { ClientRecords, SiteClient } from "./ClientRecords";

const client = (id: string, name: string, archived = false) => ({ id, name, contactName: null, contactEmail: null, archived });
const records: Records = { canEdit: true, clients: [client("c1", "Acme"), client("c2", "Old Co", true)], sites: { s1: "c1" } };
const fetchMock = vi.fn();
const onChange = vi.fn();
const sent = () => fetchMock.mock.calls.map(([, init]) => [init.method, JSON.parse(init.body)]);

beforeEach(() => {
  fetchMock.mockReset().mockResolvedValue({ ok: true, json: async () => ({}) });
  onChange.mockReset().mockResolvedValue(undefined);
  vi.stubGlobal("fetch", fetchMock);
});

describe("ClientRecords", () => {
  it("adds a client and empties the form", async () => {
    render(<ClientRecords records={{ canEdit: true, clients: [], sites: {} }} onChange={onChange} />);
    fireEvent.change(screen.getByLabelText("Client name"), { target: { value: "Acme" } });
    fireEvent.click(screen.getByRole("button", { name: "Add client", hidden: true }));
    await waitFor(() => expect(onChange).toHaveBeenCalled());
    expect(sent()).toEqual([["POST", { name: "Acme", contactName: "", contactEmail: "" }]]);
    await waitFor(() => expect(screen.getByLabelText("Client name")).toHaveValue(""));
  });

  it("keeps what was typed when it didn't save, and says why", async () => {
    fetchMock.mockResolvedValue({ ok: false, json: async () => ({ error: "You already have a client with that name." }) });
    render(<ClientRecords records={records} onChange={onChange} />);
    fireEvent.change(screen.getByLabelText("Client name"), { target: { value: "Acme" } });
    fireEvent.click(screen.getByRole("button", { name: "Add client", hidden: true }));
    expect(await screen.findByText("You already have a client with that name.")).toBeInTheDocument();
    expect(screen.getByLabelText("Client name")).toHaveValue("Acme");
    expect(onChange).not.toHaveBeenCalled();
  });

  it("archives, restores and, once confirmed, deletes", async () => {
    render(<ClientRecords records={records} onChange={onChange} />);
    const press = (name: string) => fireEvent.click(screen.getByRole("button", { name, hidden: true }));
    press("Archive Acme");
    await waitFor(() => expect(onChange).toHaveBeenCalledTimes(1));
    press("Restore Old Co");
    await waitFor(() => expect(onChange).toHaveBeenCalledTimes(2));
    press("Delete Acme");
    expect(fetchMock).toHaveBeenCalledTimes(2);
    press("Delete client");
    await waitFor(() => expect(onChange).toHaveBeenCalledTimes(3));
    expect(sent()).toEqual([["PATCH", { clientId: "c1", archived: true }], ["PATCH", { clientId: "c2", archived: false }], ["DELETE", { clientId: "c1" }]]);
  });

  it("shows nothing below Agency with no clients, and only deleting with some", () => {
    const { container, rerender } = render(<ClientRecords records={{ canEdit: false, clients: [], sites: {} }} onChange={onChange} />);
    expect(container).toBeEmptyDOMElement();
    rerender(<ClientRecords records={{ ...records, canEdit: false }} onChange={onChange} />);
    expect(screen.queryByLabelText("Client name")).toBeNull();
    expect(screen.queryByRole("button", { name: "Edit Acme", hidden: true })).toBeNull();
    expect(screen.getByRole("button", { name: "Delete Acme", hidden: true })).toBeInTheDocument();
  });
});

describe("SiteClient", () => {
  const options = () => screen.getAllByRole("option").map((o) => o.textContent);

  it("moves a site to a client, and back to none", async () => {
    const { rerender } = render(<SiteClient siteId="s2" targetUrl="https://b.test" records={records} onChange={onChange} />);
    expect(options()).toEqual(["None", "Acme"]);
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "c1" } });
    await waitFor(() => expect(onChange).toHaveBeenCalledTimes(1));
    rerender(<SiteClient siteId="s1" targetUrl="https://a.test" records={records} onChange={onChange} />);
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "" } });
    await waitFor(() => expect(onChange).toHaveBeenCalledTimes(2));
    expect(sent()).toEqual([["PUT", { siteId: "s2", clientId: "c1" }], ["PUT", { siteId: "s1", clientId: null }]]);
  });

  it("offers an archived client only to a site that has it, and nothing with no clients", () => {
    const { container, rerender } = render(<SiteClient siteId="s1" targetUrl="https://a.test" records={{ ...records, sites: { s1: "c2" } }} onChange={onChange} />);
    expect(options()).toEqual(["None", "Acme", "Old Co (archived)"]);
    rerender(<SiteClient siteId="s1" targetUrl="https://a.test" records={{ canEdit: true, clients: [], sites: {} }} onChange={onChange} />);
    expect(container).toBeEmptyDOMElement();
  });
});
