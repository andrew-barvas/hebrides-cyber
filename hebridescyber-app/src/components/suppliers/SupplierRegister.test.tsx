import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { Supplier } from "@/lib/suppliers/types";
import SupplierRegister from "./SupplierRegister";

const json = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body }) as unknown as Response;
const supplier = (over: Partial<Supplier>): Supplier => ({ id: "s1", name: "Acme IT", service: "IT support", reaches: ["systems"], importance: "high", contract_terms: true, certificates: [{ name: "ISO 27001", expiresOn: "2099-01-01" }], notes: null, last_reviewed_on: "2026-01-05", review_every_months: 12, next_review_on: "2099-01-05", ...over });

let list: Supplier[];
let fetchMock: ReturnType<typeof vi.fn>;
const sent = (method: string) => fetchMock.mock.calls.filter((c) => c[1]?.method === method).map((c) => [c[0], c[1].body ? JSON.parse(String(c[1].body)) : null]);

beforeEach(() => {
  list = [supplier({ id: "s2", name: "Zed Payroll", importance: "low", certificates: [], last_reviewed_on: null, next_review_on: null }), supplier({}), supplier({ id: "s3", name: "Old Host", importance: "medium", next_review_on: "2026-02-01" })];
  fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === "GET") return json(200, { suppliers: list, enabled: true });
    if (init?.method === "POST") return json(201, { supplier: supplier({ id: "new", ...JSON.parse(String(init.body)) }) });
    if (init?.method === "PATCH") return json(200, { supplier: { ...list.find((s) => url.endsWith(s.id)), ...JSON.parse(String(init.body)), next_review_on: "2099-01-01" } });
    return json(200, { ok: true });
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});
const card = (name: string) => screen.getByRole("heading", { name }).closest("li") as HTMLElement;

describe("SupplierRegister", () => {
  it("lists the ones you depend on most first, and can show only those needing a look", async () => {
    render(<SupplierRegister token="tok" />);
    await screen.findByText("Acme IT");
    expect(screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual(["Acme IT", "Old Host", "Zed Payroll"]);
    expect(within(card("Zed Payroll")).getByText("Not reviewed yet")).toBeInTheDocument();
    expect(within(card("Old Host")).getByText("Review due 1 February 2026")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Needs a look (1)"));
    expect(screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent)).toEqual(["Old Host"]);
  });

  it("adds a supplier", async () => {
    list = [];
    render(<SupplierRegister token="tok" />);
    expect(await screen.findByText("No suppliers yet")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Add a supplier" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: " Acme " } });
    fireEvent.click(screen.getByLabelText("Personal data"));
    fireEvent.change(screen.getByLabelText("Does the contract cover security and data protection?"), { target: { value: "no" } });
    fireEvent.click(screen.getByRole("button", { name: "Add a certificate" }));
    fireEvent.change(screen.getByLabelText("Certificate 1"), { target: { value: "SOC 2" } });
    fireEvent.change(screen.getByLabelText("Certificate 1 runs out"), { target: { value: "2027-09-01" } });
    fireEvent.click(screen.getByRole("button", { name: "Add a certificate" }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("heading", { name: "Acme" })).toBeInTheDocument();
    expect(sent("POST")).toEqual([["/api/suppliers", { name: "Acme", service: null, reaches: ["personal_data"], importance: "medium", contract_terms: false, certificates: [{ name: "SOC 2", expiresOn: "2027-09-01" }], notes: null, last_reviewed_on: null, review_every_months: 12 }]]);
  });

  it("sends only what the form changed", async () => {
    render(<SupplierRegister token="tok" />);
    await screen.findByText("Acme IT");
    fireEvent.click(within(card("Acme IT")).getByRole("button", { name: "Edit" }));
    fireEvent.change(screen.getByLabelText("Notes"), { target: { value: "Ask for the new report" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Ask for the new report", { selector: "p" })).toBeInTheDocument();
    expect(sent("PATCH")).toEqual([["/api/suppliers/s1", { name: "Acme IT", notes: "Ask for the new report" }]]);
  });

  it("records a review, and removes one only when you're sure", async () => {
    render(<SupplierRegister token="tok" />);
    await screen.findByText("Acme IT");
    fireEvent.click(within(card("Old Host")).getByRole("button", { name: "Reviewed today" }));
    await waitFor(() => expect(screen.queryByText("Review due 1 February 2026")).not.toBeInTheDocument());
    expect(sent("PATCH")).toEqual([["/api/suppliers/s3", { last_reviewed_on: new Date().toISOString().slice(0, 10) }]]);

    const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValue(true);
    fireEvent.click(within(card("Zed Payroll")).getByRole("button", { name: "Remove" }));
    expect(sent("DELETE")).toEqual([]);
    fireEvent.click(within(card("Zed Payroll")).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(screen.queryByText("Zed Payroll")).not.toBeInTheDocument());
    confirm.mockRestore();
  });

  it("keeps the form and says why when a save fails, and says when it can't load or isn't set up", async () => {
    const view = render(<SupplierRegister token="tok" />);
    await screen.findByText("Acme IT");
    fireEvent.click(screen.getByRole("button", { name: "Add a supplier" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Acme" } });
    fetchMock.mockResolvedValueOnce(json(500, { error: "It broke." }));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("It broke.")).toBeInTheDocument();
    expect(screen.getByLabelText("Name")).toHaveValue("Acme");
    view.unmount();

    fetchMock.mockResolvedValueOnce(json(500, {}));
    const second = render(<SupplierRegister token="tok" />);
    expect(await screen.findByText("Request failed (500).")).toBeInTheDocument();
    second.unmount();
    fetchMock.mockResolvedValueOnce(json(200, { suppliers: [], enabled: false }));
    render(<SupplierRegister token="tok" />);
    expect(await screen.findByText("Not available yet")).toBeInTheDocument();
  });
});
