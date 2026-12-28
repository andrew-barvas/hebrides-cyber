import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { SiteClients } from "@/lib/clients";
import { SiteClient } from "./SiteClient";

vi.mock("@/lib/auth", () => ({ getSession: async () => ({ access_token: "t" }) }));

const known: SiteClients = { clients: [{ id: "c1", name: "Bakery", archived: false }, { id: "c2", name: "Old Ltd", archived: true }], clientOf: { "b.test": "c1", "old.test": "c2" } };
const onChange = vi.fn(async () => {});
const fetchMock = vi.fn();
beforeEach(() => {
  onChange.mockClear();
  fetchMock.mockReset().mockResolvedValue(new Response("{}", { status: 200 }));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());
const show = (targetUrl: string) => render(<SiteClient targetUrl={targetUrl} known={known} onChange={onChange} />);

describe("SiteClient", () => {
  it("shows whose a site is and saves a change", async () => {
    show("https://b.test/");
    const choice = screen.getByLabelText("Client: https://b.test/") as HTMLSelectElement;
    expect(choice.value).toBe("c1");
    expect([...choice.options].map((o) => o.text)).toEqual(["None", "Bakery"]);
    fireEvent.change(choice, { target: { value: "" } });
    await waitFor(() => expect(onChange).toHaveBeenCalled());
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ hosts: ["b.test"], clientId: null });
  });

  it("still says so when it's an archived client's", () => {
    show("https://old.test");
    expect(screen.getByLabelText("Client: https://old.test")).toHaveDisplayValue("Old Ltd (archived)");
  });

  it("says why when it isn't saved, and keeps what was there", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ error: "This client is archived. Bring them back first." }), { status: 409 }));
    show("https://new.test");
    fireEvent.change(screen.getByLabelText(/Client/), { target: { value: "c1" } });
    expect(await screen.findByRole("alert")).toHaveTextContent("This client is archived.");
    expect(screen.getByLabelText(/Client/)).toHaveDisplayValue("None");
    expect(onChange).not.toHaveBeenCalled();
  });
});
