import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import TeamInviteDomains from "./TeamInviteDomains";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

describe("TeamInviteDomains", () => {
  const fetchMock = vi.fn();
  beforeEach(() => vi.stubGlobal("fetch", fetchMock.mockReset()));
  afterEach(() => vi.unstubAllGlobals());

  it("saves the domains, and says who on the team has another address", async () => {
    fetchMock.mockImplementation(async (_u: string, init?: RequestInit) => json({ domains: init?.method === "PUT" ? ["example.com", "example.org"] : [] }));
    render(<TeamInviteDomains token="tok" emails={["sam@example.com", "jo@other.test"]} />);
    const box = await screen.findByLabelText("Email domains");
    expect(screen.queryByText(/has another address/)).toBeNull();
    fireEvent.change(box, { target: { value: "example.com, example.org" } });
    fireEvent.click(screen.getByRole("button", { name: "Save domains" }));
    expect(await screen.findByText("Saved. Only people at example.com or example.org can be invited or join.")).toBeInTheDocument();
    expect(screen.getByText(/1 person already on the team has another address/)).toHaveTextContent("They stay until you remove them.");
    expect(JSON.parse(fetchMock.mock.calls.find((c) => c[1]?.method === "PUT")![1].body)).toEqual({ domains: ["example.com", "example.org"] });
  });

  it("keeps what was typed when it's refused, and says why", async () => {
    fetchMock.mockImplementation(async (_u: string, init?: RequestInit) => (init?.method === "PUT" ? json({ error: '"x" isn\'t a domain.' }, 400) : json({ domains: ["example.com"] })));
    render(<TeamInviteDomains token="tok" emails={[]} />);
    const box = await screen.findByLabelText("Email domains");
    expect(box).toHaveValue("example.com");
    fireEvent.change(box, { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Save domains" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("isn't a domain");
    expect(box).toHaveValue("x");
  });

  it("shows nothing until the server has it", async () => {
    fetchMock.mockImplementation(async () => json({ error: "pending" }, 503));
    const { container } = render(<TeamInviteDomains token="tok" emails={[]} />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});
