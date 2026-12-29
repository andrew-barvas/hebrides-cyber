import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import PartnerPortalPanel from "./PartnerPortalPanel";

afterEach(() => {
  vi.unstubAllGlobals();
});

const stats = { brandName: "Harbour IT", brandLogoUrl: null, monitoredTargetCount: 7, totalScans: 31, latestScore: 82, avgScore: 79 };

describe("PartnerPortalPanel", () => {
  it("sends the session token, which the API needs, and shows the stats", async () => {
    const fetchMock = vi.fn(async (_url: string, init?: RequestInit) =>
      new Headers(init?.headers).get("Authorization") === "Bearer tok" ? { ok: true, status: 200, json: async () => stats } : { ok: false, status: 401, json: async () => ({}) }
    );
    vi.stubGlobal("fetch", fetchMock);
    render(<PartnerPortalPanel token="tok" />);
    expect(await screen.findByText("7")).toBeInTheDocument();
  });

  it("shows the logo through our API, and says when reports leave it out", async () => {
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:logo", revokeObjectURL: () => {} }));
    let logo = () => new Response("png");
    vi.stubGlobal("fetch", async (url: string) => (url.endsWith("branding-logo") ? logo() : Response.json({ ...stats, brandLogoUrl: "https://files.test/a.png" })));
    const { unmount } = render(<PartnerPortalPanel token="tok" />);
    expect(await screen.findByRole("img", { name: "Harbour IT" })).toHaveAttribute("src", "blob:logo");
    unmount();
    logo = () => Response.json({ error: "Reports leave it out." }, { status: 415 });
    render(<PartnerPortalPanel token="tok" />);
    expect(await screen.findByText("Reports leave it out.")).toBeInTheDocument();
  });

  it("waits for the session, and hides itself when refused or offline", async () => {
    const fetchMock = vi.fn(async (): Promise<unknown> => ({ ok: false, status: 403, json: async () => ({}) }));
    vi.stubGlobal("fetch", fetchMock);
    const { container, rerender } = render(<PartnerPortalPanel token={null} />);
    expect(fetchMock).not.toHaveBeenCalled();
    rerender(<PartnerPortalPanel token="a" />);
    await waitFor(() => expect(container).toBeEmptyDOMElement());
    fetchMock.mockRejectedValue(new Error("offline"));
    rerender(<PartnerPortalPanel token="b" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(container).toBeEmptyDOMElement();
  });
});
