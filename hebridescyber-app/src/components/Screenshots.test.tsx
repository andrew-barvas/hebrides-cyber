import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import Screenshots from "./Screenshots";

const SHOT = { id: "s1", caption: "The order page", sha256: "a".repeat(64), width: 800, height: 600, created_at: "2026-12-04T00:00:00Z", deleted_at: null };
const fetched = vi.fn();
beforeEach(() => {
  fetched.mockReset().mockResolvedValue({ ok: true, blob: async () => new Blob(["x"]) });
  vi.stubGlobal("fetch", fetched);
  URL.createObjectURL = vi.fn(() => "blob:shot");
  URL.revokeObjectURL = vi.fn();
});
afterEach(() => {
  vi.unstubAllGlobals();
});
const show = (shots: (typeof SHOT | (Omit<typeof SHOT, "deleted_at"> & { deleted_at: string }))[] | undefined) => render(<Screenshots shots={shots} accessToken="t" url={(id) => `/shot/${id}`} />);

describe("Screenshots", () => {
  it("fetches one only when asked, with the sign-in, and lets go of it when hidden", async () => {
    show([SHOT]);
    expect(fetched).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Show screenshot: The order page" }));
    expect(await screen.findByRole("img", { name: "The order page" })).toHaveAttribute("src", "blob:shot");
    expect(fetched).toHaveBeenCalledWith("/shot/s1", { headers: { Authorization: "Bearer t" } });
    fireEvent.click(screen.getByRole("button", { name: "Hide screenshot: The order page" }));
    expect(screen.queryByRole("img")).toBeNull();
    expect(URL.revokeObjectURL).toHaveBeenCalledWith("blob:shot");
  });

  it("says when one couldn't be opened", async () => {
    fetched.mockResolvedValue({ ok: false });
    show([SHOT]);
    fireEvent.click(screen.getByRole("button", { name: /Show/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("couldn't be opened");
  });

  it("keeps a deleted one's place and fingerprint, and shows nothing when there are none", () => {
    const { unmount } = show([{ ...SHOT, caption: "", deleted_at: "2027-01-02T00:00:00Z" }]);
    expect(screen.getByText("A screenshot was deleted on 2027-01-02.")).toBeInTheDocument();
    expect(screen.getByText("a".repeat(64))).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
    unmount();
    expect(show(undefined).container).toBeEmptyDOMElement();
  });
});
