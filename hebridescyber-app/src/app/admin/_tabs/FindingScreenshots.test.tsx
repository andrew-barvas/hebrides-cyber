import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import FindingScreenshots from "./FindingScreenshots";

const { prepareScreenshot } = vi.hoisted(() => ({ prepareScreenshot: vi.fn() }));
vi.mock("@/lib/screenshotPrep", async (original) => ({ ...(await original<typeof import("@/lib/screenshotPrep")>()), prepareScreenshot }));

const act = vi.fn();
const DATA = "data:image/jpeg;base64,AAAA";
const SHOT = { id: "s1", caption: "The order page", sha256: "a".repeat(64), width: 800, height: 600, created_at: "2026-12-04T00:00:00Z", deleted_at: null };
const PNG = new File(["x"], "s.png", { type: "image/png" });
beforeEach(() => {
  act.mockReset().mockResolvedValue(true);
  prepareScreenshot.mockReset().mockResolvedValue({ ok: true, dataUrl: DATA });
  vi.spyOn(window, "confirm").mockReturnValue(true);
});
const show = (props: object = {}) => render(<FindingScreenshots findingId="f1" status="draft" engagementId="e1" shots={[]} token="t" disabled={false} act={act} {...props} />);
const choose = () => fireEvent.change(screen.getByLabelText("Add a screenshot"), { target: { files: [PNG] } });

describe("FindingScreenshots", () => {
  it("shows the picture first, and adds it only with a caption and once it has been checked", async () => {
    show();
    choose();
    expect(await screen.findByRole("img", { name: "The screenshot you chose" })).toHaveAttribute("src", DATA);
    const add = screen.getByRole("button", { name: "Add screenshot" });
    fireEvent.change(screen.getByLabelText("What it shows"), { target: { value: " The order page " } });
    expect(add).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(add);
    await waitFor(() => expect(act).toHaveBeenCalledWith({ action: "add", findingId: "f1", caption: "The order page", dataUrl: DATA, covered: true }, "Screenshot added."));
    await waitFor(() => expect(screen.queryByRole("img")).toBeNull());
  });

  it("asks for the check again when another picture is chosen, and keeps everything if adding fails", async () => {
    act.mockResolvedValue(false);
    show({ status: "confirmed" });
    choose();
    fireEvent.click(await screen.findByRole("checkbox"));
    fireEvent.paste(screen.getByLabelText("Or paste one here"), { clipboardData: { files: [PNG] } });
    await waitFor(() => expect(screen.getByRole("checkbox")).not.toBeChecked());
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByLabelText("What it shows"), { target: { value: "C" } });
    fireEvent.click(screen.getByRole("button", { name: "Add and show the customer" }));
    await waitFor(() => expect(act).toHaveBeenCalled());
    expect(screen.getByRole("img")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByRole("img")).toBeNull();
  });

  it("says why a picture can't be used, and leaves pasted text alone", async () => {
    prepareScreenshot.mockResolvedValue({ ok: false, error: "Too big." });
    show();
    fireEvent.paste(screen.getByLabelText("Or paste one here"), { clipboardData: { files: [] } });
    expect(prepareScreenshot).not.toHaveBeenCalled();
    choose();
    expect(await screen.findByRole("alert")).toHaveTextContent("Too big.");
  });

  it("asks before deleting one", () => {
    show({ shots: [SHOT], status: "confirmed" });
    vi.mocked(window.confirm).mockReturnValueOnce(false);
    const button = screen.getByRole("button", { name: "Delete screenshot: The order page" });
    fireEvent.click(button);
    expect(act).not.toHaveBeenCalled();
    fireEvent.click(button);
    expect(act).toHaveBeenCalledWith({ action: "remove", screenshotId: "s1" }, "Screenshot deleted.");
    expect(vi.mocked(window.confirm).mock.lastCall?.[0]).toMatch(/customer will see that one was deleted/);
  });

  it("offers no more at five, or on a withdrawn finding", () => {
    const { rerender } = show({ shots: Array.from({ length: 5 }, (_, i) => ({ ...SHOT, id: `s${i}` })) });
    expect(screen.queryByLabelText("Add a screenshot")).toBeNull();
    rerender(<FindingScreenshots findingId="f1" status="withdrawn" engagementId="e1" shots={[]} token="t" disabled={false} act={act} />);
    expect(screen.queryByLabelText("Add a screenshot")).toBeNull();
  });
});
