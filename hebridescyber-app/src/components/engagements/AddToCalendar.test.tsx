import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

const { downloadFile } = vi.hoisted(() => ({ downloadFile: vi.fn() }));
vi.mock("@/lib/downloadFile", () => ({ downloadFile }));
import { AddToCalendar } from "./AddToCalendar";

beforeEach(() => downloadFile.mockReset());

describe("adding a test's dates to a calendar", () => {
  it("downloads the file", async () => {
    downloadFile.mockResolvedValue(true);
    render(<AddToCalendar engagementId="e1" accessToken="tok" />);
    fireEvent.click(screen.getByRole("button", { name: "Add dates to your calendar" }));
    await waitFor(() => expect(screen.getByRole("button", { name: "Add dates to your calendar" })).toBeEnabled());
    expect(downloadFile).toHaveBeenCalledWith("/api/engagements/e1/calendar", "tok", "penetration-test.ics");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("says when there was no file", async () => {
    downloadFile.mockResolvedValue(false);
    render(<AddToCalendar engagementId="e1" accessToken="tok" />);
    fireEvent.click(screen.getByRole("button"));
    expect(await screen.findByRole("alert")).toHaveTextContent(/no dates still to come/);
  });
});
