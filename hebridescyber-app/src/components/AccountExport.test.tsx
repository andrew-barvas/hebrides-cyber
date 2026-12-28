import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

const { download } = vi.hoisted(() => ({ download: vi.fn() }));
vi.mock("@/lib/downloadFile", () => ({ downloadFile: download }));

import AccountExport from "./AccountExport";

beforeEach(() => {
  download.mockReset();
});

describe("AccountExport", () => {
  it("downloads the file with the session, and says it's done", async () => {
    download.mockResolvedValueOnce(true);
    render(<AccountExport token="t" />);
    await userEvent.click(screen.getByRole("button", { name: "Download your data" }));
    expect(download).toHaveBeenCalledWith("/api/account/export", "t", "hebrides-cyber-data.json");
    expect(await screen.findByRole("status")).toHaveTextContent("Your download has started.");
  });

  it("says when it didn't work", async () => {
    download.mockResolvedValueOnce(false);
    render(<AccountExport token="t" />);
    await userEvent.click(screen.getByRole("button", { name: "Download your data" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("You can download your data three times an hour");
    expect(screen.getByRole("button", { name: "Download your data" })).toBeEnabled();
  });
});
