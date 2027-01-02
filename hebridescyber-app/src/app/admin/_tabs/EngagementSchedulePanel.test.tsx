import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import EngagementSchedulePanel from "./EngagementSchedulePanel";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));

const TEST = { key: "test-1", kind: "test", engagementId: "e1", reference: "HC-1", customer: "Ann Ltd", state: "scoped", paused: false, start: "2027-07-20T08:00:00Z", end: "2027-07-24T16:00:00Z", testers: ["Ann"], issues: ["Ann is also on HC-2 then."] };
const RETEST = { ...TEST, key: "retest-1", kind: "retest", engagementId: "e9", reference: "HC-9", customer: null, state: "reported", start: null, end: null, issues: [] };
const open = vi.fn();
beforeEach(() => {
  open.mockReset();
  apiFetch.mockReset().mockResolvedValue({ entries: [TEST, RETEST] });
});
const show = () => render(<EngagementSchedulePanel token="t" onOpen={open} />);

it("lists what is ahead by month, says what to sort out, and opens it", async () => {
  show();
  expect(await screen.findByText("1 test and 1 retest ahead. 1 needs something sorting out.")).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "July 2027" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "No date yet" })).toBeInTheDocument();
  expect(screen.getByText("Ann is also on HC-2 then.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Open HC-9, for its retest" }));
  expect(open).toHaveBeenCalledWith("e9");
});

it("says when there is nothing ahead", async () => {
  apiFetch.mockResolvedValue({ entries: [] });
  show();
  expect(await screen.findByText("No tests or retests are waiting.")).toBeInTheDocument();
});

it("doesn't leave an old list up when it can't be read again", async () => {
  show();
  await screen.findByText("Ann is also on HC-2 then.");
  apiFetch.mockRejectedValue(new Error("down"));
  fireEvent.click(screen.getByRole("button", { name: "Refresh the dates" }));
  expect(await screen.findByText(/Couldn't load what's coming up: down/)).toBeInTheDocument();
  expect(screen.queryByText("Ann is also on HC-2 then.")).not.toBeInTheDocument();
});
