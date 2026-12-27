import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { ColumnChart, axisTop } from "./ColumnChart";
import { SplitBar } from "./SplitBar";
import type { ChartPart } from "./tones";

const parts: ChartPart[] = [
  { key: "bad", label: "Bad", tone: "danger" },
  { key: "good", label: "Good", tone: "good" },
];
const columns = [
  { key: "a", label: "1 Dec", values: { bad: 3, good: 1 } },
  { key: "b", label: "2 Dec", values: { bad: 0, good: 5 } },
];

describe("axisTop", () => {
  it("is a clean number at least as large as the tallest column", () => {
    expect([0, 1, 2, 3, 5, 7, 9, 11, 45, 70, 101, 250].map(axisTop)).toEqual([1, 1, 2, 4, 6, 8, 10, 20, 60, 80, 200, 400]);
    for (let n = 0; n < 1200; n++) expect(axisTop(n)).toBeGreaterThanOrEqual(n);
  });
});

describe("ColumnChart", () => {
  it("draws each part to scale and leaves out a part that is zero", () => {
    const { container } = render(<ColumnChart title="Things" unit="Day" parts={parts} columns={columns} />);
    const heights = [...container.querySelectorAll("[data-column]")].map((c) => [...c.children].map((s) => (s as HTMLElement).style.height));
    expect(heights).toEqual([["50%", `${(1 / 6) * 100}%`], [`${(5 / 6) * 100}%`]]);
  });

  it("reads out any column from the keyboard, and stops at both ends", () => {
    render(<ColumnChart title="Things" unit="Day" parts={parts} columns={columns} />);
    const chart = screen.getByRole("slider", { name: /^Things/ });
    fireEvent.focus(chart);
    expect(chart).toHaveAttribute("aria-valuetext", "2 Dec: 0 bad, 5 good");
    fireEvent.keyDown(chart, { key: "ArrowRight" });
    expect(chart).toHaveAttribute("aria-valuenow", "2");
    fireEvent.keyDown(chart, { key: "ArrowLeft" });
    fireEvent.keyDown(chart, { key: "ArrowLeft" });
    expect(chart).toHaveAttribute("aria-valuetext", "1 Dec: 3 bad, 1 good");
  });

  it("shows every number as a table", () => {
    render(<ColumnChart title="Things" unit="Day" parts={parts} columns={columns} />);
    fireEvent.click(screen.getByRole("button", { name: "Show as a table" }));
    const rows = within(screen.getByRole("table")).getAllByRole("row").map((r) => r.textContent);
    expect(rows).toEqual(["DayBadGood", "1 Dec31", "2 Dec05"]);
    expect(screen.queryByRole("slider")).toBeNull();
  });
});

describe("SplitBar", () => {
  it("says every number, and says so when there are none", () => {
    const { rerender } = render(<SplitBar label="Windows" parts={parts} values={{ bad: 2, good: 0 }} />);
    expect(screen.getByRole("img", { name: "Windows: 2 bad" }).children).toHaveLength(1);
    rerender(<SplitBar label="Windows" parts={parts} values={{}} />);
    expect(screen.getByRole("img", { name: "Windows: none" })).toBeInTheDocument();
  });
});
