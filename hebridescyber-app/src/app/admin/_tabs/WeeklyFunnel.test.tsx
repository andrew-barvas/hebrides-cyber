import { expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import WeeklyFunnel from "./WeeklyFunnel";

const week = (from: string, over = {}) => ({ from, freeChecks: 40, signUps: 6, firstProofs: 3, firstPayments: 1, ...over });

it("shows last week beside the week before, and never shows an uncounted one as nought", () => {
  render(<WeeklyFunnel funnel={[week("2026-12-21"), week("2026-12-14", { freeChecks: null, signUps: 9 })]} />);
  expect(screen.getByText("Free checks").nextElementSibling).toHaveTextContent("40Week before: Not counted");
  expect(screen.getByText("Sign-ups").nextElementSibling).toHaveTextContent("6Week before: 9");
  expect(screen.getByText(/Monday 21 December/)).toBeInTheDocument();
});

it("says so when the week couldn't be counted", () => {
  render(<WeeklyFunnel funnel={null} />);
  expect(screen.getByText("Couldn't count last week.")).toBeInTheDocument();
});
