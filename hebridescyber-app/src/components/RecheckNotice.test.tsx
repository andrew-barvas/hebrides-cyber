import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { RecheckNotice } from "./RecheckNotice";

it("says a recheck isn't a clean scan", () => {
  render(<RecheckNotice targetUrl="https://shop.test/" />);
  expect(screen.getByRole("heading", { name: "This was a recheck, not a full scan" })).toBeInTheDocument();
  expect(screen.getByText(/doesn't mean the rest of the site is clean/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: /All scans/ })).toHaveAttribute("href", "/dashboard/scans");
});
