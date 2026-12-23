import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { customerFailureText } from "@/lib/scanFailure";
import { ScanFailedNotice } from "./ScanFailedNotice";

it("says in plain words that the scan failed, why, and where to go", () => {
  render(<ScanFailedNotice targetUrl="https://shop.test/" code="ownership" />);
  expect(screen.getByRole("heading", { name: "This scan didn't finish" })).toBeInTheDocument();
  expect(screen.getByText("https://shop.test/")).toBeInTheDocument();
  expect(screen.getByText(customerFailureText("ownership"))).toBeInTheDocument();
  expect(screen.getByRole("link", { name: /All scans/ })).toHaveAttribute("href", "/dashboard/scans");
});

it("still explains a failure with no recorded reason", () => {
  render(<ScanFailedNotice targetUrl="https://shop.test/" code={null} />);
  expect(screen.getByText(customerFailureText(null))).toBeInTheDocument();
});
