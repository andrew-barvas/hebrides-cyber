import { describe, it, expect } from "vitest";
import { render, screen, within } from "@testing-library/react";
import HomePage from "./page";
import ServicesPage from "./services/page";
import { metadata as pricingMetadata } from "./pricing/layout";

describe("home page", () => {
  it("offers the free check at the top and the bottom, each with its own labelled box", () => {
    render(<HomePage />);
    const boxes = screen.getAllByLabelText("Your website address");
    expect(boxes).toHaveLength(2);
    expect(new Set(boxes.map((b) => b.id)).size).toBe(2);
    for (const box of boxes) {
      expect(box.closest("form")).toHaveAttribute("action", "/check");
      expect(box).toHaveAttribute("name", "url");
    }
  });

  it("shows both products with their prices and links to each", () => {
    render(<HomePage />);
    const products = screen.getByRole("region", { name: "Watch it yourself, or have us do it" });
    expect(within(products).getByText("£20")).toBeInTheDocument();
    expect(within(products).getByText("£149")).toBeInTheDocument();
    expect(within(products).getByRole("link", { name: "Compare plans" })).toHaveAttribute("href", "/pricing");
    expect(within(products).getByRole("link", { name: "See Lookout" })).toHaveAttribute("href", "/lookout");
  });

  it("labels the example finding as an illustration", () => {
    render(<HomePage />);
    expect(screen.getByText("Illustration with example data")).toBeInTheDocument();
  });
});

it("the home page doesn't narrow itself to a place, a size of business or a host", () => {
  const { container } = render(<HomePage />);
  expect(container.textContent).not.toMatch(/Scotland|Hebridean|\bUK\b|small business|Azure|NCSC/i);
});

// OT-14: public copy only claims what is built and true. Each of these was once
// on the site without anything behind it.
describe("public claims", () => {
  const UNSUPPORTED = [/what early customers say/i, /sample quotes/i, /trusted by/i, /most requested/i, /guaranteed/i, /\bSLA\b/, /manual (pen )?test/i, /report in 24 hours/i, /AI-generated/i];

  it.each([
    ["home", <HomePage key="home" />],
    ["services", <ServicesPage key="services" />],
  ])("the %s page makes none of the withdrawn claims", (_name, page) => {
    const { container } = render(page);
    for (const claim of UNSUPPORTED) expect(container.textContent).not.toMatch(claim);
  });

  it("the home page only mentions penetration testing to say it isn't one", () => {
    const { container } = render(<HomePage />);
    expect(container.textContent?.match(/penetration test/gi)).toHaveLength(2);
    expect(screen.getByText("Is this a penetration test?")).toBeInTheDocument();
  });

  it("services and pricing don't sell penetration testing", () => {
    const { container } = render(<ServicesPage />);
    expect(container.textContent?.replace("Not a penetration test", "")).not.toMatch(/penetration test|pentest/i);
    expect(`${pricingMetadata.title} ${pricingMetadata.description}`).not.toMatch(/penetration/i);
  });
});
