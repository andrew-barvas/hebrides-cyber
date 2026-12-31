import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import HomePage, { metadata as homeMetadata } from "./page";
import ServicesPage from "./services/page";
import { metadata } from "./layout";
import manifest from "./manifest";
import { metadata as pricingMetadata } from "./pricing/layout";

vi.mock("next/font/google", () => ({ JetBrains_Mono: () => ({ variable: "font" }) }));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: null }));

const textOf = (page: React.ReactElement) => render(page).container.textContent ?? "";

describe("homepage", () => {
  it("names its own address, so copies with tracking codes count as one page, and keeps the feed", () => {
    expect(homeMetadata.alternates).toEqual({ canonical: "/", types: { "application/rss+xml": "/feed.xml" } });
  });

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

  it("doesn't narrow itself to a place, a size of business or a host", () => {
    expect(textOf(<HomePage />)).not.toMatch(/Scotland|Hebridean|\bUK\b|small business|Azure|NCSC/i);
  });

  // The first version shipped made-up "sample" quotes. Only a real customer's
  // words, used with their permission, may go here.
  it("shows no sample or placeholder customer quotes", () => {
    expect(textOf(<HomePage />)).not.toMatch(/sample quotes|early customers|early engagements|“/i);
  });

  it("goes from the common questions straight to the sign-off", () => {
    const { container } = render(<HomePage />);
    const headings = [...container.querySelectorAll("h2")].map((h) => h.textContent);
    expect(headings.slice(-2)).toEqual(["Common questions", "See how your site does"]);
  });

  it("claims no customers it can't name", () => {
    expect(textOf(<HomePage />)).not.toMatch(/trusted by/i);
  });

  // Exploit (/exploit) says it isn't available yet, so nothing here may sell it.
  // The FAQ's "Is this a penetration test? No." is the one mention allowed.
  it("doesn't sell penetration testing, on the page or in the title and descriptions", () => {
    const { container } = render(<HomePage />);
    const faq = screen.getByText("Is this a penetration test?").closest("details");
    expect(faq?.textContent).toMatch(/No\. These are automated checks/);
    faq?.remove();
    const copies = [container.textContent, metadata.title, metadata.description, manifest().description, pricingMetadata.title, pricingMetadata.description];
    for (const copy of copies) {
      expect(copy).toBeTruthy();
      expect(String(copy)).not.toMatch(/penetration test|manual testing/i);
    }
  });

  it("ends with the instant check, not a 24-hour wait", () => {
    const { container } = render(<HomePage />);
    expect(container.textContent).not.toMatch(/24 hours/);
    const signOff = screen.getByRole("region", { name: "See how your site does" });
    expect(within(signOff).getByRole("button", { name: "Check my site free" }).closest("form")).toHaveAttribute("action", "/check");
  });
});

// OT-14: public copy only claims what is built and true. Each of these was once
// on the services page without anything behind it.
describe("services page", () => {
  it.each([/most requested/i, /guaranteed/i, /\bSLA\b/, /manual (pen )?test/i, /report in 24 hours/i, /AI-generated/i])("doesn't claim %s", (claim) => {
    expect(textOf(<ServicesPage />)).not.toMatch(claim);
  });

  it("doesn't sell penetration testing", () => {
    expect(textOf(<ServicesPage />).replace("Not a penetration test", "")).not.toMatch(/penetration test|pentest/i);
  });
});
