import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import HomePage from "./page";
import { metadata } from "./layout";
import manifest from "./manifest";

vi.mock("next/font/google", () => ({ JetBrains_Mono: () => ({ variable: "font" }) }));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: null }));

describe("homepage", () => {
  // The first version shipped made-up "sample" quotes. Only a real customer's
  // words, used with their permission, may go here.
  it("shows no sample or placeholder customer quotes", () => {
    const text = render(<HomePage />).container.textContent ?? "";
    expect(text).not.toMatch(/sample quotes|early customers|early engagements|“/i);
  });

  it("goes from the services straight to the sign-off", () => {
    const { container } = render(<HomePage />);
    const headings = [...container.querySelectorAll("h2")].map((h) => h.textContent);
    expect(headings.at(-2)).toBe("Core Services");
  });

  it("claims no customers it can't name", () => {
    expect(render(<HomePage />).container.textContent).not.toMatch(/trusted by/i);
  });

  // Exploit (/exploit) says it isn't available yet, so nothing here may sell it.
  // Lookout's "Not a penetration test" is the one mention allowed.
  it("doesn't sell penetration testing, on the page or in the title and descriptions", () => {
    const text = (render(<HomePage />).container.textContent ?? "").replace("Not a penetration test", "");
    for (const copy of [text, String(metadata.title), String(metadata.description), manifest().description ?? ""]) {
      expect(copy).not.toMatch(/penetration test|manual testing/i);
    }
  });

  it("ends with the instant check, not a 24-hour wait", () => {
    expect(render(<HomePage />).container.textContent).not.toMatch(/24 hours/);
    expect(screen.getByRole("link", { name: "Check my site free" }).getAttribute("href")).toBe("/check");
  });
});
