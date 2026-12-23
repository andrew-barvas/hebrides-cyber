import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import HomePage from "./page";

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
});
