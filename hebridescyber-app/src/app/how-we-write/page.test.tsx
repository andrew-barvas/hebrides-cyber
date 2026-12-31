import fs from "node:fs";
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import HowWeWritePage from "./page";

describe("/how-we-write", () => {
  it("names the sources the posts really use, and is in the sitemap", () => {
    const { container } = render(<HowWeWritePage />);
    for (const source of ["CISA", "National Vulnerability Database", "BleepingComputer", "AWS status"]) expect(container.textContent).toContain(source);
    expect(fs.readFileSync("src/lib/sitePages.ts", "utf8")).toContain('"/how-we-write"');
  });
});
