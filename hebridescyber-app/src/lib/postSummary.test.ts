import { describe, expect, it } from "vitest";
import { summaryToShow } from "./postSummary";

const LEAD = "Data breaches have been reported at Smith & Sons and ezTaxReturn.";

describe("summaryToShow", () => {
  it("drops a summary the post opens with, escaped or not", () => {
    expect(summaryToShow(LEAD, `${LEAD}\n\n## What to do\n\n- Change it.`)).toBeNull();
    expect(summaryToShow(LEAD, `Data breaches have been reported at **Smith &amp; Sons** and ezTaxReturn\\.\r\n\r\n## What to do`)).toBeNull();
  });
  it("drops it when a catch-up note comes first", () => {
    expect(summaryToShow(LEAD, `_Published late._\n\n${LEAD}\n\n## In the news`)).toBeNull();
  });
  it("keeps one that says something else, even if the post starts the same way", () => {
    expect(summaryToShow("How to spot a fake invoice.", "Most fake invoices look dull.")).toBe("How to spot a fake invoice.");
    expect(summaryToShow("Data breaches have been reported.", `${LEAD}\n\nMore.`)).toBe("Data breaches have been reported.");
  });
  it("shows nothing for an empty one", () => {
    expect(summaryToShow(null, LEAD)).toBeNull();
    expect(summaryToShow("  ", LEAD)).toBeNull();
  });
});
