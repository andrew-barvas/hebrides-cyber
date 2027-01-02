import { describe, expect, it } from "vitest";
import { dayAfter, hasRunOut, pounds, priceText, readPounds, validUntilProblem } from "./engagementQuoteRules";
import { renderQuoteHtml } from "./engagementQuotes";

const NOW = new Date("2027-01-10T15:00:00Z");

describe("the price", () => {
  it.each([
    ["4000", 400_000],
    ["£4,000", 400_000],
    ["1,250.5", 125_050],
    ["0.99", 99],
    ["12,50", null],
    ["4000 pounds", null],
    ["1.234", null],
    ["-5", null],
    ["", null],
  ])("reads %j as %j", (typed, pence) => expect(readPounds(typed)).toBe(pence));

  it("says what VAT does to it", () => {
    expect(pounds(125_050)).toBe("£1,250.50");
    expect(priceText({ price_pence: 400_000, vat: "none" })).toBe("£4,000, with no VAT to pay");
    expect(priceText({ price_pence: 400_000, vat: "included" })).toBe("£4,000, including VAT");
    expect(priceText({ price_pence: 400_000, vat: "extra" })).toBe("£4,000 plus VAT (£4,800 in all, at 20%)");
    expect(priceText({ price_pence: 99_999, vat: "extra" })).toBe("£999.99 plus VAT (£1,199.99 in all, at 20%)");
  });
});

describe("the last day", () => {
  it("counts to midnight", () => {
    expect(hasRunOut({ valid_until: "2027-01-10" }, NOW)).toBe(false);
    expect(hasRunOut({ valid_until: "2027-01-09" }, NOW)).toBe(true);
  });
  it.each(["2027-01-10", "2027-04-11", "2027-02-30", "soon", ""])("refuses %j", (day) => expect(validUntilProblem(day, NOW)).not.toBeNull());
  it("takes tomorrow up to 90 days", () => {
    expect(validUntilProblem(dayAfter(1, NOW), NOW)).toBeNull();
    expect(validUntilProblem(dayAfter(90, NOW), NOW)).toBeNull();
  });
});

describe("the PDF", () => {
  const quote = { id: "q", request_id: "r", status: "sent" as const, reference: "ENG-2", systems: ["a.example"], includes: "A report\n<script>x</script>", days: 1, price_pence: 400_000, vat: "extra" as const, valid_until: "2027-01-31", sent_at: "2027-01-01T00:00:00Z", answered_at: null, accepted_name: null, decline_reason: "" };
  it("escapes what was typed, and says accepting isn't permission to test", () => {
    const html = renderQuoteHtml(quote, "A & B <b>", NOW);
    expect(html).toContain("A &amp; B &lt;b&gt;");
    expect(html).not.toContain("<script>");
    expect(html).toContain("doesn&#39;t give us permission to test");
    expect(html).toContain("until the end of 31 January 2027");
    expect(html).toContain("1 day of testing");
  });
  it("says where the quote stands", () => {
    expect(renderQuoteHtml({ ...quote, valid_until: "2027-01-09" }, "A", NOW)).toContain("ran out on 9 January 2027");
    expect(renderQuoteHtml({ ...quote, status: "declined" }, "A", NOW)).toContain("turned this quote down");
    expect(renderQuoteHtml({ ...quote, status: "accepted", accepted_name: "Sam <i>", answered_at: "2027-01-05T10:00:00Z" }, "A", NOW)).toContain("Accepted by Sam &lt;i&gt; on 5 January 2027.");
  });
});
