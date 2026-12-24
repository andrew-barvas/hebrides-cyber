import { describe, expect, it } from "vitest";
import { formatMergeDate, isMergeField, renderMergeFields, scanMergeFields } from "./mergeFields";

const values = {
  firstName: "Ann",
  lastName: 'O"Neil <x>',
  department: "Sales",
  companyName: "Acme & Co",
  date: new Date("2026-12-12T23:30:00Z"),
  link: "https://x.test/lesson/r.a.b?x=1&y=2",
};

describe("scanMergeFields", () => {
  it("finds the known fields and flags the rest", () => {
    expect(scanMergeFields("Hi {{ first_name }}, {{FIRST_NAME}} {{link}} {{password}} {{}}")).toEqual({
      used: ["first_name", "link"],
      unknown: ["password", "(empty)"],
      strayBraces: false,
    });
  });

  it("notices stray braces", () => {
    expect(scanMergeFields("Hi {{first_name").strayBraces).toBe(true);
    expect(scanMergeFields("Hi first_name}}").strayBraces).toBe(true);
  });

  it("knows its fields", () => {
    expect(isMergeField("department")).toBe(true);
    expect(isMergeField("email")).toBe(false);
  });
});

describe("renderMergeFields", () => {
  it("escapes values for HTML, including quotes", () => {
    const out = renderMergeFields('<p>{{first_name}} {{last_name}} of {{company_name}}</p><a href="{{link}}">x</a>', values, "html");
    expect(out).toBe('<p>Ann O&quot;Neil &lt;x&gt; of Acme &amp; Co</p><a href="https://x.test/lesson/r.a.b?x=1&amp;y=2">x</a>');
  });

  it("leaves values as they are for text", () => {
    expect(renderMergeFields("{{company_name}} {{link}}", values, "text")).toBe("Acme & Co https://x.test/lesson/r.a.b?x=1&y=2");
  });

  it("uses gentle fallbacks and drops unknown fields", () => {
    const out = renderMergeFields("Hi {{first_name}} in {{department}} at {{company_name}}{{last_name}}{{secret}}", { date: values.date, link: "l" }, "text");
    expect(out).toBe("Hi there in your team at your organisation");
  });

  it("formats the date in UK time", () => {
    expect(renderMergeFields("{{date}}", values, "text")).toBe("12 December 2026");
    expect(formatMergeDate(new Date("2026-06-30T23:30:00Z"))).toBe("1 July 2026");
  });
});

it("answers at once for an unclosed field followed by many spaces", () => {
  const started = performance.now();
  expect(scanMergeFields(`{{${" ".repeat(100_000)}`).strayBraces).toBe(true);
  expect(performance.now() - started).toBeLessThan(1000);
});
