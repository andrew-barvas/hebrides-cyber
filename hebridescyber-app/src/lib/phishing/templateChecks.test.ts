import { describe, expect, it } from "vitest";
import { checksPassed, checkTemplate, findBareUrls, MAX_BODY_INPUT, type TemplateInput } from "./templateChecks";
import { renderSimulation, renderTestPreview } from "./render";
import { STARTERS, starterById } from "./starters";

const good: TemplateInput = {
  name: "Holiday policy",
  subject: "Updated holiday policy",
  senderName: "HR Team",
  senderLocalPart: "HR-Team",
  bodyHtml: '<p>Hi {{first_name}},</p><p><a href="https://evil.test">Read it</a></p><script>x</script>',
  lessonClues: ["The sender's address is from outside the organisation."],
};
const NOW = new Date("2026-12-12T12:00:00Z");

describe("checkTemplate", () => {
  it("sanitises, lowercases the sender and passes a good template", () => {
    const r = checkTemplate(good, { now: NOW });
    expect(r.results.passed).toBe(true);
    expect(r.results.blocking).toEqual([]);
    expect(r.senderLocalPart).toBe("hr-team");
    expect(r.bodyHtml).toBe('<p>Hi {{first_name}},</p><p><a href="{{link}}">Read it</a></p>');
    expect(r.bodyText).toContain("Read it ({{link}})");
    expect(r.results.removed).toEqual({ script: 1 });
    expect(r.results.notes.join(" ")).toMatch(/removed 1 script/);
    expect(r.results.links).toBe(1);
    expect(r.results.checked_at).toBe(NOW.toISOString());
    expect(checksPassed(r.results)).toBe(true);
  });

  it("blocks a real brand while impersonation is off", () => {
    const r = checkTemplate({ ...good, subject: "Your Microsoft password" });
    expect(r.results.passed).toBe(false);
    expect(r.results.brands[0]).toMatchObject({ brand: "Microsoft", field: "subject" });
    expect(r.results.blocking.join(" ")).toMatch(/Microsoft/);
  });

  it("blocks a template with no link, no lesson or a bad sender", () => {
    const r = checkTemplate({ ...good, bodyHtml: "<p>No link</p>", lessonClues: [], senderLocalPart: "bad part" });
    const text = r.results.blocking.join(" ");
    expect(text).toMatch(/at least one link/);
    expect(text).toMatch(/at least one clue/);
    expect(text).toMatch(/sender address/);
  });

  it("accepts {{link}} written in the text as the link", () => {
    const r = checkTemplate({ ...good, bodyHtml: "<p>Go to {{link}}</p>" });
    expect(r.results.links).toBe(1);
    expect(r.results.passed).toBe(true);
  });

  it("blocks unknown merge fields, stray braces and misplaced fields", () => {
    const r = checkTemplate({ ...good, subject: "Hi {{password}} {{link}}", senderName: "{{first_name}} desk", bodyHtml: '<p>{{x <a href="y">z</a></p>' });
    const text = r.results.blocking.join(" ");
    expect(text).toMatch(/\{\{password\}\}/);
    expect(text).toMatch(/subject can't contain the link/);
    expect(text).toMatch(/sender name can't contain/);
    expect(text).toMatch(/stray/);
  });

  it("blocks web addresses typed as text", () => {
    const r = checkTemplate({ ...good, bodyHtml: '<p>Visit www.evil.test or portal.example.com <a href="x">here</a></p>' });
    expect(r.results.blocking.join(" ")).toMatch(/portal\.example\.com/);
  });

  it("blocks an oversized body", () => {
    const r = checkTemplate({ ...good, bodyHtml: `<p><a href="x">a</a>${"x".repeat(MAX_BODY_INPUT)}</p>` });
    expect(r.results.blocking[0]).toMatch(/too long/);
  });

  it("reads stored results defensively", () => {
    expect(checksPassed(null)).toBe(false);
    expect(checksPassed({ passed: "yes" })).toBe(false);
    expect(checksPassed({ passed: true })).toBe(true);
  });
});

describe("findBareUrls", () => {
  it("finds addresses but not the link field", () => {
    expect(findBareUrls("go to https://x.test/a and www.y.test, then {{link}}")).toEqual(["https://x.test/a", "www.y.test"]);
    expect(findBareUrls("example.co.uk/login")).toEqual(["example.co.uk/login"]);
    expect(findBareUrls("version 1.2 and report.pdf")).toEqual([]);
  });
});

describe("starters", () => {
  it("every starter passes the checks as written", () => {
    for (const s of STARTERS) {
      const r = checkTemplate({ name: s.name, subject: s.subject, senderName: s.sender_name, senderLocalPart: s.sender_local_part, bodyHtml: s.body_html, lessonClues: s.lesson_clues });
      expect(r.results.blocking, s.id).toEqual([]);
    }
    expect(starterById("parcel")?.name).toMatch(/delivery/);
    expect(starterById("nope")).toBeNull();
  });
});

describe("render", () => {
  const checked = checkTemplate(good);
  const stored = { subject: "Re: {{first_name}}\r\nBcc: x", sender_name: "HR", sender_local_part: "hr-team", body_html: checked.bodyHtml, body_text: checked.bodyText };
  const values = { firstName: "Ann", date: NOW, link: "https://x.test/lesson/r.1.2" };

  it("renders the simulation with the tracked link and a one-line subject", () => {
    const r = renderSimulation(stored, values);
    expect(r.subject).toBe("Re: Ann Bcc: x");
    expect(r.html).toContain('href="https://x.test/lesson/r.1.2"');
    expect(r.text).toContain("https://x.test/lesson/r.1.2");
  });

  it("wraps a test send as a preview only to the author", () => {
    const r = renderTestPreview(stored, values, null);
    expect(r.subject.startsWith("[Test preview]")).toBe(true);
    expect(r.html).toContain("sent only to you");
    expect(r.html).toContain("hr-team@(simulation domain)");
    expect(r.text).toMatch(/^TEST PREVIEW/);
    expect(renderTestPreview(stored, values, "sim.example").html).toContain("hr-team@sim.example");
  });
});

describe("findBareUrls on awkward text", () => {
  it("still finds a name inside other text", () => {
    expect(findBareUrls("mail bob@example.com, (shop.example.co.uk) or .example.net")).toEqual(["example.com", "shop.example.co.uk", "example.net"]);
  });

  it("drops the punctuation after an address", () => {
    expect(findBareUrls(`see https://x.test/a?b=1!?", then "www.y.test/c.d".`)).toEqual(["https://x.test/a?b=1", "www.y.test/c.d"]);
  });

  it("answers at once for long dotted text", () => {
    const started = performance.now();
    expect(findBareUrls("a.".repeat(MAX_BODY_INPUT / 2))).toEqual([]);
    expect(findBareUrls(`x.com/${"!".repeat(MAX_BODY_INPUT)}x`)).toHaveLength(1);
    expect(performance.now() - started).toBeLessThan(2000);
  });
});
