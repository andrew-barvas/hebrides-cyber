// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { marked } from "marked";
import { generateDailyBlogPost, newAdvisoriesSection, previousUtcDay } from "./newsletter";

const item = (slug: string, name: string, summary: string) => ({ slug, name, summary, firstPublishedAt: "2026-12-18T09:00:00Z" });

describe("newAdvisoriesSection", () => {
  it("is empty when there is nothing new", () => {
    expect(newAdvisoriesSection([])).toBe("");
  });

  it("lists each advisory as a linked bullet with its first sentence", () => {
    const md = newAdvisoriesSection([item("nemesiis", "NemesIIS", "Remote code execution in IIS. Patch now."), item("odd", "Odd [beta] name", "One line.")]);
    expect(md.startsWith("## New from Hebrides Cyber\n")).toBe(true);
    expect(md).toContain("- [NemesIIS](https://www.hebridescyber.co.uk/threats/nemesiis): Remote code execution in IIS.");
    expect(md).not.toContain("Patch now.");
    expect(md).toContain("- [Odd &#91;beta&#93; name](https://www.hebridescyber.co.uk/threats/odd): One line.");
  });
});

describe("newAdvisoriesSection with markup in curator text", () => {
  it("shows Markdown, HTML and bare links as the text the curator typed", () => {
    const name = "__init__ [x](https://evil.example) <b>";
    const summary = "Uses *foo* and `bar` with ~~old~~ <script>alert(1)</script> at https://evil.example/a_b_c or www.evil.example & more";
    const host = document.createElement("div");
    host.innerHTML = marked.parse(newAdvisoriesSection([item("nemesiis", name, summary)]), { async: false }) as string;
    expect(host.querySelector("li")?.textContent).toBe(`${name}: ${summary}`);
    expect([...host.querySelectorAll("a")].map((a) => a.getAttribute("href"))).toEqual(["https://www.hebridescyber.co.uk/threats/nemesiis"]);
    expect(host.querySelectorAll("em, strong, code, del, script, b")).toHaveLength(0);
  });
});

describe("previousUtcDay", () => {
  it("is the whole UTC day before the brief's date", () => {
    expect(previousUtcDay("2026-12-19")).toEqual({ fromIso: "2026-12-18T00:00:00.000Z", toIso: "2026-12-19T00:00:00.000Z" });
    expect(previousUtcDay("2026-01-01")).toEqual({ fromIso: "2025-12-31T00:00:00.000Z", toIso: "2026-01-01T00:00:00.000Z" });
  });
});

describe("generateDailyBlogPost with new advisories", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  const offline = () => {
    vi.stubEnv("NVD_PAUSE_MS", "0");
    vi.stubEnv("AZURE_OPENAI_ENDPOINT", "");
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("offline");
      })
    );
    // Every chained filter returns the same query; awaiting it gives no rows.
    const query: Record<string, unknown> = { then: (resolve: (v: unknown) => unknown) => resolve({ data: [] }) };
    for (const m of ["select", "gt", "gte", "lte", "lt", "eq", "order", "limit"]) query[m] = () => query;
    return { from: () => query } as never;
  };

  it("adds the section after the drafted body, and leaves the body alone without it", async () => {
    const supabase = offline();
    const plain = await generateDailyBlogPost(supabase, { date: "2026-12-19" });
    expect(plain.body).not.toContain("New from Hebrides Cyber");
    const withNew = await generateDailyBlogPost(supabase, { date: "2026-12-19", newAdvisories: [item("nemesiis", "NemesIIS", "Remote code execution in IIS.")] });
    expect(withNew.body.trimEnd().endsWith("- [NemesIIS](https://www.hebridescyber.co.uk/threats/nemesiis): Remote code execution in IIS.")).toBe(true);
    expect(withNew.body.startsWith(plain.body.trimEnd())).toBe(true);
  });

  it("adds it to a catch-up brief too, after the catch-up note and the body", async () => {
    const supabase = offline();
    const post = await generateDailyBlogPost(supabase, { date: "2026-12-10", catchUp: true, newAdvisories: [item("nemesiis", "NemesIIS", "Remote code execution in IIS.")] });
    expect(post.body.startsWith("*Catch-up brief")).toBe(true);
    expect(post.body.indexOf("## New from Hebrides Cyber")).toBeGreaterThan(post.body.indexOf("*Catch-up brief"));
  });
});
