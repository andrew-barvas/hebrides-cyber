// @vitest-environment node
import { describe, it, expect } from "vitest";
import { planRetitles } from "./blogRetitle";

const post = (slug: string, title: string, news: string[], excerpt = "Today's brief: x") => ({
  id: slug,
  slug,
  title,
  excerpt,
  body: `Intro\n\n## In the news\n\n${news.map((n) => `- **[${n}](https://n.example/${encodeURIComponent(n)})** (BleepingComputer) — words`).join("\n")}\n\n## Newly published, high-severity CVEs\n\n- **CVE-2026-1** (CVSS 9)`,
});

describe("planRetitles", () => {
  it("gives each old post a title and summary from its own stories, oldest first, never two the same", () => {
    const geo = "Hackers Exploit Two GeoServer Flaws as Researchers Warn";
    const plan = planRetitles([
      post("cyber-brief-2026-11-26", "Cyber Security Brief — 2026-11-26", [geo]),
      post("cyber-brief-2026-11-25", "Cyber Security Brief — 2026-11-25", [geo, "Coinbase data breach exposes &amp; more"]),
      post("week-of-2026-11-30", "This Week in Small Business Security — 2026-11-30", [geo]),
    ]);
    expect(plan.map((p) => [p.slug, p.title])).toEqual([
      ["cyber-brief-2026-11-25", "GeoServer flaws under attack, plus Coinbase data breach"],
      ["cyber-brief-2026-11-26", "GeoServer flaws under attack"],
      ["week-of-2026-11-30", "Week in security: GeoServer flaws under attack"],
    ]);
    expect(plan[0].excerpt).toBe("Attackers are exploiting flaws in GeoServer. A data breach has been reported at Coinbase.");
  });

  it("leaves alone posts someone titled by hand, and ones already done", () => {
    expect(planRetitles([post("cyber-brief-2026-11-25", "Our own title", ["Coinbase data breach exposes x"]), post("a-guide", "Cyber Security Brief — 2026-11-25", [])])).toEqual([]);
  });

  it("keeps the old summary when no story can be named", () => {
    expect(planRetitles([post("cyber-brief-2026-10-01", "Cyber Security Brief — 2026-10-01", ["Inside the Underground Market"])])).toEqual([
      { id: "cyber-brief-2026-10-01", slug: "cyber-brief-2026-10-01", title: "Security news for 1 October 2026", excerpt: "Today's brief: x" },
    ]);
  });
});
