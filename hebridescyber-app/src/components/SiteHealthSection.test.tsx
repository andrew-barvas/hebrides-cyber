import { describe, expect, it } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import type { SiteHealth } from "@/lib/siteHealth";
import { SiteHealthSection } from "./SiteHealthSection";

const issue = (n: number, impact: "critical" | "minor" | "serious") => ({ id: `rule-${n}`, impact, help: `Problem ${n}`, helpUrl: `https://dequeuniversity.com/rules/axe/4.13/rule-${n}`, count: n, examples: [`#el-${n}`] });
const HEALTH: SiteHealth = {
  speed: { firstResponseMs: 180, firstPaintMs: 900, largestPaintMs: 4600, loadMs: 5200, requests: 84, bytes: 4_000_000 },
  accessibility: { rules: 40, issues: [issue(1, "minor"), issue(2, "critical"), issue(3, "serious"), issue(4, "minor"), issue(5, "minor"), issue(6, "minor")] },
  outside: { total: 2, sources: [{ host: "tags.test", requests: 12, scripts: 9, bytes: 1_000_000, slowestMs: 1400 }, { host: "fonts.test", requests: 1, scripts: 0, bytes: null, slowestMs: null }] },
};

describe("SiteHealthSection", () => {
  it("shows nothing for a scan from before this was measured", () => {
    const { container } = render(<SiteHealthSection health={undefined} history={[]} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("says it is one visit and never part of the security score", () => {
    render(<SiteHealthSection health={HEALTH} history={[]} />);
    expect(screen.getByText(/doesn't change your security score/)).toBeInTheDocument();
    expect(screen.getByText(/one visit/)).toBeInTheDocument();
    expect(screen.getByText("4.6 s")).toBeInTheDocument();
    expect(screen.getByText(/^Slow/)).toBeInTheDocument();
  });

  it("lists accessibility problems worst first, a few at a time, and never claims the page passes", () => {
    render(<SiteHealthSection health={HEALTH} history={[]} />);
    const shown = () => screen.getAllByText(/^Problem \d$/).map((e) => e.textContent);
    expect(shown()).toEqual(["Problem 2", "Problem 3", "Problem 6", "Problem 5", "Problem 4"]);
    fireEvent.click(screen.getByRole("button", { name: "Show all 6" }));
    expect(shown()).toHaveLength(6);
    expect(screen.getByText(/find only some/)).toBeInTheDocument();
  });

  it("keeps the caveat when no problem was found", () => {
    render(<SiteHealthSection health={{ ...HEALTH, accessibility: { rules: 40, issues: [] } }} history={[]} />);
    expect(screen.getByText(/None of the 40 rules/)).toBeInTheDocument();
    expect(screen.getByText(/find only some/)).toBeInTheDocument();
  });

  it("shows an unknown size as unknown", () => {
    render(<SiteHealthSection health={HEALTH} history={[]} />);
    expect(screen.getByText(/fonts\.test/).closest("li")).toHaveTextContent("Size unknown");
    expect(screen.getByText(/tags\.test/).closest("li")).toHaveTextContent("12 files, 9 of them scripts");
  });

  it("says which parts weren't checked, not that they are fine", () => {
    render(<SiteHealthSection health={{ speed: null, accessibility: null, outside: null }} history={[]} />);
    expect(screen.getAllByText(/couldn't/)).toHaveLength(3);
    expect(screen.queryByText(/None of/)).toBeNull();
  });

  it("draws a trend once two visits have been timed", () => {
    const at = (d: number, ms: number) => ({ date: `2026-12-0${d}T10:00:00Z`, ms });
    const { rerender } = render(<SiteHealthSection health={HEALTH} history={[at(1, 1200)]} />);
    expect(screen.queryByRole("slider")).toBeNull();
    rerender(<SiteHealthSection health={HEALTH} history={[at(1, 1200), at(2, 4600)]} />);
    expect(screen.getByRole("slider")).toHaveAttribute("aria-valuetext", expect.stringContaining("4.6"));
  });

  const FULL: SiteHealth = {
    ...HEALTH,
    speed: { ...HEALTH.speed!, layoutShift: 0.02, blockedMs: 0, mainContent: { what: "img.hero", answerMs: 180, waitMs: 400, downloadMs: 3000, drawMs: 1020 } },
    phone: { firstResponseMs: 900, firstPaintMs: 3100, largestPaintMs: 6200, loadMs: 14_000, requests: 90, bytes: 3_700_000, layoutShift: 0.31, blockedMs: 740, mainContent: null },
    savings: [
      { id: "blocking", total: 5, files: [{ host: "www.example.com", path: "/assets/a-very-long-stylesheet-name-from-a-page-builder.min.css", bytes: 180_000 }, { host: "fonts.example.net", path: "/css2", bytes: 2_000 }, { host: "www.example.com", path: "/theme.css", bytes: 1_900 }, { host: "www.example.com", path: "/print.css", bytes: 900 }] },
      { id: "heavy-image", total: 1, files: [{ host: "www.example.com", path: "/images/hero.jpg", bytes: 1_400_000 }] },
    ],
    timeline: { total: 96, files: Array.from({ length: 20 }, (_, i) => ({ host: "www.example.com", path: i === 0 ? "/" : `/assets/file-${i}.js`, kind: i === 0 ? ("page" as const) : ("script" as const), startMs: i * 200, ms: 300 + i * 20, bytes: 20_000, blocking: i === 1 })) },
    missing: { total: 1, files: [{ host: "www.example.com", path: "/images/old-logo.png", kind: "image", status: 404 }] },
    basics: { titleLength: 82, descriptionLength: 0, headings: 1, language: true, fitsPhones: true, canonical: true, sharePreview: false, hiddenFromSearch: false },
  };
  const CRAWL = { status: "checked", tracksLinks: true, pages: [{ url: "https://x.test/", status: 200 }, { url: "https://x.test/gone", status: 404, linkedFrom: "https://x.test/" }] };

  it("leaves out the parts an older scan never measured", () => {
    render(<SiteHealthSection health={HEALTH} history={[]} />);
    for (const title of ["On a phone", "What would make it faster", "How it loaded", "Broken links and missing files", "Search engines and sharing"]) expect(screen.queryByText(title)).toBeNull();
    expect(screen.queryByText("Moves while loading")).toBeNull();
  });

  it("shows the phone visit, where the wait went and what to change", () => {
    render(<SiteHealthSection health={FULL} history={[]} crawl={CRAWL} />);
    expect(screen.getByText("6.2 s")).toBeInTheDocument();
    expect(screen.getByText(/The longest part of the wait was downloading it: 3.0 s of 4.6 s/)).toBeInTheDocument();
    expect(screen.getByText("0 ms")).toBeInTheDocument();
    expect(screen.getByText("Very large images").closest("li")).toHaveTextContent("www.example.com/images/hero.jpg1.4 MB");
    expect(screen.getByText("and 2 more")).toBeInTheDocument();
    expect(screen.getByText("https://x.test/gone").closest("li")).toHaveTextContent("Linked from https://x.test/");
    expect(screen.getByText("www.example.com/images/old-logo.png")).toBeInTheDocument();
    expect(screen.getByText(/The title is 82 characters/)).toHaveTextContent(/^To fix: /);
  });

  it("shows the timeline a few files at a time", () => {
    render(<SiteHealthSection health={FULL} history={[]} />);
    expect(screen.getByText("file-1.js").closest("li")).toHaveTextContent("held up the page");
    expect(screen.queryByText("file-15.js")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show 20 files" }));
    expect(screen.getByText("file-15.js")).toBeInTheDocument();
    expect(screen.getByText("Showing the first 20 of 96 files.")).toBeInTheDocument();
  });

  it("says a new part wasn't checked, not that it is fine", () => {
    render(<SiteHealthSection health={{ ...HEALTH, phone: null, savings: null, timeline: null, missing: null, basics: null }} history={[]} crawl={{ status: "error" }} />);
    expect(screen.getAllByText(/couldn't/)).toHaveLength(6);
    expect(screen.queryByText(/No broken links/)).toBeNull();
    expect(screen.queryByText(/^Every image/)).toBeNull();
  });

  it("says so when the page never finished on a phone", () => {
    render(<SiteHealthSection health={{ ...FULL, phone: { ...FULL.phone!, largestPaintMs: null, loadMs: null, unfinished: true } }} history={[]} />);
    expect(screen.getByText("Over 25 s")).toBeInTheDocument();
    expect(screen.getByText("The page was still loading")).toBeInTheDocument();
  });
});
