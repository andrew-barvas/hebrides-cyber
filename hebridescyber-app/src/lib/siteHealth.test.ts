import { describe, expect, it } from "vitest";
import { basicChecks, blockedRating, brokenLinks, formatBytes, formatMs, shiftRating, slowedDown } from "./siteHealth";

describe("slowedDown", () => {
  // Newest first, not counting this scan.
  const usual = [1000, 1100, 900, 1000];
  it("needs two slow scans in a row", () => {
    expect(slowedDown(4000, [3900, ...usual])).toEqual({ nowMs: 4000, usualMs: 1000 });
    expect(slowedDown(4000, usual)).toBeNull();
    expect(slowedDown(1000, [3900, ...usual])).toBeNull();
  });
  it("speaks once: the third slow scan in a row says nothing", () => {
    expect(slowedDown(4000, [4000, 3900, ...usual])).toBeNull();
  });
  it("needs a slowdown a visitor would notice, both in share and in seconds", () => {
    expect(slowedDown(1900, [1900, ...usual])).toBeNull(); // nearly double, but under a second and a half more
    expect(slowedDown(7600, [7600, 6000, 6000, 6000])).toBeNull(); // 1.6 s more, but only a quarter slower
  });
  it("needs three earlier scans to know what is usual, and one odd one doesn't move it", () => {
    expect(slowedDown(4000, [3900, 1000, 1000])).toBeNull();
    expect(slowedDown(4000, [3900, 1000, 9000, 1000])).toEqual({ nowMs: 4000, usualMs: 1000 });
  });
  it("says nothing when this visit couldn't be timed", () => expect(slowedDown(null, [3900, ...usual])).toBeNull());
});

describe("wording", () => {
  it("shows times and sizes a person can read, and says when they aren't known", () => {
    expect([null, 120, 999, 1000, 2460].map(formatMs)).toEqual(["Not measured", "120 ms", "999 ms", "1.0 s", "2.5 s"]);
    expect([null, 0, 900, 25_400, 3_456_000].map(formatBytes)).toEqual(["Unknown", "0 KB", "1 KB", "25 KB", "3.5 MB"]);
  });
});

describe("ratings", () => {
  it("follow the published limits, and say nothing about what wasn't measured", () => {
    expect([0, 0.1, 0.11, 0.25, 0.26].map((v) => shiftRating(v)?.tone)).toEqual(["brand", "brand", "warning", "warning", "danger"]);
    expect([0, 200, 201, 600, 601].map((v) => blockedRating(v)?.tone)).toEqual(["brand", "brand", "warning", "warning", "danger"]);
    expect([shiftRating(null), shiftRating(undefined), blockedRating(null), blockedRating(undefined)]).toEqual([null, null, null, null]);
  });
});

describe("basicChecks", () => {
  const good = { titleLength: 30, descriptionLength: 120, headings: 1, language: true, fitsPhones: true, canonical: true, sharePreview: true, hiddenFromSearch: false };
  const failing = (over: Partial<typeof good>) => basicChecks({ ...good, ...over }).flatMap((c) => (c.ok ? [] : c.id));
  it("passes a page with everything in place, and names each thing that isn't", () => {
    expect(failing({})).toEqual([]);
    expect(failing({ titleLength: 0, descriptionLength: 0, headings: 0, language: false, fitsPhones: false, canonical: false, sharePreview: false, hiddenFromSearch: true })).toHaveLength(8);
  });
  it("mentions a title or description too long to show", () => expect(failing({ titleLength: 90, descriptionLength: 400 })).toEqual(["title", "description"]));
});

describe("brokenLinks", () => {
  const page = (url: string, status: number, linkedFrom?: string) => ({ url, status, ...(linkedFrom ? { linkedFrom } : {}) });
  const home = "https://x.test/";
  it("counts only pages that are gone and that something links to", () => {
    const pages = [page(home, 200), page(`${home}gone`, 404, home), page(`${home}removed`, 410, home), page(`${home}private`, 403, home), page(`${home}down`, 500, home), page(`${home}from-an-archive`, 404)];
    expect(brokenLinks({ status: "partial", tracksLinks: true, pages })).toEqual({ pages: 6, complete: false, links: [{ url: `${home}gone`, status: 404, linkedFrom: home }, { url: `${home}removed`, status: 410, linkedFrom: home }] });
  });
  it("is not checked, never none, without a crawl that recorded links", () => {
    for (const crawl of [undefined, null, { status: "error", note: "x" }, { status: "checked", pages: [page(home, 200)] }]) expect(brokenLinks(crawl)).toBeNull();
  });
});
