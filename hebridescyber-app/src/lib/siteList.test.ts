import { describe, expect, it } from "vitest";
import { MAX_SITE_LINES, readSiteList, siteAddress } from "./siteList";

const states = (text: string, existing: string[] = [], room: number | null = 100) => readSiteList(text, existing, room).lines.map((l) => [l.url, l.state]);

describe("siteAddress", () => {
  it.each([
    ["shop.example", "https://shop.example"],
    [" HTTP://Shop.Example/ ", "http://shop.example"],
    ["https://shop.example/store?x=1#top", "https://shop.example/store"],
    ["shop.example:8443", "https://shop.example:8443"],
    ["b\u00fccher.example", "https://xn--bcher-kva.example"],
  ])("reads %s", (raw, url) => expect(siteAddress(raw)).toBe(url));

  it.each(["", "Client One", "=HYPERLINK(\"https://a.example\")", "me@shop.example", "https://user:pw@shop.example", "ftp://shop.example", "javascript:alert(1)", "localhost", "10.0.0.1", "[::1]", "2130706433", "-shop.example"])("refuses %s", (raw) => expect(siteAddress(raw)).toBeNull());
});

describe("readSiteList", () => {
  it("says what would happen to every line, in order", () => {
    expect(states("new.example\nhttps://OLD.example/\nnot a site\nhttp://new.example\nlast.example\nmore.example", ["http://old.example"], 2)).toEqual([
      ["https://new.example", "add"],
      ["https://old.example", "already"],
      [null, "not_a_site"],
      ["http://new.example", "repeat"],
      ["https://last.example", "add"],
      ["https://more.example", "no_room"],
    ]);
  });

  it("finds the address in a CSV, past names, quotes and formulas", () => {
    expect(states('\ufeffClient,Website\r\n"Smith, Jones ""& Co""",https://smith.example\r\n5" Pipes Ltd,pipes.example\r\n=1+1,ok.example\r\n,,\r\n')).toEqual([
      [null, "not_a_site"],
      ["https://smith.example", "add"],
      ["https://pipes.example", "add"],
      ["https://ok.example", "add"],
    ]);
  });

  it("shows every address on a line, not just the first", () => {
    expect(states("a.example, b.example; c.example")).toEqual([["https://a.example", "add"], ["https://b.example", "add"], ["https://c.example", "add"]]);
    expect(readSiteList(Array.from({ length: 1001 }, (_, i) => `s${i}.example`).join(","), [], null)).toMatchObject({ tooMany: true, lines: { length: 1000 } });
  });

  it("reads 1,000 lines and says when there were more", () => {
    const list = (n: number) => Array.from({ length: n }, (_, i) => `s${i}.example`).join("\n");
    expect(readSiteList(list(MAX_SITE_LINES), [], null)).toMatchObject({ tooMany: false, lines: { length: 1000 } });
    expect(readSiteList(list(MAX_SITE_LINES + 1), [], null)).toMatchObject({ tooMany: true, lines: { length: 1000 } });
  });

  it("has nothing to add when the plan is full or over", () => {
    expect(states("a.example", [], 0)).toEqual([["https://a.example", "no_room"]]);
    expect(states("a.example", [], -2)).toEqual([["https://a.example", "no_room"]]);
  });
});
