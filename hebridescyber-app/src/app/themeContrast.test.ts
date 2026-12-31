import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

// Every faded text colour the site uses, measured on the surfaces it sits on
// (WCAG 1.4.3: 4.5 to 1). tests/e2e/accessibility.spec.ts measures real pages;
// this one names the colour, in a second, and covers screens that test can't open.

const css = readFileSync("src/app/globals.css", "utf8").replace(/\r/g, "");
const REQUIRED = 4.5;

type Rgb = number[];
const blockOf = (selector: string) => css.split(`\n${selector} {\n`)[1].split("\n}")[0];
const colour = (theme: string, name: string): Rgb => {
  const value = new RegExp(`--c-${name}: (\\d+) (\\d+) (\\d+);`).exec(theme);
  if (!value) throw new Error(`--c-${name} not found`);
  return value.slice(1).map(Number);
};
const mix = (top: Rgb, under: Rgb, alpha: number): Rgb => top.map((v, i) => v * alpha + under[i] * (1 - alpha));
const luminance = (c: Rgb) => {
  const [r, g, b] = c.map((v) => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a: Rgb, b: Rgb) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

const TOKENS = { cybertext: "text", neon: "neon", cybermuted: "muted" } as const;
const used = [...new Set(execFileSync("git", ["grep", "-ohE", "\\btext-(cybertext|neon|cybermuted)(/[0-9]+)?", "--", "src/app", "src/components"], { encoding: "utf8" }).trim().split(/\r?\n/))].sort();

/** The strength a faded class really has: its own number, unless this theme's rules raise it. */
function strength(theme: "light" | "dark", cls: string): number {
  const prefix = theme === "light" ? ":root:not(.dark)" : ".dark";
  const at = css.search(new RegExp(`${prefix} .${cls.replace("/", "\\/")}`.replace(/[.()\\/]/g, "\\$&") + "[,\\s]"));
  if (at >= 0) return Number(/\/ ([\d.]+)\)/.exec(css.slice(at, css.indexOf("}", at)))?.[1] ?? 1);
  return cls.includes("/") ? Number(cls.split("/")[1]) / 100 : 1;
}

describe.each([["light", blockOf(":root")], ["dark", blockOf(".dark")]] as const)("text in the %s theme", (theme, tokens) => {
  const page = colour(tokens, "bg");
  const surfaces = { page, panel: colour(tokens, "panel"), "a grey box": mix(colour(tokens, "border"), page, 0.5), "a green box": mix(colour(tokens, "neon"), page, 0.1) };

  it.each(used)("%s can be read", (cls) => {
    const ink = colour(tokens, TOKENS[cls.slice(5).split("/")[0] as keyof typeof TOKENS]);
    const faint = Object.entries(surfaces).flatMap(([name, under]) => {
      const ratio = contrast(mix(ink, under, strength(theme, cls)), under);
      return ratio < REQUIRED ? [`${ratio.toFixed(2)} on ${name}`] : [];
    });
    expect(faint).toEqual([]);
  });
});
