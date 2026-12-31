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
/** Rounded, as a screen shows whole values: 4.502 on paper was 4.49 in the browser. */
const mix = (top: Rgb, under: Rgb, alpha: number): Rgb => top.map((v, i) => Math.round(v * alpha + under[i] * (1 - alpha)));
const luminance = (c: Rgb) => {
  const [r, g, b] = c.map((v) => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a: Rgb, b: Rgb) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

/** Tailwind's -400 shades, which badges and errors use as text on a tint of themselves. */
const SHADES: Record<string, Rgb> = { red: [248, 113, 113], orange: [251, 146, 60], amber: [251, 191, 36], yellow: [250, 204, 21], blue: [96, 165, 250], emerald: [52, 211, 153] };
const TOKENS = { cybertext: "text", neon: "neon", cybermuted: "muted" } as const;
const inUse = (pattern: string) =>
  [...new Set(execFileSync("git", ["grep", "-ohE", pattern, "--", "src/app/*.tsx", "src/components/*.tsx"], { encoding: "utf8" }).trim().split(/\r?\n/))].sort();
/** The public pages' light-theme ink. In the dark theme it gives way to a dark: colour. */
const slateUsed = inUse("\\btext-slatedark(/[0-9]+)?");
const used = inUse("\\btext-(cybertext|neon|cybermuted)(/[0-9]+)?");
const shadesUsed = inUse("\\btext-[a-z]+-400(/[0-9]+)?");

/** This theme's own rule for a class, if it has one. */
function rule(theme: "light" | "dark", cls: string): string | null {
  const prefix = theme === "light" ? ":root:not(.dark)" : ".dark";
  const at = css.search(new RegExp(`${prefix} .${cls.replace("/", "\\/")}`.replace(/[.()\\/]/g, "\\$&") + "[,\\s]"));
  return at >= 0 ? css.slice(css.indexOf("{", at), css.indexOf("}", at)) : null;
}
const faded = (cls: string) => (cls.includes("/") ? Number(cls.split("/")[1]) / 100 : 1);
/** The strength a faded class really has: its own number, unless this theme's rules raise it. */
function strength(theme: "light" | "dark", cls: string): number {
  const own = rule(theme, cls);
  return own ? Number(/\/ ([\d.]+)\)/.exec(own)?.[1] ?? 1) : faded(cls);
}

it.each(slateUsed)("%s can be read on the public pages' light background", (cls) => {
  const [ink, page] = ["slatedark", "slatelight"].map((name) => {
    const hex = new RegExp(`--color-${name}: #([0-9a-f]{6});`).exec(css);
    if (!hex) throw new Error(`--color-${name} not found`);
    return [0, 2, 4].map((i) => parseInt(hex[1].slice(i, i + 2), 16));
  });
  expect(contrast(mix(ink, page, faded(cls)), page)).toBeGreaterThanOrEqual(REQUIRED);
});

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

  it.each(shadesUsed)("%s can be read on a tint of itself", (cls) => {
    const shade = SHADES[cls.slice(5).split("-")[0]];
    const own = /rgb\((\d+) (\d+) (\d+)\)/.exec(rule(theme, cls) ?? "");
    const ink = own ? own.slice(1).map(Number) : shade;
    const ratios = [page, surfaces.panel].flatMap((under) => [0, 0.1, 0.2].map((tint) => mix(shade, under, tint))).map((under) => contrast(mix(ink, under, own ? 1 : faded(cls)), under));
    expect(Math.min(...ratios)).toBeGreaterThanOrEqual(REQUIRED);
  });

  it.each(["danger", "warning"])("%s can be read on a tint of itself", (name) => {
    const ink = colour(tokens, name);
    expect(Math.min(...[0, 0.1].map((tint) => contrast(ink, mix(ink, page, tint))))).toBeGreaterThanOrEqual(REQUIRED);
  });
});
