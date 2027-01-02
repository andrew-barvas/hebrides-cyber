import { readFile } from "node:fs/promises";
import path from "node:path";
import type { Page } from "@playwright/test";

type Violation = { id: string; help: string; nodes: { target: string[]; failureSummary?: string }[] };
declare const axe: { run: (context: Document, options: object) => Promise<{ violations: Violation[] }> };

const AXE = path.join(process.cwd(), "node_modules/axe-core/axe.min.js");
const THEMES = ["dark", "light"] as const;

/** What axe finds wrong on the open page in both themes: WCAG 2.2 A and AA, and its landmark and heading advice. */
export async function accessibilityProblems(page: Page): Promise<string[]> {
  // Colours are measured as they stand, so nothing may be part-way through a fade.
  await page.emulateMedia({ reducedMotion: "reduce" });
  // Evaluated, not added as a script tag: the site's own script rules would refuse one.
  await page.evaluate(`${await readFile(AXE, "utf8")};0`);
  const problems: string[] = [];
  for (const theme of THEMES) {
    await page.evaluate((dark) => document.documentElement.classList.toggle("dark", dark), theme === "dark");
    // Measured only once the new colours are painted: before that, half the page still has the old ones.
    await page.evaluate(async () => {
      for (let i = 0; i < 2; i++) await new Promise((done) => requestAnimationFrame(done));
      // Until none is left: a link that takes its colour from fading text starts its own fade when that one ends.
      for (;;) {
        const fading = document.getAnimations().filter((a) => a.playState === "running");
        if (fading.length === 0) break;
        await Promise.all(fading.map((a) => a.finished.catch(() => undefined)));
        await new Promise((done) => requestAnimationFrame(done));
      }
    });
    const found = await page.evaluate(async () => {
      const { violations } = await axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"], resultTypes: ["violations"] });
      return violations.flatMap((v) => v.nodes.map((n) => `${v.id}: ${n.target.join(" ")} (${/contrast of [\d.]+ \(.*?\)/.exec(n.failureSummary ?? "")?.[0] ?? v.help})`));
    });
    problems.push(...found.map((p) => `${theme}: ${p}`));
  }
  return problems;
}
