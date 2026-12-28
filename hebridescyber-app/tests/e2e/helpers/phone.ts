import type { Page } from "@playwright/test";

/** What a thumb or an iPhone would trip over inside `scope`. Links in running text are exempt (WCAG 2.5.8). */
export async function phoneProblems(page: Page, scope: string) {
  // The set width, not window.innerWidth: a phone browser widens that to fit whatever overflows.
  return page.evaluate(({ selector, width }) => {
    const root = document.querySelector(selector);
    if (!root) return [`${selector} not found`];
    const problems: string[] = [];
    const doc = document.documentElement;
    if (doc.scrollWidth > width + 1) problems.push(`page scrolls sideways: ${doc.scrollWidth}`);
    const name = (e: Element) => `${e.tagName.toLowerCase()} "${(e.getAttribute("aria-label") ?? e.textContent ?? "").trim().slice(0, 50)}"`;
    for (const e of root.querySelectorAll("*")) {
      const r = e.getBoundingClientRect();
      if (r.width <= 1 || r.height <= 1 || e.closest("nav")) continue; // the menu row scrolls by design
      if (r.right > width + 1) problems.push(`${name(e)} runs off the right edge`);
      const field = e.matches("input:not([type=checkbox], [type=radio]), select, textarea");
      if (field && parseFloat(getComputedStyle(e).fontSize) < 16) problems.push(`${name(e)} makes an iPhone zoom in`);
      const target = e.matches("input[type=checkbox], input[type=radio]") ? (e.closest("label") ?? document.querySelector(`label[for="${e.id}"]`) ?? e) : e;
      const inText = e.matches("a") && e.closest("li, p") !== null && !e.className.includes("min-h-");
      if ((field || e.matches("a, button, summary, input")) && !inText && target.getBoundingClientRect().height < 43.5) problems.push(`${name(e)} is ${Math.round(target.getBoundingClientRect().height)}px tall`);
    }
    return problems;
  }, { selector: scope, width: page.viewportSize()!.width });
}
