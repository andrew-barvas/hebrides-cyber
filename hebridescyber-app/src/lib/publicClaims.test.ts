// @vitest-environment node
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { ALLOWED_WORDING, staleWording, unsupportedClaims } from "./publicClaims";

const ROOT = path.resolve(__dirname, "../..");
const read = (file: string) => fs.readFileSync(path.join(ROOT, file), "utf8");

// Signed-in areas, and /exploit, which nothing links to and search engines are
// told to skip until it launches (productSites.ts). Its taglines sit in
// products.ts and are hidden by the same switch.
const NOT_PUBLIC = /^src\/app\/(?:dashboard|admin|account|exploit|api)\//;

const walk = (dir: string): string[] =>
  fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(`${dir}/${e.name}`) : [`${dir}/${e.name}`]));

function resolveImport(from: string, spec: string): string | null {
  const base = spec.startsWith("@/") ? `src/${spec.slice(2)}` : path.posix.join(path.posix.dirname(from), spec);
  for (const end of [".tsx", ".ts", "/index.tsx"]) if (fs.existsSync(path.join(ROOT, base + end))) return base + end;
  return null;
}

/** Every public page, and each component it uses, however deep. */
function publicFiles(): string[] {
  const seen = new Set<string>();
  const queue = walk("src/app").filter((f) => /\.tsx$/.test(f) && !/\.test\./.test(f) && !NOT_PUBLIC.test(f));
  while (queue.length > 0) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const [, spec] of read(file).matchAll(/(?:from|import\()\s*"((?:@\/components|\.)[^"]*)"/g)) {
      const found = resolveImport(file, spec);
      if (found?.endsWith(".tsx")) queue.push(found);
    }
  }
  return [...seen].sort();
}

// Words shown or emailed to the public that live outside a page.
const COPY_FILES = ["src/lib/siteNav.ts", "src/lib/outreach.ts"];

describe("claims on public pages", () => {
  const files = [...publicFiles(), ...COPY_FILES];

  it("reads the pages and the components they use", () => {
    expect(files).toEqual(expect.arrayContaining(["src/app/page.tsx", "src/app/blog/[slug]/page.tsx", "src/components/InstantCheck.tsx"]));
    expect(files.some((f) => f.startsWith("src/app/dashboard/"))).toBe(false);
  });

  it("makes no claim that nobody has checked", () => {
    const problems = files.flatMap((f) => unsupportedClaims(read(f), ALLOWED_WORDING[f]).map((p) => `${f}: "${p.found}" (${p.rule}) ${p.why}`));
    expect(problems, "Reword it, or if it is true, add the wording to ALLOWED_WORDING in publicClaims.ts").toEqual([]);
  });

  it("has no allowed wording left over from a page that changed", () => {
    const stale = Object.entries(ALLOWED_WORDING).flatMap(([f, allowed]) => (files.includes(f) ? staleWording(read(f), allowed) : allowed).map((w) => `${f}: ${w}`));
    expect(stale).toEqual([]);
  });

  it("fails when the homepage starts selling penetration testing", () => {
    const homepage = read("src/app/page.tsx");
    const edited = homepage.replace("<h1", "<p>We offer penetration testing.</p><h1");
    expect(edited).not.toBe(homepage);
    expect(unsupportedClaims(edited, ALLOWED_WORDING["src/app/page.tsx"])).toMatchObject([{ rule: "penetration-testing" }]);
  });
});

describe("unsupportedClaims", () => {
  it.each([
    ["Trusted by 200 firms", "customers"],
    ["We guarantee your site is safe", "guarantee"],
    ["Cyber Essentials certified engineers", "certification"],
    ["24/7 monitoring", "round-the-clock"],
    ["one full scan free", "full-scan"],
    ["Book a pentest today", "penetration-testing"],
  ])("catches %s", (text, rule) => {
    expect(unsupportedClaims(`<p>${text}</p>`)).toMatchObject([{ rule }]);
  });

  it("sees a phrase split over lines, and ignores code comments", () => {
    expect(unsupportedClaims("<p>penetration\r\n   testing</p>")).toHaveLength(1);
    expect(unsupportedClaims("// trusted by nobody yet\n/* penetration test */\n{/* 24/7 */}")).toEqual([]);
  });

  it("allows only the exact wording, not the phrase", () => {
    const page = "<p>Not a penetration test.</p>";
    expect(unsupportedClaims(page, ["Not a penetration test."])).toEqual([]);
    expect(unsupportedClaims(`${page}<p>Buy a penetration test.</p>`, ["Not a penetration test."])).toHaveLength(1);
  });
});
