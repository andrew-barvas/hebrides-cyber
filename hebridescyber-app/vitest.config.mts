import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dirname = path.dirname(fileURLToPath(import.meta.url));

// Unit + integration tests (pure lib functions, API route handlers with a
// mocked Supabase client, component render/interaction tests). Kept
// separate from Playwright, which owns real end-to-end browser tests
// (see playwright.config.ts / tests/e2e/) — this config never starts a
// dev server or a browser.

// A run of one part of the tests (`--shard`, as deploy.yml does) sees only that
// part's coverage, so it can't be held to the floor. deploy.yml puts the parts
// together with --merge-reports and checks the floor there.
const isPart = process.argv.some((arg) => arg.startsWith("--shard"));

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(dirname, "./src"),
    },
  },
  test: {
    globals: true,
    setupFiles: ["./vitest.setup.ts"],
    // Starting jsdom for a file takes longer than most files' tests, so only
    // component tests (.test.tsx) get it. A .test.ts file that needs a browser
    // starts with `// @vitest-environment jsdom`.
    projects: [
      { extends: true, test: { name: "node", environment: "node", include: ["src/**/*.test.ts"] } },
      { extends: true, test: { name: "dom", environment: "jsdom", include: ["src/**/*.test.tsx"] } },
    ],
    coverage: {
      provider: "v8",
      reporter: isPart ? [] : ["text", "html", "json-summary"],
      include: ["src/**/*.{ts,tsx}"],
      exclude: [
        "src/app/**/layout.tsx",
        "src/app/**/page.tsx", // route entrypoints — thin composition, exercised by e2e instead
        "src/app/admin/_tabs/**", // admin tabs were part of admin/page.tsx until the code-split; same exclusion
        "src/app/admin/_shared.tsx",
        "src/**/*.d.ts",
        "src/scripts/**", // standalone GitHub Actions scripts — need real Supabase, out of unit scope
      ],
      // This is a large, mostly-untested-until-now codebase (25k+ LOC) — the
      // thresholds below are a calibrated FLOOR set to the actual numbers
      // achieved as of the first real test-writing pass, not an aspirational
      // target. CI fails on any regression below this floor. Never lower
      // these; raise them (to match, not exceed, whatever `npm run
      // test:unit:coverage` reports) whenever a PR adds real coverage — see
      // the sibling WorldCup2026Predictions project's CLAUDE.md for the
      // same convention this mirrors.
      thresholds: isPart ? undefined : {
        statements: 90.7,
        branches: 84.1,
        functions: 91.9,
        lines: 92.7,
      },
    },
  },
});
