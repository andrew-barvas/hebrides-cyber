// Finishes a standalone build (NEXT_OUTPUT_MODE=standalone), the small package
// deployed to Azure Static Web Apps. Runs after `next build`:
//
//   1. Next leaves static assets and public/ out of .next/standalone, so copy
//      them in (the step Microsoft documents for SWA).
//   2. With --check, fail if the package is over the budget below, or if a
//      library in it can't load because the packaging left out one of its files.
//
// Does nothing after an ordinary build, where .next/standalone doesn't exist.
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, lstatSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

// Azure refuses a site over 250 MB with only "Failed to deploy the Azure
// Functions", after the merge and after migrations have run (#310, #344). It
// doesn't say how it measures, so this counts uncompressed bytes, the largest
// way to count, and leaves room for what Azure adds while packaging.
const BUDGET_MB = 200;

const root = process.cwd();
const standalone = path.join(root, ".next", "standalone");
const check = process.argv.includes("--check");

if (!existsSync(standalone)) {
  if (check) {
    console.error("No .next/standalone to measure. Build with NEXT_OUTPUT_MODE=standalone first.");
    process.exit(1);
  }
  process.exit(0);
}

for (const [from, to] of [
  [path.join(root, ".next", "static"), path.join(standalone, ".next", "static")],
  [path.join(root, "public"), path.join(standalone, "public")],
]) {
  rmSync(to, { recursive: true, force: true });
  cpSync(from, to, { recursive: true });
}

/** Adds each file's size to its package (or top-level folder), without following links. */
function measure(dir, label, totals) {
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    const stat = lstatSync(full);
    if (stat.isDirectory()) measure(full, label, totals);
    else totals.set(label, (totals.get(label) ?? 0) + stat.size);
  }
}

const totals = new Map();
for (const name of readdirSync(standalone)) {
  const full = path.join(standalone, name);
  if (name !== "node_modules") {
    if (lstatSync(full).isDirectory()) measure(full, name, totals);
    else totals.set("(files)", (totals.get("(files)") ?? 0) + lstatSync(full).size);
    continue;
  }
  for (const pkg of readdirSync(full)) {
    if (!lstatSync(path.join(full, pkg)).isDirectory()) continue;
    if (!pkg.startsWith("@")) measure(path.join(full, pkg), `node_modules/${pkg}`, totals);
    else for (const sub of readdirSync(path.join(full, pkg))) measure(path.join(full, pkg, sub), `node_modules/${pkg}/${sub}`, totals);
  }
}

const mb = (bytes) => (bytes / 1024 / 1024).toFixed(1);
const total = [...totals.values()].reduce((a, b) => a + b, 0);
console.log(`Deploy package: ${mb(total)} MB uncompressed (budget ${BUDGET_MB} MB). Largest parts:`);
for (const [label, size] of [...totals].sort((a, b) => b[1] - a[1]).slice(0, 12)) console.log(`  ${mb(size).padStart(7)} MB  ${label}`);

if (check && total > BUDGET_MB * 1024 * 1024) {
  console.error(`::error::The deploy package is ${mb(total)} MB, over the ${BUDGET_MB} MB budget. Azure refuses the site at 250 MB, so make it smaller before merging.`);
  process.exitCode = 1;
}

if (check) {
  // Libraries the server loads at run time, linked here as "<name>-<hash>".
  const links = path.join(standalone, ".next", "node_modules");
  const names = (existsSync(links) ? readdirSync(links) : [])
    .flatMap((n) => (n.startsWith("@") ? readdirSync(path.join(links, n)).map((s) => `${n}/${s}`) : [n]))
    .map((n) => n.replace(/-[0-9a-f]{16}$/, ""));
  if (names.length === 0) {
    console.error("::error::Found no run-time libraries to check in .next/node_modules; has Next changed its layout?");
    process.exitCode = 1;
  }
  // Checked in a copy outside the repo, where nothing can resolve from the repo's own node_modules.
  const copy = mkdtempSync(path.join(tmpdir(), "standalone-"));
  cpSync(standalone, copy, { recursive: true, verbatimSymlinks: true });
  for (const name of names) {
    const run = spawnSync(process.execPath, ["--input-type=module", "-e", "await import(process.argv[1])", name], { cwd: copy, encoding: "utf8", timeout: 60_000 });
    // A library with no root export (read-excel-file) is fine: its subpath is what the app imports.
    if (run.status === 0 || run.stderr.includes("ERR_PACKAGE_PATH_NOT_EXPORTED")) console.log(`  loads: ${name}`);
    else {
      console.error(`::error::${name} can't load from the deploy package. Add the missing file to outputFileTracingIncludes in next.config.mjs.`);
      console.error(run.stderr);
      process.exitCode = 1;
    }
  }
  rmSync(copy, { recursive: true, force: true });
}
