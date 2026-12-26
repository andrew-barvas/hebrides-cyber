// @vitest-environment node
import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";

const SRC = path.resolve(__dirname, "..");
const WORKFLOWS = path.resolve(SRC, "../../.github/workflows");

/** Run by hand on a developer's machine, where naming the account is the point. */
const LOCAL_ONLY: Record<string, string> = {
  "scripts/scan-local.ts": "scan:local",
  "scripts/seed-users.ts": "seed:users",
  "scripts/erase-user-data.ts": "account:erase",
  "scripts/outreach-snapshot.ts": "outreach",
};
/** set-plan.yml masks the address before this runs. */
const MASKED = new Set(["scripts/set-plan.ts"]);

/** Names that hold a customer's site, address or own wording wherever they appear. */
const CUSTOMER = new Set(["targetUrl", "target_url", "host", "target_host", "hostname", "domain", "email", "recipient", "github_repo", "kitItemName"]);
const SAFE_CALLS = new Set(["forPublicLog", "logSafe"]);

/** Log calls that print a customer's details, or a job's collected errors, as they are. */
function leaks(fileName: string, source: string): string[] {
  if (!/console\.|\blog\(/.test(source)) return []; // parsing is the slow part
  const file = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true);
  const found: string[] = [];

  const isLogCall = (n: ts.Node): n is ts.CallExpression =>
    ts.isCallExpression(n) &&
    ((ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression) && n.expression.expression.text === "console") ||
      (ts.isIdentifier(n.expression) && n.expression.text === "log"));

  const visit = (node: ts.Node, errorVars: ReadonlySet<string>) => {
    let vars = errorVars;
    if (ts.isForOfStatement(node) && /(errors|Fallbacks|warnings)$/.test(node.expression.getText(file)) && ts.isVariableDeclarationList(node.initializer)) {
      vars = new Set([...errorVars, node.initializer.declarations[0].name.getText(file)]);
    }
    if (isLogCall(node)) {
      const check = (n: ts.Node) => {
        if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && SAFE_CALLS.has(n.expression.text)) return;
        if (ts.isIdentifier(n) && (CUSTOMER.has(n.text) || vars.has(n.text))) {
          found.push(`${fileName}:${file.getLineAndCharacterOfPosition(n.getStart(file)).line + 1} ${n.text}`);
        }
        ts.forEachChild(n, check);
      };
      node.arguments.forEach(check);
    }
    ts.forEachChild(node, (child) => visit(child, vars));
  };
  visit(file, new Set());
  return found;
}

function sources(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) return sources(full);
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [full] : [];
  });
}

describe("what the jobs print to the public Actions logs", () => {
  const files = [...sources(path.join(SRC, "lib")), ...sources(path.join(SRC, "scripts"))].map((full) => ({
    name: path.relative(SRC, full).replace(/\\/g, "/"),
    full,
  }));

  it("never names a customer's site or address, or an error that could", () => {
    const found = files.filter((f) => !(f.name in LOCAL_ONLY) && !MASKED.has(f.name)).flatMap((f) => leaks(f.name, fs.readFileSync(f.full, "utf8")));
    expect(found, "Log the row or account id, and pass error text through forPublicLog").toEqual([]);
  }, 60_000); // it parses every file

  const workflows = fs.readdirSync(WORKFLOWS).map((f) => fs.readFileSync(path.join(WORKFLOWS, f), "utf8").replace(/^\s*#.*$/gm, ""));

  it("runs the scripts that do name one only by hand", () => {
    for (const [file, npmName] of Object.entries(LOCAL_ONLY)) {
      expect(workflows.filter((w) => w.includes(`npm run ${npmName}`) || w.includes(file)), file).toEqual([]);
    }
  });

  it("masks the address in set-plan.yml before any step prints it", () => {
    const steps = fs.readFileSync(path.join(WORKFLOWS, "set-plan.yml"), "utf8").replace(/\r\n/g, "\n").split("    steps:\n")[1];
    const mask = steps.indexOf("::add-mask::");
    const firstUse = steps.search(/\$\{\{\s*inputs\.(email|reason)/);
    expect(mask).toBeGreaterThan(-1);
    expect(mask).toBeLessThan(firstUse);
  });
});

describe("leaks", () => {
  it.each([
    ["console.log(`claimed ${job.target_url}`)", 1],
    ["console.error('failed for', host)", 1],
    ["log(`${kitItemName(item)}: ok`)", 1],
    ["for (const e of summary.errors) console.error(`- ${e}`)", 1],
    ["for (const e of summary.errors) console.error(`- ${forPublicLog(e)}`)", 0],
    ["console.error(`owner ${ownerId}: ${forPublicLog(host)}`)", 0],
    ["console.log(`${summary.hostsChecked} site(s)`)", 0],
  ])("%s", (source, count) => {
    expect(leaks("x.ts", source)).toHaveLength(count);
  });
});
