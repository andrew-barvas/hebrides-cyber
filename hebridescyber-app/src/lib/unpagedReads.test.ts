// @vitest-environment node
// Supabase returns at most 1,000 rows for a read, whatever .limit() asks for,
// and says nothing when it cuts one short. A job that reads a large table
// without paging therefore skips the rest of a big account's sites or findings
// silently. This test reads the source of every script in src/scripts, and of
// every module they import, and fails on such a read of a large table.
//
// If it fails on your change: use readAllRows (pagedRead.ts). Only when the
// query itself can never match 1,000 rows, add it to SAFE with the reason.
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const SRC = path.resolve(__dirname, "..");
const ROW_CAP = 1000;

/** Tables that hold a row per account, site, scan, finding or asset. */
const LARGE_TABLES = new Set([
  "users",
  "subscriptions",
  "monitored_targets",
  "verifications",
  "scans",
  "scan_results",
  "scan_jobs",
  "version_reads",
  "finding_lifecycle",
  "finding_triage",
  "finding_assignments",
  "finding_work_status",
  "ticket_links",
  "asset_inventory",
  "assets",
  "asset_sources",
  "threat_assets",
  "threat_exposures",
  "threat_exposure_events",
  "emerging_threat_alerts",
]);

/**
 * "<file> <table>": how many unpaged reads of that table the file has, and why
 * each can never match 1,000 rows.
 */
const SAFE: Record<string, [number, string]> = {
  "lib/accountErasure.ts users": [1, "one account, by id or email (.maybeSingle() on both branches)"],
  "lib/assetRegister/hooks.ts asset_inventory": [1, "200 hostnames at a time, unique per account"],
  "lib/assetRegister/store.ts assets": [2, "200 keys at a time, unique per account and kind"],
  "lib/emergingThreatAlerts.ts subscriptions": [1, "our own admins without a paid plan, one row each"],
  "lib/emergingThreatAlerts.ts users": [1, "our own admins"],
  "lib/engagementReports.ts scan_results": [1, "100 scans at a time, one row each"],
  "lib/exploitability/load.ts scan_results": [1, "one scan per host in one engagement's signed scope"],
  "lib/findingAssignments.ts users": [1, "the members of one team"],
  "lib/findingsView.ts scan_results": [1, "one scan per host, from at most 500 scans"],
  "lib/kevRecheck/service.ts emerging_threat_alerts": [1, "the known-exploited CVEs one recheck of one site covers"],
  "lib/kitWatch/job.ts emerging_threat_alerts": [1, "the known-exploited CVEs open on one piece of kit"],
  "lib/lookoutCustomer.ts users": [2, "one account by id or email; then at most 100 ids at a time from the due list"],
  "lib/planAccess.ts subscriptions": [1, "the linked accounts of one partner, one row each"],
  "lib/planAccess.ts users": [1, "the linked accounts of one partner, one row each"],
  "lib/reportTrends.ts scan_results": [1, "200 scans at a time, one row each"],
  "lib/scanEvidence.ts scan_results": [1, "one scan per host, from at most 500 scans"],
  "lib/scanEvidence.ts version_reads": [1, "one scan per host, from at most 500 scans"],
  "lib/siteChanges.ts scan_results": [1, "50 scans at a time, one row each"],
  "lib/siteChanges.ts scans": [1, "both uses take at most 300, and the answer says when there were more"],
  "lib/teamAccess.ts users": [1, "the owners of the teams one person belongs to"],
  "lib/threatWatch/alerts.ts users": [1, "one account's owner and team admins"],
  "lib/threatWatch/exposures.ts threat_assets": [1, "the assets on one page of results"],
  "lib/threatWatch/threatTickets.ts threat_exposures": [1, "by id, for at most 1,000 tickets"],
  "lib/threatWatch/tracker.ts threat_assets": [1, "200 ids at a time"],
  "scripts/verify-scan-run.ts scan_jobs": [1, "the jobs one Actions run claimed: 15 for each of a few shards"],
  "scripts/verify-scan-run.ts scan_results": [1, "that run's scans, one row each"],
  "scripts/verify-scan-run.ts version_reads": [1, "that run's scans, one row each"],
};

/**
 * Reads that CAN be cut short on a large account and still need paging, with
 * what goes wrong past 1,000 rows. Not safe, only known: this list may shrink
 * but never grow.
 */
const KNOWN_GAPS: Record<string, [number, string]> = {
  "lib/accountErasure.ts scans": [1, "an erased account's older scans are left out of the plan"],
  "lib/assetRegister/store.ts asset_sources": [1, "200 assets at a time, but an asset can have several sources"],
  "lib/assetRegister/store.ts monitored_targets": [2, "sites past the cap look removed to the register"],
  "lib/easmDiscovery.ts asset_inventory": [1, "known hostnames past the cap look new"],
  "lib/easmPipeline.ts monitored_targets": [1, "sites past the cap are never swept"],
  "lib/easmPipeline.ts subscriptions": [1, "accounts past the cap are never swept"],
  "lib/emergingThreatAlerts.ts subscriptions": [1, "accounts past the cap get no alerts"],
  "lib/estatePriority.ts assets": [1, "context past the cap reads as normal"],
  "lib/estatePriority.ts monitored_targets": [1, "context past the cap reads as normal"],
  "lib/findingAssignments.ts finding_assignments": [1, "assignments past the cap show as nobody"],
  "lib/findingsView.ts finding_lifecycle": [1, "asks for 5,001 and gets 1,000, so `truncated` is never set"],
  "lib/findingWork.ts finding_work_status": [1, "work statuses past the cap show as open"],
  "lib/kevRecheck/service.ts emerging_threat_alerts": [1, "one CVE across every site of an account"],
  "lib/monthlyDigest.ts monitored_targets": [1, "sites past the cap are left out of the email"],
  "lib/monthlyDigest.ts scans": [1, "45 days of scans: older ones, and the comparison, drop out first"],
  "lib/monthlyDigest.ts subscriptions": [1, "accounts past the cap get no email"],
  "lib/newsletter.ts scan_results": [1, "a week of every scan: the published figures come out low"],
  "lib/reportTrends.ts monitored_targets": [1, "sites past the cap have no trend"],
  "lib/reportTrends.ts scans": [1, "asks for 3,000 and gets 1,000, so trends are shorter"],
  "lib/scheduledReports.ts monitored_targets": [1, "sites past the cap are left out of the report"],
  "lib/threatWatch/exposures.ts threat_assets": [1, "a filter by asset kind, 5,000 asked for"],
  "lib/threatWatch/fixReport.ts threat_exposures": [1, "three reads of 5,000 through one helper"],
  "lib/threatWatch/runner.ts scans": [1, "accounts scanned recently, 5,000 rows asked for"],
  "lib/threatWatch/threatTickets.ts ticket_links": [1, "tickets past the cap stay open until a later poll"],
  "lib/ticketLinks.ts ticket_links": [1, "tickets on one site past the cap are not closed"],
  "lib/uptimeService.ts monitored_targets": [1, "a site past the cap reads as not monitored"],
  "lib/weeklyFixEmail.ts subscriptions": [1, "accounts past the cap get no email"],
};

type Read = { table: string; line: number; text: string };

const BOUNDS = new Set(["single", "maybeSingle", "range"]);
const PAGERS = new Set(["readAllRows", "readAllById"]);

/** The unpaged reads of large tables in one file. */
function unpagedReads(fileName: string, source: string): Read[] {
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true);
  const constants = new Map<string, number>();
  const collect = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && ts.isNumericLiteral(n.initializer)) constants.set(n.name.text, Number(n.initializer.text));
    ts.forEachChild(n, collect);
  };
  collect(sf);

  /** A .limit() bounds a read only if the server would honour it. */
  const honoured = (arg: ts.Expression | undefined): boolean => {
    if (!arg) return false;
    if (ts.isNumericLiteral(arg)) return Number(arg.text) <= ROW_CAP;
    if (ts.isIdentifier(arg)) return (constants.get(arg.text) ?? 0) <= ROW_CAP;
    if (ts.isBinaryExpression(arg) && ts.isIdentifier(arg.left) && ts.isNumericLiteral(arg.right)) return (constants.get(arg.left.text) ?? 0) + Number(arg.right.text) <= ROW_CAP;
    return true;
  };
  const bounds = (call: ts.CallExpression): boolean => {
    if (!ts.isPropertyAccessExpression(call.expression)) return false;
    const method = call.expression.name.text;
    return BOUNDS.has(method) || (method === "limit" && honoured(call.arguments[0]));
  };
  /** Whether a query kept in a variable is bounded where it is used, later in the same function. */
  const boundedLater = (name: string, scope: ts.Node): boolean => {
    let found = false;
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && bounds(n)) {
        let root: ts.Expression = n;
        while (ts.isCallExpression(root) || ts.isPropertyAccessExpression(root) || ts.isParenthesizedExpression(root)) root = root.expression;
        if (ts.isIdentifier(root) && root.text === name) found = true;
      }
      ts.forEachChild(n, visit);
    };
    visit(scope);
    return found;
  };

  const reads: Read[] = [];
  const visit = (n: ts.Node): void => {
    ts.forEachChild(n, visit);
    if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression) || n.expression.name.text !== "from" || n.arguments.length !== 1) return;
    const table = n.arguments[0];
    if (!ts.isStringLiteralLike(table) || !LARGE_TABLES.has(table.text)) return;

    const calls: ts.CallExpression[] = [];
    let top: ts.Node = n;
    while (ts.isPropertyAccessExpression(top.parent) && ts.isCallExpression(top.parent.parent)) {
      top = top.parent.parent;
      calls.push(top as ts.CallExpression);
    }
    const first = calls[0];
    if (!first || (first.expression as ts.PropertyAccessExpression).name.text !== "select") return; // a write
    if (/head:\s*true/.test(first.getText())) return; // a count, no rows
    if (calls.some(bounds)) return;

    let scope: ts.Node = sf;
    for (let p: ts.Node | undefined = n.parent; p; p = p.parent) {
      if (ts.isCallExpression(p) && ts.isIdentifier(p.expression) && PAGERS.has(p.expression.text)) return;
      if (scope === sf && ts.isFunctionLike(p)) scope = p;
    }
    let holder: ts.Node = top;
    while (ts.isConditionalExpression(holder.parent) || ts.isParenthesizedExpression(holder.parent)) holder = holder.parent;
    if (ts.isVariableDeclaration(holder.parent) && ts.isIdentifier(holder.parent.name) && boundedLater(holder.parent.name.text, scope)) return;

    reads.push({ table: table.text, line: sf.getLineAndCharacterOfPosition(n.getStart()).line + 1, text: top.getText().replace(/\s+/g, " ").slice(0, 160) });
  };
  visit(sf);
  return reads;
}

/** Every script, and every module of ours one imports, directly or not. */
function jobFiles(): string[] {
  const scripts = path.join(SRC, "scripts");
  const queue = fs.readdirSync(scripts).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts")).map((f) => path.join(scripts, f));
  const seen = new Set<string>();
  for (let file = queue.pop(); file; file = queue.pop()) {
    if (seen.has(file)) continue;
    seen.add(file);
    for (const { fileName } of ts.preProcessFile(fs.readFileSync(file, "utf8"), true, true).importedFiles) {
      const base = fileName.startsWith("@/") ? path.join(SRC, fileName.slice(2)) : fileName.startsWith(".") ? path.resolve(path.dirname(file), fileName) : null;
      const found = base && [`${base}.ts`, `${base}.tsx`, path.join(base, "index.ts")].find((p) => fs.existsSync(p));
      if (found) queue.push(found);
    }
  }
  return [...seen];
}

describe("large-table reads in scripts and scheduled jobs", () => {
  const files = jobFiles();
  const found = new Map<string, string[]>();
  for (const file of files) {
    const name = path.relative(SRC, file).replace(/\\/g, "/");
    for (const r of unpagedReads(file, fs.readFileSync(file, "utf8"))) {
      const key = `${name} ${r.table}`;
      found.set(key, [...(found.get(key) ?? []), `src/${name}:${r.line} ${r.text}`]);
    }
  }
  const listed = (key: string) => (SAFE[key]?.[0] ?? 0) + (KNOWN_GAPS[key]?.[0] ?? 0);

  it("follows the scripts' imports into the modules that do the reading", () => {
    const names = files.map((f) => path.relative(SRC, f).replace(/\\/g, "/"));
    expect(names).toEqual(expect.arrayContaining(["scripts/enqueue-scheduled-scans.ts", "lib/scanExecution.ts", "lib/slaAlerts.ts", "lib/findingTriage.ts"]));
  });

  it("pages every one, or says why it needn't", () => {
    const unlisted = [...found].filter(([key, reads]) => reads.length > listed(key)).flatMap(([, reads]) => reads);
    expect(unlisted, "Unpaged read of a large table: use readAllRows (src/lib/pagedRead.ts)").toEqual([]);
  });

  it("lists no read that has since been paged or removed", () => {
    const stale = [...new Set([...Object.keys(SAFE), ...Object.keys(KNOWN_GAPS)])].filter((key) => (found.get(key)?.length ?? 0) < listed(key));
    expect(stale, "Remove these entries, or lower their counts").toEqual([]);
  });
});

describe("unpagedReads", () => {
  const count = (source: string) => unpagedReads("x.ts", source).length;

  it.each([
    ["a plain read", `await db.from("scans").select("id").eq("owner", o)`],
    ["a limit above the server's cap", `await db.from("scans").select("id").limit(5000)`],
    ["a named limit above the server's cap", `const MAX = 2000; await db.from("scans").select("id").limit(MAX + 1)`],
    ["a query built in steps and never bounded", `async function f() { let q = db.from("scans").select("id"); q = q.eq("a", 1); return await q; }`],
    ["a bound on some other query", `async function f() { const q = db.from("scans").select("id"); await other.limit(5); return await q; }`],
  ])("flags %s", (_name, source) => {
    expect(count(source)).toBe(1);
  });

  it.each([
    ["readAllRows", `await readAllRows(() => db.from("scans").select("id").eq("owner", o))`],
    ["a page of a range loop", `await db.from("scans").select("id").order("id").range(from, to)`],
    ["a single row", `await db.from("scans").select("id").eq("id", i).maybeSingle()`],
    ["a small limit", `await db.from("scans").select("id").limit(50)`],
    ["a query built in steps, then bounded", `async function f() { let q = db.from("scans").select("id"); return q.order("id").limit(10); }`],
    ["a count", `await db.from("scans").select("id", { count: "exact", head: true })`],
    ["a write", `await db.from("scans").update({ a: 1 }).select("id")`],
    ["a table that stays small", `await db.from("tool_kill_switches").select("tool_name")`],
  ])("allows %s", (_name, source) => {
    expect(count(source)).toBe(0);
  });
});
