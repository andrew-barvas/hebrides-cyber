// Reads every place that records an event and holds the catalogue to it, both
// ways: an action that is written must be listed, with a decision on whether
// customers see it, and one that is listed must still be written somewhere.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { ACTIVITY_AREAS } from "./activityAreas";
import { AUDIT_CATALOGUE, RETIRED_ACTIONS, actionsIn, shownAction } from "./auditCatalogue";

const NAME = /^[a-z0-9]+(?:_[a-z0-9]+)*(?:\.[a-z0-9_]+)+$/;
/** Names put together as the code runs, and what they can come out as. */
const BUILT: Record<string, string[]> = {
  "`threat_exposure.${kind}`": ["mitigation_recorded", "mitigation_removed"].map((k) => `threat_exposure.${k}`),
  "`phishing_campaign.${PAST[body.action]}`": ["scheduled", "paused", "resumed", "cancelled"].map((k) => `phishing_campaign.${k}`),
  "`engagement_finding.${verb}`": ["confirmed", "withdrawn", "updated"].map((k) => `engagement_finding.${k}`),
  "`discovered_host.${body.decision}`": ["accepted", "rejected", "third_party"].map((k) => `discovered_host.${k}`),
};
const RECORDERS = new Set(["logAuditEvent", "audit", "markProcessed"]);

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) return e.name === "__tests__" ? [] : files(path);
    return /\.ts$/.test(e.name) && !/\.test\.ts$/.test(e.name) ? [path] : [];
  });
}

function recorded(): Map<string, string> {
  const found = new Map<string, string>();
  for (const path of ["src/lib", "src/pages/api", "src/scripts"].flatMap(files)) {
    const text = readFileSync(path, "utf8");
    if (path.endsWith("auditCatalogue.ts") || !/action|audit\(|markProcessed\(/.test(text)) continue;
    const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
    let indirect = false;
    const take = (node: ts.Expression) => {
      if (ts.isStringLiteralLike(node)) return void (NAME.test(node.text) && found.set(node.text, path));
      if (ts.isConditionalExpression(node)) return void (take(node.whenTrue), take(node.whenFalse));
      if (ts.isTemplateExpression(node)) {
        const names = BUILT[node.getText()];
        if (!names) throw new Error(`${path} builds an audit action as it runs: ${node.getText()}. List what it can be in BUILT.`);
        return names.forEach((n) => found.set(n, path));
      }
      indirect = true;
    };
    const visit = (node: ts.Node) => {
      // Some files hand their events to a recorder passed in, or gather them up first.
      if (ts.isPropertyAssignment(node) && node.name.getText() === "action" && /^[`"].*\.|\? "/.test(node.initializer.getText())) take(node.initializer);
      if (ts.isCallExpression(node) && RECORDERS.has(node.expression.getText())) {
        if (node.expression.getText() === "logAuditEvent") {
          const event = node.arguments[1];
          const action = event && ts.isObjectLiteralExpression(event) ? event.properties.find((p) => p.name?.getText() === "action") : undefined;
          if (action && ts.isPropertyAssignment(action)) take(action.initializer);
          else indirect = true;
        } else if (node.arguments.length) take(node.arguments[node.expression.getText() === "markProcessed" ? 1 : 0]);
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
    // The name comes from elsewhere in the file, so take every name-shaped text
    // that starts like an action we know or has "action" beside it.
    if (indirect) {
      const known = new Set(Object.keys(AUDIT_CATALOGUE).map((a) => a.split(".")[0]));
      const sweep = (node: ts.Node) => {
        if (ts.isStringLiteralLike(node) && NAME.test(node.text) && known.has(node.text.split(".")[0])) found.set(node.text, path);
        ts.forEachChild(node, sweep);
      };
      sweep(source);
    }
  }
  return found;
}

describe("the audit catalogue", () => {
  const written = recorded();

  it("lists every action the code records", () => {
    expect(written.size).toBeGreaterThan(150);
    expect([...written].filter(([a]) => !Object.hasOwn(AUDIT_CATALOGUE, a))).toEqual([]);
  });

  it("lists nothing the code no longer records, except the retired actions old entries still use", () => {
    expect(Object.keys(AUDIT_CATALOGUE).filter((a) => !written.has(a))).toEqual([...RETIRED_ACTIONS]);
  });

  it("still shows people added to a team before everyone had to accept an invitation", () => {
    expect(shownAction("team_member.invited")).toMatchObject({ area: "team", details: ["invited_email", "role"] });
  });

  it("shows the changes a customer has to be able to answer for", () => {
    for (const a of ["team.invite_created", "team_member.role_changed", "team_member.removed", "api_key.created", "api_key.revoked", "engagement_scope.host_added", "audit_log.exported", "two_factor.removed"]) {
      expect(shownAction(a), a).not.toBeNull();
    }
  });

  it("never offers a detail that could hold a secret, an error or a private reason", () => {
    const details = Object.values(AUDIT_CATALOGUE).flatMap((e) => ("area" in e && e.details !== "all" ? e.details : []));
    for (const banned of ["owner", "error", "note", "secret", "token", "token_prefix", "secret_id", "evidence_sha256", "grant_reason"]) expect(details).not.toContain(banned);
  });

  it("hides what it doesn't know, and every area has something in it", () => {
    expect(shownAction("made_up.event")).toBeNull();
    expect(shownAction("constructor")).toBeNull();
    expect(shownAction("phishing_campaign.scheduled")).toBeNull();
    for (const area of Object.keys(ACTIVITY_AREAS)) expect(actionsIn(area as keyof typeof ACTIVITY_AREAS).length, area).toBeGreaterThan(0);
  });
});
