// @vitest-environment node
// Every customer route that takes an id (in its path, its query or its body)
// or another account's id, called by a second account that has the top plan and
// knows the id. The server's database client bypasses the
// database's own rules, so each route has to check ownership itself.
//
// Each case runs twice. The owner's call must get past the ownership check, or
// the case proves nothing. The other account's must be refused, show nothing of the owner's, and change nothing.
//
// A new route that takes an id fails the first test until it has a case or a
// reason not to.
import { randomUUID } from "node:crypto";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { NextApiHandler } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createMocks } from "node-mocks-http";
import { mintApiKey } from "../../src/lib/apiKeys";
import { API_SCOPES } from "../../src/lib/apiScopes";
import { TOOLS } from "../../src/lib/assistant/tools";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";

const { state } = vi.hoisted(() => {
  delete process.env.CREDENTIALS_ENC_KEY; // stops the login recorder before it opens a browser
  process.env.THREAT_WATCH_ENABLED = "true";
  process.env.ASSET_REGISTER_ENABLED = "true";
  process.env.EXPLOIT_REQUESTS_ENABLED = "true";
  process.env.SCORE_BENCHMARK_ENABLED = "true";
  return { state: { client: null as unknown } };
});
vi.mock("@/lib/supabaseAdmin", () => ({
  getSupabaseAdmin: () => state.client,
  supabaseAdmin: new Proxy({}, { get: (_t, p) => Reflect.get(state.client as object, p) }),
}));
vi.mock("@/lib/email", async (original) => ({ ...(await original<typeof import("@/lib/email")>()), sendEmail: async () => ({ ok: true }) }));
// Bob has connected and proved a repository of his own, so only the scan is Ann's.
vi.mock("@/lib/githubApp", async (original) => ({ ...(await original<object>()), resolveGithubAuth: async () => ({ token: "not-a-real-token" }) }));
vi.mock("@/lib/repoProof", async (original) => ({ ...(await original<object>()), checkRepoProof: async () => "ok" }));

// Nothing here may leave the machine: a case that gets as far as GitHub, a
// tracker or a webhook fails there instead.
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = new URL(input instanceof Request ? input.url : input);
  if (url.hostname !== "127.0.0.1") throw new Error("no network in this test");
  return realFetch(input, init);
};

const PORT = 3991; // PostgREST; the /rest/v1 proxy is on PORT + 1
const ANN = "aaaaaaaa-0000-4000-8000-0000000000b1";
const BOB = "bbbbbbbb-0000-4000-8000-0000000000b1";
const CARL = "cccccccc-0000-4000-8000-0000000000b1"; // on Ann's team
const HOST = "ann-only.test"; // in Ann's rows, never in anything Bob is sent
const SLUG = "shared-threat";

const routes = (import.meta as unknown as { glob: (p: string) => Record<string, () => Promise<{ default: NextApiHandler }>> }).glob("../../src/pages/api/**/*.ts");
const routeName = (file: string) => file.replace("../../src/pages/api/", "").replace(/\.ts$/, "");

/** Open to anyone who has the link, or the same for everyone. */
const PUBLIC: Record<string, string> = {
  "badge/[scanId]": "A public badge: only a grade, and only if the owner turned it on.",
  "plans/[token]": "The secret link is the permission.",
  "plans/[token]/done": "The secret link is the permission.",
  "reports/[token]": "The secret link is the permission.",
  "profile-badge/[slug]": "Published by the owner.",
  "profile/[slug]/documents/[id]": "Published by the owner; on-request files need an approved link.",
  "profile/[slug]/documents/[id]/request": "Anyone may ask for a published profile's document.",
  "v1/threats/[slug]/index": "The shared threat catalogue.",
};

/** Takes an id, but not one that belongs to an account here. */
const NOT_OURS: Record<string, string> = {
  "account/sessions": "Ends only the caller's own sign-ins; sessionsAndTeamTwoStep.db.test.ts tries another's.",
  "account/two-factor": "Looks only in the caller's own list of authenticators.",
  "account/ticket-integration": "Linear's team id, sent with the caller's own Linear key.",
  "engagements/index": "The owner's id is read only from an admin.",
  "threat-follows/confirm": "No account: the random token we emailed is the only key. threatFollows.test.ts tries another's.",
  "threat-follows/stop": "No account: the random token we emailed is the only key. threatFollows.test.ts tries another's.",
  "work/index": "Filters the caller's own list by person.",
};
/** How a route outside the path list takes an id, or lets a caller name another account. */
const TAKES_AN_ID = /\.uuid\(|\b(?!check|catalogue|course_)\w*(?:\bid|_id|Id|Ids|account)\b\??: z\.|req\.query\.(?!check)\w*(?:\bid|_id|Id|account|client)\b|query\(req, "(?:id|account)"\)|threatAccount(?:Access)?\(|resolveFindingAccount\(|awarenessCaller\(|\bMAX_SUBJECT\b/;

type Ids = Record<string, string>;
type Case = { route: string; method: string; query: (i: Ids) => Record<string, string>; body?: (i: Ids) => unknown; /** No single record to refuse: the answer only has to leave Ann's data out. */ listing?: true; /** Answers the same whether or not there was anything to change, so only the database can tell. */ silent?: true; /** Other answers that also refuse. */ refusals?: number[]; /** What the owner's call stops at, past the ownership check. */ owner?: number; /** For our own staff: refused to every customer, the owner included. */ staff?: true; /** SQL that puts back what an earlier call of the owner's used up. */ reset?: string; /** Who may use it, when it isn't the owner. */ as?: string };
/** Lists that show their reader something on Ann's account that they don't show Ann. */
const READ_BY: Record<string, string> = { "work/given": CARL };
const by = (key: string) => (i: Ids) => ({ id: i[key] });
const c = (route: string, method: string, key: string, body?: (i: Ids) => unknown): Case => ({ route, method, query: by(key), body });
const send = (route: string, method: string, body: (i: Ids) => unknown, more: Partial<Case> = {}): Case => ({ route, method, query: () => ({}), body, ...more });
const ask = (route: string, query: (i: Ids) => Record<string, string>, more: Partial<Case> = {}): Case => ({ route, method: "GET", query, ...more });
/** The caller names Ann's account. */
const account = (route: string, more: Record<string, string> = {}): Case => ask(route, () => ({ account: ANN, ...more }));
const FINDING = { checkId: "tls.expired" };
const TEMPLATE = { name: "New", subject: "Hello", senderName: "IT", senderLocalPart: "it", bodyHtml: "<p>{{link}}</p>", lessonClues: ["One"] };
const DAY = 86_400_000;
/** Answering a quote closes it, and accepting one closes the request too. */
const QUOTE_AGAIN = "with q as (update engagement_quotes set status = 'sent', answered_at = null, answered_by = null, accepted_name = null) update engagement_requests set status = 'open', answered_at = null, engagement_id = null";
/** The part of every list here with a flaw nobody has set aside, as /api/work/other names it. */
const partOf = (list: string) => JSON.stringify([list, "npm", "right-pad", "1.0.0"]);
const at = (days: number) => new Date(Date.now() + days * DAY).toISOString();

// Reads first and deletes last, since the owner's calls run in this order.
const CASES: Case[] = [
  c("asset-register/[id]", "GET", "asset"),
  c("asset-register/[id]", "PATCH", "asset", () => ({ notes: "changed" })),
  c("threats/software/[id]/index", "POST", "softwareList"),
  c("threats/software/[id]/flaws", "PUT", "softwareList", () => ({ e: "npm", n: "left-pad", v: "1.0.0", flaw: "GHSA-1", justification: "component_not_present", detail: "Changed by the test", reviewOn: at(30).slice(0, 10) })),
  c("threats/software/[id]/flaws", "DELETE", "softwareList", (i) => ({ statementId: i.softwareStatement })),
  c("threats/software/[id]/index", "PATCH", "softwareList", (i) => ({ clientId: i.client })),
  c("threats/software/[id]/index", "DELETE", "softwareList"),
  // Someone else's client, on a list of your own, is in softwareTeam.test.ts.
  c("awareness/assignments/[id]", "POST", "assignment", () => ({ action: "waive", reason: "On long-term leave" })),
  c("awareness/campaigns/[id]", "GET", "campaign"),
  c("awareness/templates/[id]", "GET", "template"),
  c("awareness/templates/[id]", "PATCH", "template", () => TEMPLATE),
  c("awareness/templates/[id]", "POST", "template", () => ({ action: "retire" })),
  c("engagements/[id]/index", "GET", "engagement"),
  c("engagements/[id]/activity", "GET", "engagement"),
  c("engagements/[id]/progress", "GET", "engagement"),
  // The owner gets past the check, then stops: there is no file store here.
  { route: "engagements/[id]/screenshots", method: "GET", query: (i) => ({ id: i.engagement, screenshot: i.screenshot }), owner: 500 },
  c("engagements/[id]/handling", "GET", "engagement"),
  c("engagements/[id]/letters", "GET", "engagement"),
  c("engagements/[id]/fix-dates", "GET", "engagement"),
  c("engagements/[id]/messages", "GET", "engagement"),
  c("engagements/[id]/readiness", "GET", "engagement"),
  c("engagements/[id]/risks", "GET", "engagement"),
  c("engagements/[id]/testers", "GET", "engagement"),
  c("engagements/[id]/report", "GET", "engagement"),
  c("engagements/[id]/calendar", "GET", "engagement"),
  c("engagements/[id]/comparison", "GET", "engagement"),
  c("engagements/[id]/watch", "GET", "engagement"),
  c("engagements/[id]/report-json", "GET", "engagement"),
  c("engagements/[id]/report-pdf", "GET", "engagement"),
  c("engagements/[id]/report-docx", "GET", "engagement"),
  c("engagements/[id]/report-versions", "GET", "engagement"),
  c("engagements/[id]/retests", "GET", "engagement"),
  c("engagements/[id]/messages", "POST", "engagement", () => ({ action: "send", body: "Hello" })),
  c("engagements/[id]/activity", "POST", "engagement", (i) => ({ activityId: i.activity, response: "alerted" })),
  c("engagements/[id]/letters", "POST", "engagement", () => ({ action: "issue", showSystems: true, showFindings: true })),
  c("engagements/[id]/report", "POST", "engagement", () => ({ action: "acknowledge" })),
  c("engagements/[id]/retests", "POST", "engagement", (i) => ({ action: "request", itemIds: [i.reportItem], name: "Ann", role: "Owner", agree: true })),
  c("engagements/[id]/handling", "POST", "booked", () => ({ action: "add", host: HOST, label: "Login", secret: "not-a-real-secret" })),
  { ...c("engagements/[id]/scope", "POST", "booked", () => ({ add: [{ host: `new.${HOST}`, included: true }] })), staff: true },
  { ...c("engagements/[id]/contacts", "PUT", "booked", () => ({ contacts: [{ kind: "technical", name: "Ann", email: "ann@example.test" }] })), staff: true },
  { ...c("engagements/[id]/windows", "PUT", "booked", () => ({ windows: [{ startsAt: at(1), endsAt: at(1.2) }] })), staff: true },
  c("engagements/[id]/readiness", "POST", "booked", () => ({ item: "backups", status: "ready" })),
  // No such finding: the owner is told so, and the other account that there is no engagement.
  { ...c("engagements/[id]/risks", "POST", "booked", (i) => ({ action: "end", decisionId: i.booked })), owner: 409 },
  // Not running yet, so the owner is refused too, but only after being told it is theirs.
  { ...c("engagements/[id]/take-out", "POST", "booked", () => ({ host: HOST })), owner: 409 },
  c("engagements/[id]/speed-limit", "PUT", "booked", () => ({ perSecond: 5 })),
  c("engagements/[id]/tickets", "GET", "engagement"),
  c("engagements/[id]/tickets", "PUT", "booked", () => ({ on: false })),
  c("engagements/[id]/scope-requests", "GET", "engagement"),
  { ...c("engagements/[id]/scope-requests", "POST", "booked", () => ({ action: "ask", host: HOST, reason: "Forgot it" })), owner: 409 },
  { ...c("engagements/[id]/pause", "POST", "booked", () => ({ reason: "Not yet" })), owner: 409 },
  { ...c("engagements/[id]/pause", "DELETE", "booked"), owner: 409 },
  c("engagements/[id]/abort", "POST", "booked", () => ({ reason: "Changed our mind" })),
  { ...c("testing/[id]", "GET", "engagement"), staff: true, refusals: [401] }, // only a tester assigned to it
  c("exploitability/assessments/[id]", "GET", "assessment"),
  c("v1/engagements/[id]", "GET", "engagement"),
  c("v1/engagements/[id]/findings", "GET", "engagement"),
  c("v1/engagements/[id]/report", "GET", "engagement"),
  c("kit-watch/[id]", "PATCH", "kit", () => ({ label: "Office" })),
  c("kit-watch/alerts/[id]", "PATCH", "kitAlert", () => ({ patchedOn: null, note: "Looked at" })),
  c("kit-watch/[id]", "DELETE", "kit"),
  c("lookout/reports/[id]", "GET", "lookout"),
  c("lookout/reports/[id]/work", "GET", "lookout"),
  c("lookout/reports/[id]", "POST", "lookout", () => ({ action: "acknowledge" })),
  c("lookout/contacts/[id]", "PUT", "lookoutContact", () => ({ name: "Ann", phone: "01234 567 890", urgent_order: 2 })),
  c("lookout/contacts/[id]", "DELETE", "lookoutContact"),
  c("questionnaires/[id]/index", "GET", "questionnaire"),
  c("questionnaires/[id]/export", "GET", "questionnaire"),
  // Says how many answers it worded: none, for a questionnaire that isn't the caller's.
  { ...c("questionnaires/[id]/word", "POST", "questionnaire"), listing: true },
  c("questionnaires/[id]/index", "PATCH", "questionnaire", (i) => ({ action: "accept", answerIds: [i.answer] })),
  c("questionnaires/[id]/index", "DELETE", "questionnaire"),
  c("scans/[id]/benchmark", "GET", "scan"),
  c("scans/[id]/ce-readiness", "GET", "scan"),
  c("scans/[id]/screenshots/index", "GET", "scan"),
  c("scans/[id]/shares", "GET", "scan"),
  { route: "scans/[id]/retest-finding", method: "GET", query: (i) => ({ id: i.scan, ...FINDING }) },
  c("scans/[id]/ai-fix", "POST", "scan", () => ({ checkId: "tls.expired" })),
  c("scans/[id]/create-ticket", "POST", "scan", () => ({ checkId: "tls.expired" })),
  c("scans/[id]/shares", "POST", "scan", () => ({ expires_in_days: 7 })),
  c("scans/[id]/shares", "DELETE", "scan", (i) => ({ id: i.share })),
  c("scans/[id]/retest-finding", "POST", "scan", () => ({ checkId: "tls.expired" })),
  { ...c("scans/[id]/cancel", "POST", "scan"), owner: 409 }, // the fixture scan has no job left to cancel
  { ...c("scans/[id]/replay", "POST", "scan"), owner: 400 }, // the test site has no address
  c("threats/exposures/[id]/index", "GET", "exposure"),
  c("threats/exposures/[id]/index", "PATCH", "exposure", () => ({ status: "in_progress" })),
  c("threats/exposures/[id]/checklist", "PUT", "exposure", () => ({ position: 0, done: true })),
  c("threats/exposures/[id]/mitigations", "POST", "exposure", () => ({ description: "Blocked at the firewall" })),
  c("threats/exposures/[id]/mitigations", "DELETE", "exposure", (i) => ({ id: i.mitigation })),
  c("threats/exposures/[id]/notes", "POST", "exposure", () => ({ body: "Checked with the host" })),
  c("threats/exposures/[id]/notes", "DELETE", "exposure", (i) => ({ id: i.note })),
  c("threats/exposures/[id]/recheck", "POST", "exposure"),
  c("threats/exposures/[id]/risk", "POST", "exposure", () => ({ action: "request", reason: "Being replaced next month", until: at(20) })),
  c("threats/exposures/[id]/ticket", "POST", "exposure", () => ({})),
  c("threats/assets/[id]", "PATCH", "threatAsset", () => ({ criticality: "high" })),
  c("threats/views/[id]", "PATCH", "view", () => ({ name: "Renamed" })),
  c("threats/views/[id]", "DELETE", "view"),
  c("threat-searches/[id]", "PATCH", "search", () => ({ send_to: "email" })),
  c("threat-searches/[id]", "DELETE", "search"),
  c("findings/views/[id]", "PATCH", "findingView", () => ({ name: "Renamed" })),
  c("findings/views/[id]", "DELETE", "findingView"),
  c("asset-register/views/[id]", "PATCH", "assetView", () => ({ name: "Renamed" })),
  c("asset-register/views/[id]", "DELETE", "assetView"),
  c("threats/tags/[id]", "DELETE", "tag"),
  c("trust-documents/requests/[id]", "POST", "docRequest", () => ({ decision: "decline" })),
  c("trust-documents/[id]", "PATCH", "document", () => ({ title: "Renamed" })),
  c("trust-documents/[id]", "DELETE", "document"),
  c("clients/[id]", "PATCH", "client", () => ({ name: "Renamed" })),
  c("clients/[id]/report", "PUT", "client", () => ({ frequency: "monthly", recipients: ["ann@example.test"] })),
  c("clients/[id]/report", "DELETE", "client"),
  { ...c("clients/[id]/logo", "GET", "client"), owner: 404 }, // the client has no logo
  { ...c("clients/[id]/logo", "PUT", "client", () => ({ dataUrl: "data:image/png;base64,iVBORw0KGgo=" })), owner: 503 }, // the tests have no file storage
  c("clients/[id]/logo", "DELETE", "client"),
  { ...c("clients/[id]/handover", "GET", "client"), query: (i) => ({ id: i.client, file: "findings" }) },
  { ...c("clients/[id]/handover", "POST", "client", () => ({ hosts: [] })), owner: 409 }, // her site isn't on the list agreed to, so nothing is stopped
  c("clients/[id]", "DELETE", "client"),
  c("fix-plans/[id]", "DELETE", "plan"),
  c("v1/scans/[id]", "GET", "scan"),
  c("v1/scans/[id]/compliance", "GET", "scan"),
  c("v1/scans/[id]/exploitability", "GET", "scan"),
  c("v1/scans/[id]/export", "GET", "scan"),
  c("v1/scans/[id]/plan", "GET", "scan"),
  c("v1/scans/[id]/remediation-pack", "GET", "scan"),
  { ...c("v1/scans/[id]/sbom", "GET", "scan"), owner: 404 }, // the scan has no dependency list
  { route: "scans/[id]/screenshots/[file]", method: "GET", query: (i) => ({ id: i.scan, file: "home.jpg" }), owner: 404 },
  { route: "v1/threats/[slug]/exposures/[id]", method: "PATCH", query: (i) => ({ slug: SLUG, id: i.exposure }), body: () => ({ status: "in_progress" }) },
  { route: "v1/targets/[host]/trend", method: "GET", query: () => ({ host: HOST }), listing: true },
  { route: "v1/threats/[slug]/exposures/index", method: "GET", query: () => ({ slug: SLUG }), listing: true },
  { route: "v1/threats/[slug]/vex", method: "GET", query: () => ({ slug: SLUG }), listing: true },
  { route: "threats/[slug]/index", method: "GET", query: () => ({ slug: SLUG }), listing: true },
  { route: "threats/[slug]/exposures", method: "GET", query: () => ({ slug: SLUG }), listing: true },
  { route: "threats/[slug]/timeline", method: "GET", query: () => ({ slug: SLUG }), listing: true },
];

const ID_ELSEWHERE: Case[] = [
  account("account/activity"),
  account("account/audit-export"),
  account("asset-register/index"),
  account("awareness/export"),
  account("awareness/index"),
  account("findings/assign"),
  account("findings/board"),
  account("findings/comments", { host: HOST, checkId: FINDING.checkId }),
  account("findings/files", { host: HOST, checkId: FINDING.checkId }),
  // The owner gets past the check, then stops: there is no file store here.
  ask("findings/files", (i) => ({ id: i.file, account: ANN }), { owner: 500 }),
  ask("findings/files", (i) => ({ id: i.file }), { owner: 500 }),
  account("findings/history", { host: HOST, checkId: FINDING.checkId }),
  account("findings/index"),
  account("pulse"),
  account("pulse", { tag: "none" }),
  ask("pulse", (i) => ({ tag: i.tag })),
  account("pulse/summary-pdf"),
  account("threats/coverage"),
  account("threats/exposures/index"),
  account("threats/exposures/options"),
  account("threats/index"),
  account("threats/listed"),
  account("threats/report/index"),
  account("threats/report/schedules"),
  account("threats/software/index"),
  { route: "threats/software/index", method: "POST", query: () => ({ account: ANN }), body: () => ({ name: "Added", format: "spdx", parts: [{ e: "npm", n: "left-pad", v: "1.0.0" }], total: 1, skipped: { unidentified: 0, noVersion: 0, unsupported: 0, overLimit: 0 } }) },
  account("threats/trends"),
  account("threats/views/index"),
  account("clients/index"),
  { route: "clients/index", method: "POST", query: () => ({ account: ANN }), body: () => ({ name: "Added" }) },
  { route: "clients/sites", method: "PUT", query: () => ({}), body: (i) => ({ hosts: [HOST], clientId: i.client }) },
  { route: "awareness/templates/index", method: "POST", query: () => ({ account: ANN }), body: () => TEMPLATE },
  { route: "threats/tags/index", method: "POST", query: () => ({ account: ANN }), body: () => ({ name: "added" }) },
  ask("exploitability/assessments/index", (i) => ({ scanId: i.scan })),
  ask("exploitability/chains/index", (i) => ({ engagementId: i.engagement })),
  ask("findings/triage", (i) => ({ scanId: i.scan })),
  ask("generate-report", (i) => ({ scan_id: i.scan })),
  ask("portfolio-report", (i) => ({ client: i.client, format: "html" })),
  account("portfolio-report", { format: "html" }),
  ask("lookout/report-versions", (i) => ({ id: i.lookout })),
  ask("lookout/report-versions", (i) => ({ id: i.lookout, version: "1" })),
  ask("lookout/report-pdf", (i) => ({ id: i.lookout, format: "html" })),
  ask("lookout/report-docx", (i) => ({ id: i.lookout })),
  ask("team/invites/index", (i) => ({ team_id: i.team })),
  ask("webhooks/deliveries", (i) => ({ webhook_id: i.webhook }), { listing: true }),
  send("account/target-auth", "DELETE", (i) => ({ monitoredTargetId: i.target })),
  // One of Ann's two sites, when her plan covers both: past the ownership check, then asked for two.
  send("account/monitored-sites", "POST", (i) => ({ keep: [i.target] }), { owner: 400 }),
  send("account/record-login", "POST", (i) => ({ monitoredTargetId: i.target, loginUrl: "http://127.0.0.1/", username: "a", password: "not-a-real-secret", acknowledged: true }), { owner: 503 }),
  send("account/offensive-authorization", "POST", (i) => ({ targetUrl: "https://both.test", acknowledge: true, expiresAt: at(3), engagementId: i.engagement }), { owner: 409 }),
  account("asset-register/bulk"),
  account("asset-register/views/index"),
  { route: "asset-register/bulk", method: "POST", query: () => ({ account: ANN }), body: (i) => ({ ids: [i.asset], edit: { environment: "test" } }) },
  { route: "asset-register/import", method: "POST", query: () => ({ account: ANN }), body: () => ({ rows: [{ line: 2, name: HOST, kind: "", your_name: "Renamed", owner: "", criticality: "", environment: "", notes: "", model: "", version: "", quantity: "" }] }) },
  send("asset-register/site", "PUT", (i) => ({ monitoredTargetId: i.target, criticality: "high", environment: null })),
  { route: "engagement-requests", method: "GET", query: (i) => ({ pdf: i.quote }) },
  send("engagement-requests", "POST", (i) => ({ action: "accept_quote", quoteId: i.quote, name: "Ann" }), { refusals: [409] }),
  send("engagement-requests", "POST", (i) => ({ action: "decline_quote", quoteId: i.quote }), { refusals: [409], reset: QUOTE_AGAIN }),
  send("engagement-requests", "POST", (i) => ({ action: "cancel", requestId: i.request }), { refusals: [409], reset: QUOTE_AGAIN }),
  send("estate/review", "POST", (i) => ({ ids: [i.discovered], decision: "accepted" })),
  send("exploitability/chains/index", "POST", (i) => ({ engagementId: i.engagement })),
  send("findings/status", "PUT", () => ({ targetHost: HOST, ...FINDING, status: "in_progress", account: ANN })),
  send("findings/triage", "PUT", (i) => ({ scanId: i.scan, ...FINDING, state: "accepted_risk", reason: "Being replaced" })),
  send("findings/triage", "DELETE", (i) => ({ scanId: i.scan, ...FINDING })),
  send("findings/assign", "PUT", () => ({ items: [{ targetHost: HOST, ...FINDING }], assigneeId: CARL }), { refusals: [400] }),
  { route: "findings/comments", method: "DELETE", query: (i) => ({ id: i.comment, account: ANN }) },
  { route: "findings/comments", method: "DELETE", query: (i) => ({ id: i.comment2 }) },
  send("findings/files", "POST", () => ({ targetHost: HOST, ...FINDING, name: "a.txt", dataUrl: "data:text/plain;base64,YQ==", account: ANN }), { owner: 500 }),
  { route: "findings/files", method: "DELETE", query: (i) => ({ id: i.file, account: ANN }), owner: 500 },
  { route: "findings/files", method: "DELETE", query: (i) => ({ id: i.file }), owner: 500 },
  send("fix-plans/index", "POST", (i) => ({ scanId: i.scan, checkIds: [FINDING.checkId] })),
  send("generate-fix-pr", "POST", (i) => ({ scanId: i.scan, githubRepo: "example/site" }), { owner: 502 }),
  send("run-scan", "POST", (i) => ({ targetUrl: `https://${HOST}`, scanId: i.scan })),
  send("threats/alert-routes", "PUT", () => ({ extra_recipients: [CARL] }), { refusals: [400] }),
  send("threats/exposures/bulk", "POST", (i) => ({ action: "tag_add", ids: [i.exposure], tag: i.tag2 })),
  send("threats/exposures/bulk", "POST", (i) => ({ action: "request_risk", ids: [i.exposure], reason: "Being replaced next month", until: at(20) }), { silent: true }),
  send("work/test-finding", "PATCH", (i) => ({ id: i.reportItem, status: "in_progress" })),
  // Carl was given it, and let see how to fix it.
  send("work/given", "PATCH", (i) => ({ id: i.reportItem, status: "in_progress" }), { as: CARL }),
  send("work/ticket", "POST", (i) => ({ id: i.reportItem }), { owner: 409 }),
  send("work/other", "PATCH", (i) => ({ kind: "software", subject: partOf(i.softwareList), status: "in_progress" })),
  send("work/other-ticket", "POST", (i) => ({ kind: "software", subject: partOf(i.softwareList) }), { owner: 409 }),
  send("webhooks/deliveries", "POST", (i) => ({ id: i.delivery }), { refusals: [409] }),
  // Its address answers nothing, so the owner hears that the test failed.
  send("webhooks/test", "POST", (i) => ({ id: i.webhook }), { owner: 502, silent: true }),
  send("webhooks/secret", "POST", (i) => ({ id: i.webhook, step: "prepare" })),
  send("webhooks", "PATCH", (i) => ({ id: i.webhook, events: ["scan.completed", "threat.exposure.opened"] })),
  send("keys", "PATCH", (i) => ({ id: i.key, scopes: ["scans:read"] })),
  send("keys", "PATCH", (i) => ({ id: i.key, allowed_cidrs: ["203.0.113.0/24"] })),
  send("account/custom-checks", "PATCH", (i) => ({ id: i.check, enabled: false })),
  send("account/scheduled-reports", "PATCH", (i) => ({ id: i.scanSchedule, enabled: false }), { silent: true }),
  send("account/siem-integration", "PATCH", (i) => ({ id: i.siem, enabled: false })),
  send("threats/report/schedules", "PATCH", (i) => ({ id: i.threatSchedule, enabled: false })),
  send("threats/portfolio/schedules", "PATCH", (i) => ({ id: i.portfolioSchedule, enabled: false })),
  send("awareness/rules", "PATCH", (i) => ({ id: i.rule, trigger: "clicked", course_id: "spotting-phishing", required: false, due_days: 9, reminder_days: [3] })),
  send("team/access-review", "POST", () => ({ people: [{ user_id: CARL, role: "developer" }] })),
  send("team/members", "PATCH", (i) => ({ team_id: i.team, user_id: CARL, role: "auditor" })),
  send("team/members", "POST", (i) => ({ team_id: i.team, email: "new@example.test" })),
  send("team/invites/index", "DELETE", (i) => ({ team_id: i.team, id: i.invite })),
  send("team/members", "DELETE", (i) => ({ team_id: i.team, user_id: CARL })),
  send("account/push", "DELETE", (i) => ({ id: i.pushDevice })),
  send("notices", "POST", (i) => ({ ids: [i.notice] }), { silent: true }),
  send("account/api-spec", "DELETE", (i) => ({ id: i.spec }), { silent: true }),
  send("account/cloud-systems", "POST", (i) => ({ id: i.cloud })),
  send("account/cloud-credentials", "DELETE", (i) => ({ id: i.cloud })),
  send("account/custom-checks", "DELETE", (i) => ({ id: i.check }), { silent: true }),
  send("account/scheduled-reports", "DELETE", (i) => ({ id: i.scanSchedule }), { silent: true }),
  send("account/siem-integration", "DELETE", (i) => ({ id: i.siem }), { silent: true }),
  send("agent/devices", "DELETE", (i) => ({ id: i.device })),
  send("awareness/rules", "DELETE", (i) => ({ id: i.rule })),
  send("threats/report/schedules", "DELETE", (i) => ({ id: i.threatSchedule })),
  send("threats/portfolio/schedules", "DELETE", (i) => ({ id: i.portfolioSchedule })),
  send("webhooks", "DELETE", (i) => ({ id: i.webhook }), { silent: true }),
  send("keys", "DELETE", (i) => ({ id: i.key }), { silent: true }),
];
// Before CASES: those end by deleting the records these ones name.
const ALL = [...ID_ELSEWHERE, ...CASES];

/** Every route without an id in its path. The ones that can't be read answer 405. */
const LISTS = Object.keys(routes).map(routeName).filter((r) => !r.includes("[") && !r.startsWith("admin/") && r !== "pulse/summary-pdf"); // only a PDF, made from what "pulse" answers
/** PDFs as the page they are made from, so they can be searched; and the site, where one has to be named. */
const ASKED_WITH: Record<string, Record<string, string>> = {
  "account/evidence-pack": { format: "html" },
  "portfolio-report": { format: "html" },
  "threats/report/index": { format: "json" },
  "security-profile": { targetUrl: `https://${HOST}` },
  "trust-documents/index": { targetUrl: `https://${HOST}` },
};
/** Answer both accounts alike here, and why. A route that wants an id is in ID_ELSEWHERE instead. */
const SAME_FOR_BOTH: Record<string, string> = {
  "account/aws-role-credential": "Off without a key to seal the credentials with.",
  "account/branding-logo": "The logo is in the file store, and there is none here.",
  "account/m365-callback": "Microsoft's answer to a sign-in, not a list.",
  "account/push": "Off without the keys for it.",
  "account/sessions": "Sign-ins are Supabase's own table; sessionsAndTeamTwoStep.db.test.ts reads it.",
  "account/tenant-domains": "Read from Microsoft, which isn't set up here.",
  "account/ticket-integration": "Ann has no tracker: one would change what her ticket cases answer.",
  "account/trial": "Trials are switched off.",
  "account/workspace-callback": "Google's answer to a sign-in, not a list.",
  "account/workspace-connect": "Off without our Google app.",
  "agent/history": "Only daily counts; deviceHistory.db.test.ts has two accounts.",
  "client-ip": "The caller's own address.",
  health: "Says whether the service is up.",
  "stripe/open-plans": "Which plans are on sale.",
  "testing/index": "Testers only.",
  "threats/listed": "Needs the public list of exploited flaws, which isn't loaded here.",
  "trust-download": "The link we emailed is the permission.",
};

/** What any team member may read of the account (docs/API.md). Everything else shows a read-only one nothing of it. */
const MEMBER_SEES = [
  "GET asset-register/index",
  "GET awareness/index", // campaign totals, never who did what
  "GET findings/assign",
  "GET findings/board",
  "GET findings/comments",
  "GET findings/files",
  "GET findings/index",
  "GET pulse",
  "GET threats/coverage",
  "GET threats/exposures/[id]/index",
  "GET threats/exposures/index",
  "GET threats/exposures/options",
  "GET threats/report/schedules",
  "GET threats/software/index",
  "POST threats/exposures/bulk", // repeats the ids it was sent, each refused
];
const READ_ONLY_SEES: Record<string, string[]> = {
  auditor: [...MEMBER_SEES, "GET account/activity", "GET account/audit-export"],
  member: MEMBER_SEES,
};
/** Cases that act on the caller's own account or membership, so they say nothing about Ann's. */
const THEIR_OWN = new Set(["PUT findings/assign", "DELETE team/members"]);

it("has a case for every customer route with an id in its path", () => {
  const known = new Set([...CASES.map((k) => k.route), ...Object.keys(PUBLIC)]);
  const found = Object.keys(routes).map(routeName).filter((r) => r.includes("[") && !r.startsWith("admin/"));
  expect(found.length).toBeGreaterThan(50);
  expect(found.filter((r) => !known.has(r)), "Add a case, or a reason in PUBLIC").toEqual([]);
  expect([...known].filter((r) => !found.includes(r)), "No such route any more").toEqual([]);
});

it("has a case for every other customer route that takes an id", () => {
  const known = new Set([...ID_ELSEWHERE.map((k) => k.route), ...Object.keys(NOT_OURS)]);
  const found = Object.keys(routes).filter((f) => !f.includes("[") && !f.includes("/api/admin/") && TAKES_AN_ID.test(readFileSync(path.resolve(__dirname, f), "utf8"))).map(routeName);
  expect(found.length).toBeGreaterThan(40);
  expect(found.filter((r) => !known.has(r)), "Add a case, or a reason in NOT_OURS").toEqual([]);
  expect([...known].filter((r) => !found.includes(r)), "No longer takes an id").toEqual([]);
});

describe.skipIf(!DB_TESTS_ENABLED || !POSTGREST_BIN)("a second account (real Postgres)", () => {
  let db: TestDb;
  let api: Postgrest;
  const ids: Ids = {};
  const keys: Record<string, ReturnType<typeof mintApiKey>> = { [ANN]: mintApiKey(), [BOB]: mintApiKey() };

  /** Inserts a row, filling any required column that isn't given. */
  async function seed(table: string, row: Record<string, unknown>): Promise<string> {
    const { rows: needed } = await db.pool.query(
      "select column_name as name, udt_name as type from information_schema.columns where table_schema = 'public' and table_name = $1 and is_nullable = 'NO' and column_default is null and is_identity = 'NO'",
      [table],
    );
    const blank: Record<string, unknown> = { text: "x", uuid: randomUUID(), int4: 1, int2: 1, bool: true, jsonb: "{}", timestamptz: at(0), date: at(0).slice(0, 10) };
    const full: Record<string, unknown> = { ...Object.fromEntries(needed.map((n) => [n.name, blank[n.type]])), ...row };
    const cols = Object.keys(full);
    const { rows } = await db.pool.query(
      `insert into public.${table} (${cols.join(", ")}) values (${cols.map((_, n) => `$${n + 1}`).join(", ")}) returning *`,
      cols.map((k) => (full[k] !== null && typeof full[k] === "object" && !Array.isArray(full[k]) ? JSON.stringify(full[k]) : full[k])),
    );
    return rows[0].id;
  }

  /** A fingerprint of every table except the logs a refused request may add to. */
  async function snapshot(): Promise<Map<string, string>> {
    const { rows } = await db.pool.query("select tablename as t from pg_tables where schemaname = 'public' and tablename not in ('audit_logs', 'email_events') order by 1");
    const each = rows.map(({ t }) => `select '${t}' as t, md5(coalesce(string_agg(r, ',' order by r), '')) as sum from (select to_jsonb(x)::text as r from public.${t} x) y`);
    const { rows: sums } = await db.pool.query(each.join(" union all "));
    return new Map(sums.map((r) => [r.t, r.sum]));
  }

  /** Anything of Ann's in an answer. The trend route repeats the host it was asked about. */
  const anns = (text: string) => [HOST, ANN, "ann@example.test", "Ann's", ...Object.values(ids)].filter((mark) => text.replace(`"host":"${HOST}"`, "").includes(mark));

  async function call(k: Case, user: string, token = user) {
    const { req, res } = createMocks({ method: k.method as "GET", query: k.query(ids), body: (k.body?.(ids) ?? {}) as Record<string, unknown>, headers: { authorization: `Bearer ${token}` } });
    await (await routes[`../../src/pages/api/${k.route}.ts`]()).default(req as never, res as never);
    const raw = res._isEndCalled() ? res._getData() : "";
    return { status: res._getStatusCode(), text: Buffer.isBuffer(raw) ? raw.toString("latin1") : typeof raw === "string" ? raw : JSON.stringify(raw) };
  }

  beforeAll(async () => {
    db = await createTestDb();
    api = await startPostgrest(db, PORT);
    const client = api.client as SupabaseClient;
    client.auth.getUser = (async (token: string) =>
      [ANN, BOB, CARL].includes(token) ? { data: { user: { id: token, email: "x@example.test", factors: [] } }, error: null } : { data: { user: null }, error: { message: "bad token" } }) as never;
    state.client = client;
    await vi.waitFor(async () => {
      const { error } = await client.from("scans").select("id").limit(1);
      if (error) throw new Error(error.message);
    }, { timeout: 60_000, interval: 500 });

    for (const [id, name] of [[ANN, "ann"], [BOB, "bob"], [CARL, "carl"]]) {
      await db.pool.query("insert into auth.users (id, email) values ($1, $2)", [id, `${name}@example.test`]);
      await seed("subscriptions", { owner: id, plan: "tier_a", status: "active" });
      if (id === CARL) continue;
      await seed("monitored_targets", { owner: id, target_url: "https://both.test" });
      await seed("repo_connections", { owner: id, github_repo: "example/site" });
      await seed("verifications", { owner: id, domain: "both.test", verified_at: at(-1), last_checked_at: at(-1), expires_at: at(60) });
    }
    const owner = ANN;
    const finding = { check_id: "tls.expired", host: HOST, severity: "high", title: `Expired certificate on ${HOST}` };

    ids.target = await seed("monitored_targets", { owner, target_url: `https://${HOST}` });
    ids.scan = await seed("scans", { owner, target_url: `https://${HOST}`, status: "completed" });
    await seed("scan_results", { scan_id: ids.scan, score: 71, results: { findings: [{ checkId: finding.check_id, id: finding.check_id, title: finding.title, severity: "high", detail: "d", remediation: "r" }] } });
    ids.share = await seed("report_shares", { scan_id: ids.scan, token: "share-token" });
    ids.assessment = await seed("exploitability_assessments", { owner, scan_id: ids.scan, host: HOST, check_id: finding.check_id, score: 50, band: "likely", confidence: "high", factors: "[]", conditions: "[]" });
    ids.plan = await seed("fix_plans", { owner, target_host: HOST, token_hash: "a".repeat(64), expires_at: at(9) });

    ids.asset = await seed("assets", { owner, kind: "web_host", asset_key: HOST, label: HOST });
    ids.softwareList = await seed("software_lists", { owner, name: `parts-${HOST}`, format: "spdx", components: JSON.stringify([{ e: "npm", n: "left-pad", v: "1.0.0" }]), result: JSON.stringify({ checked: 1, affected: [{ e: "npm", n: "left-pad", v: "1.0.0", flaws: ["GHSA-1"], fixed: null }, { e: "npm", n: "right-pad", v: "1.0.0", flaws: ["GHSA-2"], fixed: null }], flaws: { "GHSA-1": { id: "GHSA-1", cves: [], severity: null, exploited: false, summary: "" }, "GHSA-2": { id: "GHSA-2", cves: [], severity: null, exploited: false, summary: "" } }, exploitedKnown: true, withoutDetails: 0 }) });
    ids.softwareStatement = await seed("software_flaw_statements", { owner, list_id: ids.softwareList, ecosystem: "npm", part: "left-pad", version: "1.0.0", flaw_id: "GHSA-1", justification: "component_not_present", detail: `Not used on ${HOST}`, review_on: at(60) });
    ids.tag = await seed("account_tags", { owner, name: "ann-tag" });
    ids.threatAsset = await seed("threat_assets", { owner, kind: "web_host", asset_key: HOST, label: HOST });
    const threat_id = await seed("threats", { slug: SLUG, name: "Shared threat", status: "published", current_version: 1, published_at: at(-1) });
    const snapshot = { schema: 1, version: 1, publishedAt: at(-1), changeNote: null, slug: SLUG, name: "Shared threat", severity: "high", summary: "s", affectedText: "a", fixText: "f", mitigationText: null, blogSlug: null, disclosedAt: null, cves: [], rules: [], safeChecks: [], guidance: { fix: [], afterPatch: [] }, sources: [] };
    await seed("threat_versions", { threat_id, version: 1, snapshot });
    await seed("threat_guidance", { threat_id, kind: "fix", text: "Update it" });
    ids.exposure = await seed("threat_exposures", { owner, threat_id, asset_id: ids.threatAsset, verdict: "exposed", confidence: "high", reason: "version_in_range", status: "open" });
    ids.mitigation = await seed("threat_exposure_mitigations", { owner, exposure_id: ids.exposure, description: "Old rule" });
    ids.note = await seed("threat_exposure_notes", { owner, exposure_id: ids.exposure, author: ANN, body: "Ann's note" });
    ids.client = await seed("clients", { owner, name: "Ann's client" });
    await seed("client_sites", { owner, host: HOST, client_id: ids.client });
    ids.pushDevice = await seed("push_devices", { owner, session_id: owner, endpoint: "https://fcm.googleapis.com/ann", p256dh: "k", auth: "a" });
    ids.notice = await seed("notices", { person: owner, owner, kind: "site-down", title: `${HOST} is down` });
    ids.search = await seed("threat_searches", { owner, query: "?q=exchange" });
    ids.view = await seed("saved_views", { owner, created_by: ANN, name: "Ann's view", scope: "threat_exposures", sort: "priority" });
    ids.findingView = await seed("saved_views", { owner, created_by: ANN, name: "Ann's findings", scope: "findings", sort: "severity" });
    ids.assetView = await seed("saved_views", { owner, created_by: ANN, name: "Ann's assets", scope: "assets", sort: "name" });

    ids.kit = await seed("kit_items", { owner, other_name: "Router", label: HOST });
    ids.kitAlert = await seed("emerging_threat_alerts", { owner, target_host: HOST, cve_id: "CVE-2026-1", confidence: "affected", product: "Router", kit_item_id: ids.kit });
    ids.lookout = await seed("lookout_reports", { customer: ANN, status: "published", summary: HOST });
    ids.lookoutContact = await seed("lookout_contacts", { owner, name: HOST, email: `it@${HOST}`, gets_reports: true });
    const copy = JSON.stringify({ period_start: "2026-11-01", period_end: "2026-11-30", summary: HOST, items: [], galleryScanId: null, lookalikes: [], breaches: [], trends: [] });
    await seed("lookout_report_versions", { report_id: ids.lookout, customer: ANN, version: 1, content: copy, sha256: createHash("sha256").update(copy).digest("hex"), published_at: at(-1) });
    ids.questionnaire = await seed("questionnaires", { owner, name: HOST, source_format: "csv", headers: "[\"Q\",\"A\"]", rows: "[[\"Q\",\"A\"],[\"Do you patch?\",\"\"]]", question_column: 0 });
    ids.answer = await seed("questionnaire_answers", { owner, questionnaire_id: ids.questionnaire, row_index: 1, question: "Do you patch?", answer: "Yes", draft_answer: "Yes", status: "draft" });
    await seed("security_profiles", { owner, target_host: HOST, slug: "annprofile123" });
    ids.document = await seed("trust_documents", { owner, target_host: HOST, title: HOST, kind: "policy", object_key: "k", size_bytes: 1, sha256: "b".repeat(64) });
    ids.docRequest = await seed("trust_document_requests", { document_id: ids.document, requester_email: "r@example.test" });

    ids.template = await seed("phishing_templates", { owner, sender_local_part: "it", name: HOST, lesson_clues: ["One"] });
    const authorization_id = await seed("phishing_authorizations", { owner, authorised_by_email: "a@example.test", domains: [HOST], window_end: at(5), expires_at: at(6) });
    ids.campaign = await seed("phishing_campaigns", { owner, template_id: ids.template, authorization_id, name: HOST, status: "done", window_end: at(5) });
    ids.assignment = await seed("training_assignments", { owner, recipient_email: `staff@${HOST}` });

    const events = ["scan.completed"];
    ids.tag2 = await seed("account_tags", { owner, name: "ann-second" });
    ids.discovered = await seed("asset_inventory", { owner, target_url: `https://${HOST}`, hostname: `old.${HOST}`, kind: "subdomain", review_state: "candidate" });
    ids.comment = await seed("finding_comments", { owner, target_host: HOST, check_id: FINDING.checkId, author: ANN, body: HOST });
    ids.comment2 = await seed("finding_comments", { owner, target_host: HOST, check_id: FINDING.checkId, author: ANN, body: HOST });
    ids.file = await seed("finding_files", { owner, target_host: HOST, check_id: FINDING.checkId, added_by: ANN, name: `${HOST}.txt`, content_type: "text/plain; charset=utf-8", size_bytes: 1, sha256: "a".repeat(64), object_key: "file-k", key_sealed: "enc:v1:a:b:c" });
    ids.webhook = await seed("webhooks", { owner, url: `https://${HOST}/hook`, events });
    ids.delivery = await seed("webhook_deliveries", { owner, webhook_id: ids.webhook, event_id: "evt_annsdelivery", event_type: "scan.completed", status: "dead", payload: { host: HOST } });
    ids.key = await seed("api_keys", { owner, name: HOST });
    ids.check = await seed("custom_nuclei_templates", { owner, template_id: "anns-check", severity: "low" });
    for (const owner of [ANN, BOB]) await seed("api_keys", { owner, name: "assistant", key_hash: keys[owner].key_hash, scopes: API_SCOPES.filter((s) => s.endsWith(":read")) });
    await seed("finding_lifecycle", { owner, target_host: HOST, check_id: FINDING.checkId, severity: "high", title: `Expired certificate on ${HOST}`, first_seen_at: at(-3), last_seen_at: at(-1), resolved_at: null, last_scan_id: ids.scan, source: "base" });
    ids.scanSchedule = await seed("scheduled_reports", { owner, kind: "scan", frequency: "weekly", recipients: ["ann@example.test"] });
    ids.threatSchedule = await seed("scheduled_reports", { owner, kind: "threat_watch", frequency: "weekly", threat_view_id: ids.view, sections: "[\"summary\"]", recipients: ["ann@example.test"] });
    ids.portfolioSchedule = await seed("scheduled_reports", { owner, kind: "threat_portfolio", frequency: "weekly", recipients: ["ann@example.test"] });
    ids.siem = await seed("siem_integrations", { owner, type: "webhook", endpoint: `https://${HOST}/siem` });
    ids.spec = await seed("api_specs", { owner, target_url: `https://${HOST}` });
    ids.cloud = await seed("cloud_credentials", { owner, provider: "aws" });
    ids.device = await seed("agent_devices", { owner, name: HOST, token_hash: "c".repeat(64) });
    ids.rule = await seed("training_rules", { owner, trigger: "clicked", course_id: "spotting-phishing", due_days: 7 });
    ids.team = await seed("teams", { owner_id: ANN, name: HOST });
    await seed("team_members", { team_id: ids.team, user_id: CARL, role: "developer" });
    ids.invite = await seed("team_invites", { team_id: ids.team, email: `invited@${HOST}`, token_hash: "d".repeat(64) });
    ids.request = await seed("engagement_requests", { owner, organisation: HOST, systems: [HOST], goal: "A test", status: "open" });
    ids.quote = await seed("engagement_quotes", { request_id: ids.request, owner, reference: "HC-QUOTE", scan_profile: "safe", systems: [HOST], includes: "A report", days: 1, price_pence: 100, vat: "none", valid_until: at(10).slice(0, 10), sent_by: ANN });

    ids.booked = await seed("engagements", { owner, reference: "HC-1", created_by: ANN, state: "booked" });
    ids.engagement = await seed("engagements", { owner, reference: `HC-${HOST}`, created_by: ANN, state: "reported" });
    const engagement_id = ids.engagement;
    await seed("engagement_scope_hosts", { engagement_id, owner, host: HOST });
    ids.activity = await seed("engagement_activity", { engagement_id, owner, host: HOST, kind: "manual", description: "Tried a login", shared_at: at(-1) });
    const shotFinding = await seed("engagement_findings", { engagement_id, owner, source: "manual", host: HOST, check_id: "manual:shot", severity: "high", title: "Shown", status: "confirmed" });
    ids.screenshot = await seed("engagement_screenshots", { engagement_id, finding_id: shotFinding, owner, caption: HOST, object_key: "ann/1", key_sealed: "enc:v1:a:b:c", sha256: "a".repeat(64), size_bytes: 10, width: 800, height: 600 });
    const report_id = await seed("engagement_reports", { engagement_id, owner, status: "published", published_at: at(-1), summary: HOST });
    ids.reportItem = await seed("engagement_report_items", { report_id, ...finding, outcome: "confirmed" });
    await seed("engagement_finding_work", { engagement_id, owner, host: finding.host, check_id: finding.check_id, assignee: CARL, details_shared_with: CARL });
  });
  afterAll(async () => {
    api?.stop();
    await db?.drop();
  });

  // The assistant endpoint takes API keys only, and its tools take a site or a
  // finding_id. First, because the cases below end by deleting Ann's records.
  describe("the assistant endpoint (/api/mcp)", () => {
    async function ask(user: string, name: string, args: Record<string, unknown> = {}) {
      const body = Readable.from([Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }))]);
      const { req, res } = createMocks({ method: "POST", headers: { authorization: `Bearer ${keys[user].plaintext}`, "content-type": "application/json", "mcp-protocol-version": "2025-11-25" } });
      Object.assign(req, { [Symbol.asyncIterator]: body[Symbol.asyncIterator].bind(body) });
      await (await routes["../../src/pages/api/mcp.ts"]()).default(req as never, res as never);
      const { result } = res._getJSONData();
      return { isError: result.isError as boolean, text: result.content[0].text as string };
    }

    // Each call also counts itself and notes the key's last use, without waiting.
    // Landing late, those would look like changes made by the other account below.
    afterAll(() => api.settled());

    it("answers each key from its own account only, and changes nothing", async () => {
      const before = await snapshot();
      const found = await ask(ANN, "what_to_fix_first");
      expect(found.isError, found.text).toBe(false);
      const finding_id = JSON.parse(found.text).findings[0].finding_id as string;
      const asks: Array<[string, Record<string, unknown>]> = [
        ["account_summary", {}],
        ["what_to_fix_first", {}],
        ["list_findings", { site: HOST }],
        ["explain_finding", { finding_id }],
        ["latest_scan", { site: HOST }],
        ["list_sites", {}],
        ["threat_exposures", {}],
        ["list_devices", {}],
      ];
      expect(asks.map(([name]) => name).sort()).toEqual(TOOLS.map((t) => t.name).sort());
      for (const [name, args] of asks) {
        const ann = await ask(ANN, name, args);
        expect(ann.isError, `${name}: ${ann.text}`).toBe(false);
        if (name !== "account_summary") expect(ann.text, name).toContain(HOST);
        // Asked about her site by name, we say only that Bob has no scan of it.
        expect((await ask(BOB, name, args)).text.replace(`no finished scan of ${HOST}`, ""), name).not.toContain(HOST);
      }
      // A key's last use and the month's count of calls are the only record kept.
      const after = await snapshot();
      expect([...after].filter(([t, rows]) => rows !== before.get(t)).map(([t]) => t).filter((t) => t !== "api_keys" && t !== "usage_monthly")).toEqual([]);
    });
  });

  // Asked for with no id at all, so there is no ownership check to refuse: the
  // answer itself has to leave Ann's data out. Before the cases that delete it.
  describe("a list asked for without an id", () => {
    const get = (route: string, user: string) => call(ask(route, () => ASKED_WITH[route] ?? {}), user, route.startsWith("v1/") ? keys[user].plaintext : user);

    beforeAll(async () => {
      const owner = ANN;
      await db.pool.query("update subscriptions set brand_name = $1, notify_score_threshold = 61 where owner = $2", [HOST, ANN]);
      await seed("finding_triage", { owner, target_host: HOST, check_id: "dns.spf", state: "accepted_risk", reason: "Being replaced", created_by: ANN });
      await seed("dmarc_reports", { owner, domain: HOST });
      await seed("dmarc_ingest_tokens", { owner, token: `dmarc_${HOST}` });
      await seed("uptime_monitors", { owner, target_url: `https://${HOST}`, provider: "uptimerobot" });
      await seed("uptime_integrations", { owner, provider: "uptimerobot" });
      await seed("chat_alert_failures", { owner, channel: "slack" });
      await db.pool.query("update users set terms_version = 'older' where id = $1", [ANN]);
      const { rows: [threat] } = await db.pool.query("select id from threats where slug = $1", [SLUG]);
      await seed("threat_owner_summaries", { owner, threat_id: threat.id, exposed: 1 });
      await seed("threat_exposure_events", { owner, exposure_id: ids.exposure, kind: "opened", to_value: "exposed" });
      await seed("threat_exposure_events", { owner, exposure_id: ids.exposure, kind: "verified", to_value: "fixed" });
      await seed("ce_self_assessment", { owner, answer: "yes", note: HOST });
      await seed("ce_profiles", { owner, cloud_services: JSON.stringify([{ name: HOST, mfa: "off" }]), certificate_expires_on: "2027-09-01" });
      await seed("m365_tenants", { owner, tenant_id: ids.target });
      // Not from just now: the activity feed for tools leaves out the last minute.
      await seed("audit_logs", { owner, actor: ANN, created_at: at(-1), action: "site_alert.sent", metadata: { title: HOST, channels: ["email"] } });
      await seed("audit_logs", { owner, actor: ANN, created_at: at(-1), action: "threat_alert.sent", metadata: { threat: SLUG, route: "urgent", channels: ["email"] } });
    });
    // Downloads and last-used times are written without waiting for them.
    afterAll(() => api.settled());

    it.each(LISTS)("%s", async (route) => {
      const ann = await get(route, READ_BY[route] ?? ANN);
      const bob = await get(route, BOB);
      expect(anns(bob.text), bob.text.slice(0, 300)).toEqual([]);
      if (ann.status === 405) return; // nothing to read here
      expect(ann.text.startsWith("%PDF"), "A PDF can't be searched: ask for it another way in ASKED_WITH").toBe(false);
      // The owner has to see something the other account doesn't, or the line above proves nothing.
      const answer = (r: { status: number; text: string }) => `${r.status} ${r.text.replace(/\d{4}-\d\d-\d\dT[\d:.]+(?:Z|\+00:00)/g, "")}`;
      const differs = answer(ann) !== answer(bob);
      if (!differs && [400, 404].includes(ann.status) && ID_ELSEWHERE.some((k) => k.route === route)) return; // wants an id, and has a case with one
      if (route in SAME_FOR_BOTH) return expect(differs, "Shows the owner something now: take it off SAME_FOR_BOTH").toBe(false);
      expect(differs, `Both got: ${answer(ann).slice(0, 300)}`).toBe(true);
    });
  });

  const bobs = new Map<Case, string>();
  const name = (k: Case) => `${k.method} ${k.route}`;

  describe("the other account", () => {
    let before: Map<string, string>;
    beforeAll(async () => {
      before = await snapshot();
    });

    it.each(ALL.map((k) => [name(k), k] as const))("%s", async (_n, k) => {
      const { status, text } = await call(k, BOB);
      bobs.set(k, `${status} ${text}`);
      // The trend route repeats the host it was asked about.
      expect(text.replace(`"host":"${HOST}"`, "")).not.toContain(HOST);
      if (k.listing) return expect([200, 404]).toContain(status);
      // "changed nothing" below decides the silent ones.
      if (k.silent) return expect([200, 204, 404]).toContain(status);
      // A plan or a sign-in problem isn't the ownership check answering.
      if (status === 403) return expect(text).toMatch(/Forbidden|do not own|Not your scan|Only the team owner|have permission/);
      expect([404, ...(k.refusals ?? [])], `${status} ${text}`).toContain(status);
    });

    it("changed nothing", async () => {
      const after = await snapshot();
      expect([...after].filter(([t, rows]) => rows !== before.get(t)).map(([t]) => t)).toEqual([]);
    });
  });

  // Auditors and members may read some of the account, and change none of it.
  describe.each(["auditor", "member"])("a team member who may only read (%s)", (role) => {
    const sees = new Set<string>();
    let before: Map<string, string>;
    beforeAll(async () => {
      await db.pool.query("update team_members set role = $1 where user_id = $2", [role, CARL]);
      before = await snapshot();
    });
    afterAll(async () => {
      await db.pool.query("update team_members set role = 'developer' where user_id = $1", [CARL]);
    });

    it.each(ALL.filter((k) => !THEIR_OWN.has(name(k))).map((k) => [name(k), k] as const))("%s", async (_n, k) => {
      const { status, text } = await call(k, CARL);
      if (anns(text).length > 0) sees.add(name(k));
      // "changed nothing" below decides the ones that answer 200 either way.
      if (k.method !== "GET" && !k.silent && !k.listing) expect([400, 401, 403, 404, 409], `${status} ${text.slice(0, 200)}`).toContain(status);
    });

    it("changed nothing, and saw only what the role may", async () => {
      const after = await snapshot();
      expect([...after].filter(([t, sum]) => sum !== before.get(t)).map(([t]) => t)).toEqual([]);
      const { rows } = await db.pool.query("select role from team_members where user_id = $1", [CARL]);
      expect(rows, "still on the team, or the refusals prove nothing").toEqual([{ role }]);
      expect([...sees].sort()).toEqual([...READ_ONLY_SEES[role]].sort());
    });
  });

  // Proves the refusals above came from the ownership check.
  describe("the owner gets past the check", () => {
    it.each(ALL.filter((k) => !k.staff).map((k) => [name(k), k] as const))("%s", async (_n, k) => {
      if (k.reset) await db.pool.query(k.reset);
      const before = k.silent && (await snapshot());
      const { status, text } = await call(k, k.as ?? ANN);
      if (!k.listing && !k.silent) expect(`${status} ${text}`).not.toBe(bobs.get(k));
      if (k.owner) return expect(status, text).toBe(k.owner);
      if (before) expect([...(await snapshot())].some(([t, rows]) => rows !== before.get(t)), "nothing changed").toBe(true);
      expect([400, 401, 403, 404, 405, 429, 500], `${status} ${text.slice(0, 300)}`).not.toContain(status);
    });
  });
});
