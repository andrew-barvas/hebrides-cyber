import type { Page } from "@playwright/test";
import type { ThreatCard } from "@/lib/threatWatch/board";
import type { ExposureView } from "@/lib/threatWatch/exposures";
import type { ThreatReportItem, TrackerView } from "@/lib/threatWatch/tracker";
import { ASSET_KIND_LABELS, CONFIDENCE_LABELS, REASONS, VERDICT_LABELS, reasonText, type Reason, type ReasonContext } from "@/lib/threatWatch/reasons";
import { STATUS_LABELS, type ExposureStatus } from "@/lib/threatWatch/transitions";
import { SUBSCRIPTION } from "./fixtures";
import { mockApi, mockSupabase, type ApiMock } from "./mocks";
import { TEST_USER } from "./session";

// Threat Watch data for the e2e specs, typed as what the server really sends
// and worded by its own functions. A mock with a field the API doesn't have
// fails `tsc`, so a spec can't pass against an answer that never comes.

export const OPENED = "2026-12-13T00:00:00Z";
export const ME = { id: TEST_USER.id, email: TEST_USER.email, role: "owner" };
export const COLLEAGUE = { id: "22222222-2222-4222-8222-222222222222", email: "colleague@example.test", role: "admin" };

export const threatCard = (over: Partial<ThreatCard> = {}): ThreatCard => ({
  slug: "nemesiis",
  name: "NemesIIS",
  severity: "critical",
  summary: "A flaw in a part of Windows web servers that attackers are already using.",
  affectedText: "Windows servers running .NET Framework 3.5 or 4.6.2 to 4.8.1.",
  fixText: "Install Microsoft's December 2026 security updates.",
  mitigationText: null,
  blogPath: null,
  disclosedAt: "2026-12-08",
  publishedAt: "2026-12-10T09:00:00Z",
  versionPublishedAt: "2026-12-10T09:00:00Z",
  version: 1,
  cves: [{ cveId: "CVE-2026-142748", kevDateAdded: "2026-12-09", kevRansomware: true, epss: 0.9999, epssPercentile: 0.9998, publicExploit: "yes", publicExploitSeenAt: "2026-12-10T00:00:00Z", intelRefreshedAt: "2026-12-14T06:00:00Z" }],
  guidance: { fix: [{ text: "Run Windows Update on each server and restart it.", linkUrl: null }], afterPatch: [{ text: "Check the server's logs for unexpected new accounts.", linkUrl: null }] },
  sources: [{ kind: "vendor", url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748", title: "Microsoft security update guide", retrievedAt: null }],
  checks: ["web_host", "service"],
  yourStatus: { exposed: 1, possibly: 1, notSeen: 1, error: 1, fixed: 0, checkFailed: 0, updatedAt: "2026-12-14T06:00:00Z" },
  ...over,
});

const rowId = (n: number) => `eeeeeeee-0000-4000-8000-${String(n).padStart(12, "0")}`;

/** One asset's row. The verdict and its words follow from the reason, as they do on the server. */
export function exposure(n: number, label: string, reason: Reason, context: ReasonContext = {}, over: Partial<ExposureView> = {}): ExposureView {
  const verdict = REASONS[reason];
  const affected = verdict === "exposed" || verdict === "possibly_exposed";
  return {
    id: rowId(n),
    asset: { kind: "web_host", kindLabel: ASSET_KIND_LABELS.web_host, label },
    verdict,
    verdictLabel: VERDICT_LABELS[verdict],
    confidence: "medium",
    confidenceLabel: CONFIDENCE_LABELS.medium,
    confidenceText: "The website named the product and its version.",
    reason,
    reasonText: reasonText(reason, { product: "IIS", ...context }),
    nextStep: null,
    caveat: null,
    evidence: { source: "web_scan", observed: { product: "IIS" }, ruleId: "web-iis", catalogueVersion: 1, observedAt: OPENED },
    status: affected ? "open" : null,
    statusLabel: affected ? STATUS_LABELS.open : null,
    firstSeenAt: OPENED,
    lastCheckedAt: "2026-12-14T06:00:00Z",
    lastChangedAt: OPENED,
    checkError: null,
    ...over,
  };
}

/** The fix tracker for one asset, newly found and with nobody on it. */
export function trackerView(status: ExposureStatus = "open", over: Partial<TrackerView> = {}): TrackerView {
  return {
    id: rowId(1),
    ownerId: ME.id,
    status,
    statusLabel: STATUS_LABELS[status],
    nextStatuses: ["in_progress", "patched_unverified"],
    assignee: null,
    patchedAt: null,
    dueAt: "2026-12-27T00:00:00Z",
    overdue: false,
    timeline: { disclosedAt: "2026-12-08", kevDateAdded: "2026-12-09", openedAt: OPENED, alertedAt: null, firstAlertedAt: null, patchedAt: null, verifiedAt: null, state: "open", within14: "pending", timeToFixMs: null },
    history: [{ at: OPENED, kind: "opened", from: null, to: "open", actor: null, detail: {} }],
    risk: { available: true, pending: null, accepted: null, statement: null, canRequest: true, canRequestNotAffected: false, canDecide: true, selfApproval: false },
    checklist: null,
    // As the server: only someone who can act records a mitigation (tracker.ts).
    mitigations: { available: true, active: [], canEdit: over.canAct ?? true },
    notes: { available: true, items: [] },
    tests: [],
    recheck: { kind: "scan", available: true, description: "Reads the version your web server reports.", nextReportAt: null, latest: null },
    // No tracker connected, as on most accounts (phase 7b).
    ticket: { available: false, link: null, canCreate: false },
    people: [ME],
    canAct: true,
    ...over,
  };
}

type Answer = { status?: number; json: unknown };
type Handlers = Parameters<typeof mockApi>[1];
export const refused = (status: number, error: string, code?: string): Answer => ({ status, json: { error, ...(code ? { code } : {}) } });

/**
 * A signed-in customer on `plan` with one threat affecting www.example.test.
 * `tracker` is read on every request, so a test changes the answer by changing
 * what it returns. `handlers` override or add routes.
 */
export async function mockThreatWatch(page: Page, opts: { plan?: string; tracker?: () => TrackerView; handlers?: Handlers } = {}): Promise<ApiMock> {
  const { plan = "pro", tracker = () => trackerView(), handlers = {} } = opts;
  const report: ThreatReportItem | null = null;
  await mockSupabase(page, { subscriptions: [{ ...SUBSCRIPTION, plan }] });
  return mockApi(page, {
    "GET /api/findings/accounts": { json: { accounts: [] } },
    "GET /api/threats": { json: { threats: [threatCard()] } },
    "GET /api/threats/nemesiis": { json: { threat: threatCard() } },
    "GET /api/threats/nemesiis/exposures": { json: { exposures: [exposure(1, "www.example.test", "version_in_range", { version: "10.0" })], nextCursor: null } },
    "GET /api/threats/nemesiis/timeline": { json: { report } },
    [`GET ${trackerPath}`]: () => ({ json: { tracker: tracker() } }),
    ...handlers,
  });
}

export const trackerPath = `/api/threats/exposures/${rowId(1)}`;

/** Opens the threat's page and the fix tracker for www.example.test. */
export async function openTracker(page: Page, query = "") {
  await page.goto(`/dashboard/threats/nemesiis${query}`);
  await page.getByRole("button", { name: "Fix tracker for www.example.test" }).click();
  return page.getByRole("region", { name: "Fix tracker for www.example.test" });
}
