import { describe, it, expect, vi, beforeEach } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { ScanReport } from "./scanReport";
import { memoryDb } from "./threatWatch/testDb";

const { closeIssueMock, addCommentMock, buildProviderClientMock, findOpenTicketLinksMock, markTicketLinkClosedMock } = vi.hoisted(() => ({
  closeIssueMock: vi.fn(),
  addCommentMock: vi.fn(),
  buildProviderClientMock: vi.fn(),
  findOpenTicketLinksMock: vi.fn(),
  markTicketLinkClosedMock: vi.fn(),
}));

vi.mock("./ticketLinks", async (importOriginal) => {
  // ticketHostOf is real (pure, already covered by its own tests); only the
  // I/O-bound helpers are replaced.
  const actual = await importOriginal<typeof import("./ticketLinks")>();
  return {
    ...actual,
    buildProviderClient: buildProviderClientMock,
    findOpenTicketLinks: findOpenTicketLinksMock,
    markTicketLinkClosed: markTicketLinkClosedMock,
  };
});

import { autoCloseFixedFindingTickets } from "./ticketAutoClose";

let integrationRow: Record<string, unknown> | null = null;

function makeSupabase(): SupabaseClient {
  const builder: Record<string, unknown> = {
    select: () => builder,
    eq: () => builder,
    in: () => builder,
    order: () => builder,
    limit: () => builder,
    maybeSingle: () => Promise.resolve({ data: integrationRow }),
  };
  return { from: () => builder } as unknown as SupabaseClient;
}

function report(overrides: Partial<ScanReport> = {}): ScanReport {
  return {
    scan_id: "scan-1",
    target_url: "https://example.com",
    status: "completed",
    created_at: "2026-03-01T00:00:00Z",
    score: 80,
    findings: [],
    fixed_findings: [{ check_id: "headers.missing-csp", severity: "medium", title: "No CSP" }],
    critical_paths: [],
    ...overrides,
  };
}

function ledgerLink(checkId: string, issueKey = "SEC-1") {
  return {
    id: `link-${checkId}`,
    provider: "jira" as const,
    target_host: "example.com",
    check_id: checkId,
    issue_key: issueKey,
    issue_url: `https://team.atlassian.net/browse/${issueKey}`,
    first_seen_at: "2026-01-01T00:00:00Z",
    last_seen_at: "2026-02-01T00:00:00Z",
    closed_at: null,
  };
}

/** A scan that could have seen any finding. */
const sawAll = () => true;

describe("autoCloseFixedFindingTickets", () => {
  beforeEach(() => {
    integrationRow = { provider: "jira", auto_close_enabled: true, jira_base_url: "https://team.atlassian.net", jira_email: "a@b.c", jira_api_token: "t", jira_project_key: "SEC" };
    closeIssueMock.mockReset().mockResolvedValue({ ok: true, detail: "Done" });
    addCommentMock.mockReset().mockResolvedValue({ ok: true });
    markTicketLinkClosedMock.mockReset().mockResolvedValue(true);
    findOpenTicketLinksMock.mockReset().mockResolvedValue([ledgerLink("headers.missing-csp")]);
    buildProviderClientMock.mockReset().mockReturnValue({
      provider: "jira",
      createIssue: vi.fn(),
      getIssue: vi.fn(),
      addComment: addCommentMock,
      closeIssue: closeIssueMock,
    });
  });

  it("closes the ticket, comments, and marks the ledger row closed", async () => {
    const summary = await autoCloseFixedFindingTickets(makeSupabase(), "owner-1", report(), sawAll);

    expect(summary).toEqual({ closed: 1, failed: 0, stillOpen: 0 });
    expect(closeIssueMock).toHaveBeenCalledWith("SEC-1");
    expect(addCommentMock).toHaveBeenCalledWith("SEC-1", expect.stringContaining("Automatically verified as fixed"));
    expect(markTicketLinkClosedMock).toHaveBeenCalledWith(expect.anything(), "link-headers.missing-csp");
  });

  // The opt-in guarantee. An account that connected Jira before this feature
  // existed must never find its board moving on its own.
  it("does nothing at all when auto-close is not enabled", async () => {
    integrationRow = { ...integrationRow, auto_close_enabled: false };

    const summary = await autoCloseFixedFindingTickets(makeSupabase(), "owner-1", report(), sawAll);

    expect(summary).toEqual({ closed: 0, failed: 0, stillOpen: 0 });
    expect(closeIssueMock).not.toHaveBeenCalled();
  });

  it("does nothing when there is no ticket integration at all", async () => {
    integrationRow = null;
    const summary = await autoCloseFixedFindingTickets(makeSupabase(), "owner-1", report(), sawAll);
    expect(summary.closed).toBe(0);
    expect(closeIssueMock).not.toHaveBeenCalled();
  });

  it("does nothing when the scan had no previous scan to diff against", async () => {
    // fixed_findings absent means nothing is *known* to be fixed — a scan
    // that found nothing is not evidence that anything was resolved.
    const summary = await autoCloseFixedFindingTickets(makeSupabase(), "owner-1", report({ fixed_findings: undefined }), sawAll);
    expect(summary).toEqual({ closed: 0, failed: 0, stillOpen: 0 });
    expect(findOpenTicketLinksMock).not.toHaveBeenCalled();
  });

  it("leaves tickets open when their finding is still present", async () => {
    findOpenTicketLinksMock.mockResolvedValue([ledgerLink("tls.weak-protocol", "SEC-9")]);

    const summary = await autoCloseFixedFindingTickets(makeSupabase(), "owner-1", report(), sawAll);

    expect(summary).toEqual({ closed: 0, failed: 0, stillOpen: 1 });
    expect(closeIssueMock).not.toHaveBeenCalled();
  });

  // Close-first ordering: a workflow with no available done transition would
  // otherwise collect an identical comment on every nightly scan forever,
  // since nothing records that we already said it.
  it("does not comment or mark closed when the tracker close fails", async () => {
    closeIssueMock.mockResolvedValue({ ok: false, error: "No transition to a done status is available" });

    const summary = await autoCloseFixedFindingTickets(makeSupabase(), "owner-1", report(), sawAll);

    expect(summary).toEqual({ closed: 0, failed: 1, stillOpen: 0 });
    expect(addCommentMock).not.toHaveBeenCalled();
    expect(markTicketLinkClosedMock).not.toHaveBeenCalled();
  });

  it("processes each fixed finding independently — one failure doesn't stop the rest", async () => {
    findOpenTicketLinksMock.mockResolvedValue([ledgerLink("a.check", "SEC-1"), ledgerLink("b.check", "SEC-2")]);
    closeIssueMock
      .mockResolvedValueOnce({ ok: false, error: "workflow blocked" })
      .mockResolvedValueOnce({ ok: true, detail: "Done" });

    const summary = await autoCloseFixedFindingTickets(
      makeSupabase(),
      "owner-1",
      report({
        fixed_findings: [
          { check_id: "a.check", severity: "high", title: "A" },
          { check_id: "b.check", severity: "low", title: "B" },
        ],
      }),
      sawAll
    );

    expect(summary).toEqual({ closed: 1, failed: 1, stillOpen: 0 });
    expect(markTicketLinkClosedMock).toHaveBeenCalledTimes(1);
  });

  it("ignores fixed findings that carry no check_id", async () => {
    // Pre-checkId scans deserialise without one and can't be matched to a
    // ledger row — skipping is correct, guessing would close the wrong ticket.
    findOpenTicketLinksMock.mockResolvedValue([ledgerLink("headers.missing-csp")]);

    const summary = await autoCloseFixedFindingTickets(
      makeSupabase(),
      "owner-1",
      report({ fixed_findings: [{ check_id: null, severity: "medium", title: "Legacy finding" }] }),
      sawAll
    );

    expect(summary).toEqual({ closed: 0, failed: 0, stillOpen: 1 });
    expect(closeIssueMock).not.toHaveBeenCalled();
  });

  it("skips a half-written integration rather than throwing", async () => {
    buildProviderClientMock.mockReturnValue(null);
    const summary = await autoCloseFixedFindingTickets(makeSupabase(), "owner-1", report(), sawAll);
    expect(summary).toEqual({ closed: 0, failed: 0, stillOpen: 0 });
  });

  // Runs inside executeScan's post-completion phase — a throw here must never
  // affect a scan that has already succeeded and been recorded as completed.
  it("swallows an unexpected error and returns a no-op summary", async () => {
    findOpenTicketLinksMock.mockRejectedValue(new Error("supabase exploded"));
    const summary = await autoCloseFixedFindingTickets(makeSupabase(), "owner-1", report(), sawAll);
    expect(summary).toEqual({ closed: 0, failed: 0, stillOpen: 0 });
  });

  // A close that failed used to be lost: the next scan has nothing newly fixed.
  describe("a ticket whose finding was fixed in an earlier scan", () => {
    const fixedBefore = { owner: "owner-1", target_host: "example.com", check_id: "headers.missing-csp", resolved_at: "2026-02-20T00:00:00Z" };
    const nothingNew = () => report({ fixed_findings: [] });
    const db = (rows: Array<Record<string, unknown>>) => memoryDb({ ticket_integrations: [{ owner: "owner-1", created_at: "2026-01-01T00:00:00Z", ...integrationRow }], finding_lifecycle: rows });

    it("is tried again", async () => {
      expect(await autoCloseFixedFindingTickets(db([fixedBefore]).client, "owner-1", nothingNew(), sawAll)).toEqual({ closed: 1, failed: 0, stillOpen: 0 });
      expect(closeIssueMock).toHaveBeenCalledWith("SEC-1");
    });

    it.each([
      ["the finding is still open", { ...fixedBefore, resolved_at: null }],
      ["it was opened after the finding was last resolved", { ...fixedBefore, resolved_at: "2025-12-01T00:00:00Z" }],
      ["the fix was on another site", { ...fixedBefore, target_host: "other.example.com" }],
      ["the fix was in another account", { ...fixedBefore, owner: "owner-2" }],
    ])("is left alone when %s", async (_name, row) => {
      expect((await autoCloseFixedFindingTickets(db([row]).client, "owner-1", nothingNew(), sawAll)).stillOpen).toBe(1);
      expect(closeIssueMock).not.toHaveBeenCalled();
    });

    it("is left alone when this scan couldn't have seen the finding", async () => {
      const couldSee = vi.fn(() => false);
      await autoCloseFixedFindingTickets(db([{ ...fixedBefore, last_seen_at: "2026-02-19T00:00:00Z" }]).client, "owner-1", nothingNew(), couldSee);
      expect(closeIssueMock).not.toHaveBeenCalled();
      expect(couldSee).toHaveBeenCalledWith({ checkId: "headers.missing-csp", lastSeenAt: "2026-02-19T00:00:00Z" });
    });

    // Folding a duplicate into another finding marks its own row resolved (findingLifecycle.ts). That isn't a fix.
    it("is left alone when the finding now sits under another one", async () => {
      const folded = report({ fixed_findings: [], findings: [{ check_id: "headers.csp", severity: "medium", title: "No CSP", corroborated_by: [{ tool: "ZAP", check_id: "headers.missing-csp", title: "CSP" }] }] as unknown as ScanReport["findings"] });
      await autoCloseFixedFindingTickets(db([fixedBefore]).client, "owner-1", folded, sawAll);
      expect(closeIssueMock).not.toHaveBeenCalled();
    });

    it("gets no comment when we couldn't record that it's closed, or every scan would add another", async () => {
      markTicketLinkClosedMock.mockResolvedValue(false);
      expect(await autoCloseFixedFindingTickets(db([fixedBefore]).client, "owner-1", nothingNew(), sawAll)).toEqual({ closed: 0, failed: 1, stillOpen: 0 });
      expect(addCommentMock).not.toHaveBeenCalled();
    });

    it("is left alone when this scan saw the finding again", async () => {
      const seen = report({ fixed_findings: [], findings: [{ check_id: "headers.missing-csp", severity: "medium", title: "No CSP" }] as unknown as ScanReport["findings"] });
      await autoCloseFixedFindingTickets(db([fixedBefore]).client, "owner-1", seen, sawAll);
      expect(closeIssueMock).not.toHaveBeenCalled();
    });

    it("waits for the next scan when the history can't be read, and still closes what this scan fixed", async () => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      findOpenTicketLinksMock.mockResolvedValue([ledgerLink("headers.missing-csp", "SEC-1"), ledgerLink("tls.expired", "SEC-2")]);
      const d = db([{ ...fixedBefore, check_id: "tls.expired" }]);
      d.fail({ table: "finding_lifecycle", op: "select", message: "down" });
      expect(await autoCloseFixedFindingTickets(d.client, "owner-1", report(), sawAll)).toEqual({ closed: 1, failed: 0, stillOpen: 1 });
      expect(closeIssueMock).toHaveBeenCalledTimes(1);
      expect(closeIssueMock).toHaveBeenCalledWith("SEC-1");
    });
  });
});
