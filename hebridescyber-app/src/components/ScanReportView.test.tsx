import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { FindingCard, groupRefsByFramework, sortFindingsBySeverity, type ViewFinding } from "./ScanReportView";
import { sriRemediation, DKIM_NOT_DETECTED, SPF_MISSING } from "@/lib/scanners/remediationText";

function finding(overrides: Partial<ViewFinding> = {}): ViewFinding {
  return {
    severity: "medium",
    title: "Test finding",
    detail: "Test detail",
    ...overrides,
  };
}

describe("FindingCard", () => {
  it("renders severity label, title, and detail", () => {
    render(<FindingCard finding={finding({ severity: "critical", title: "SQL injection", detail: "param id" })} />);
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("SQL injection")).toBeInTheDocument();
    expect(screen.getByText("param id")).toBeInTheDocument();
  });

  it("renders a resolved (fixed) finding as struck-through, without severity chrome", () => {
    render(<FindingCard finding={finding({ title: "Old issue", status: "fixed" })} />);
    expect(screen.getByText("✓")).toBeInTheDocument();
    expect(screen.getByText("Old issue")).toHaveClass("line-through");
    expect(screen.queryByText("How to fix")).not.toBeInTheDocument();
  });

  it("shows a NEW badge for a finding with status 'new'", () => {
    render(<FindingCard finding={finding({ status: "new" })} />);
    expect(screen.getByText("NEW")).toBeInTheDocument();
  });

  it("does not render a 'How to fix' disclosure when there is no remediation text", () => {
    render(<FindingCard finding={finding({ remediation: undefined })} />);
    expect(screen.queryByText(/How to fix/i)).not.toBeInTheDocument();
  });

  it("renders CVE badges linking to NVD when present", () => {
    render(<FindingCard finding={finding({ cveIds: ["CVE-2024-1234"] })} />);
    const link = screen.getByRole("link", { name: /CVE-2024-1234/ });
    expect(link).toHaveAttribute("href", "https://nvd.nist.gov/vuln/detail/CVE-2024-1234");
  });

  it("renders the full multi-code-block remediation body for a real sriRemediation() finding", () => {
    const url = "https://fonts.googleapis.com/css2?family=Roboto:wght@300&display=swap";
    render(<FindingCard finding={finding({ remediation: sriRemediation("stylesheet", url) })} />);
    document.querySelector("details")!.setAttribute("open", "");

    expect(screen.getByText(/Add a Subresource Integrity hash/)).toBeInTheDocument();
    // Both fenced code blocks (the openssl command and the <link> snippet)
    // must render as real <pre><code> content, not be swallowed.
    const blocks = document.querySelectorAll("pre code");
    expect(blocks).toHaveLength(2);
    expect(blocks[0].textContent).toContain("openssl dgst -sha384");
    expect(blocks[1].textContent).toContain('integrity="sha384-<hash from above>"');
  });

  // Regression test: DKIM_NOT_DETECTED and SPF_MISSING (src/lib/scanners/
  // remediationText.ts) both embed a GFM pipe table. RemediationBody's
  // parser only understood fenced code / bullet lists / paragraphs, so a
  // table fell through to the paragraph branch and rendered as one garbled
  // run-on line of "|" characters instead of a real table.
  it("renders a markdown table in remediation text as a real <table>, not garbled inline text", () => {
    render(<FindingCard finding={finding({ severity: "info", remediation: DKIM_NOT_DETECTED })} />);
    document.querySelector("details")!.setAttribute("open", "");

    const table = document.querySelector("table");
    expect(table).not.toBeNull();
    expect(screen.getByRole("columnheader", { name: "Provider" })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Where" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "Google Workspace" })).toBeInTheDocument();

    // The raw "|---|---|" separator line must never itself appear as
    // rendered text — that would mean the table detection missed it.
    expect(document.body.textContent).not.toMatch(/\|-+\|/);
  });

  it("renders SPF_MISSING's provider table the same way", () => {
    render(<FindingCard finding={finding({ severity: "high", remediation: SPF_MISSING })} />);
    document.querySelector("details")!.setAttribute("open", "");

    expect(document.querySelector("table")).not.toBeNull();
    expect(screen.getByRole("cell", { name: "Google" })).toBeInTheDocument();
  });

  it("renders bullet-list remediation text as a real <ul>, unaffected by the table-detection change", () => {
    render(
      <FindingCard
        finding={finding({
          remediation: "Fix this:\n\n- First step\n- Second step\n- Third step",
        })}
      />
    );
    document.querySelector("details")!.setAttribute("open", "");

    const items = screen.getAllByRole("listitem");
    expect(items.map((li) => li.textContent)).toEqual(["First step", "Second step", "Third step"]);
  });
});

describe("FindingCard — RetestFindingButton (E-30)", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn());
    document.querySelector("details")?.setAttribute("open", "");
  });

  const retestable = finding({ checkId: "headers.missing", remediation: "Add the header." });

  it("renders 'Check it's fixed' when scanId/token are present and the finding is retestable", () => {
    render(<FindingCard finding={retestable} scanId="scan-1" token="tok" />);
    document.querySelector("details")!.setAttribute("open", "");
    expect(screen.getByText("Check it's fixed")).toBeInTheDocument();
  });

  it("shows the button even when the finding has no remediation text, without opening anything", () => {
    render(<FindingCard finding={finding({ checkId: "headers.missing" })} scanId="scan-1" token="tok" />);
    expect(screen.getByRole("button", { name: "Check it's fixed" })).toBeInTheDocument();
  });

  it("says a deep-check finding needs a full scan, and that one is queued", async () => {
    (fetch as ReturnType<typeof vi.fn>).mockResolvedValueOnce({ ok: true, json: async () => ({ scanId: null, status: "queued", mode: "full" }) });
    render(<FindingCard finding={finding({ checkId: "metadataLeak.author:u" })} scanId="scan-1" token="tok" />);
    expect(screen.getByText(/runs a full scan of the site/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("Check it's fixed"));
    expect(await screen.findByRole("status")).toHaveTextContent("A full scan of this site is queued");
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("runs just the one check for a finding one tool can answer", async () => {
    (fetch as ReturnType<typeof vi.fn>)
      .mockResolvedValueOnce({ ok: true, json: async () => ({ scanId: "new-1", status: "queued", mode: "tool" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ outcome: "fixed" }) });
    render(<FindingCard finding={finding({ checkId: "nuclei.finding:x" })} scanId="scan-1" token="tok" />);
    expect(screen.getByText(/runs only that check/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("Check it's fixed"));
    expect(await screen.findByText(/confirmed just now/)).toBeInTheDocument();
    // A single check keeps no report to link to.
    expect(screen.queryByText(/See the new report/)).toBeNull();
  });

  it("never says 'Fixed' when the check that found it didn't run", async () => {
    (fetch as ReturnType<typeof vi.fn>)
      .mockResolvedValueOnce({ ok: true, json: async () => ({ scanId: "new-scan-1", status: "queued" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ outcome: "not_checked" }) });
    render(<FindingCard finding={retestable} scanId="scan-1" token="tok" />);
    fireEvent.click(screen.getByText("Check it's fixed"));
    expect(await screen.findByText(/That doesn't mean it's fixed/)).toBeInTheDocument();
    expect(screen.queryByText(/confirmed just now/)).not.toBeInTheDocument();
  });

  it("does not render at all without scanId/token, even for a retestable finding", () => {
    render(<FindingCard finding={retestable} />);
    expect(screen.queryByText("Check it's fixed")).not.toBeInTheDocument();
  });

  it("reports 'Fixed' when the recheck scan completes and the checkId is gone", async () => {
    (fetch as ReturnType<typeof vi.fn>)
      .mockResolvedValueOnce({ ok: true, json: async () => ({ scanId: "new-scan-1", status: "queued" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ outcome: "fixed" }) });

    render(<FindingCard finding={retestable} scanId="scan-1" token="tok" />);
    document.querySelector("details")!.setAttribute("open", "");
    fireEvent.click(screen.getByText("Check it's fixed"));

    await waitFor(() => expect(screen.getByText(/Fixed — confirmed just now/)).toBeInTheDocument());

    expect(fetch).toHaveBeenNthCalledWith(
      1,
      "/api/scans/scan-1/retest-finding",
      expect.objectContaining({ method: "POST", headers: expect.objectContaining({ Authorization: "Bearer tok" }) })
    );
    expect(fetch).toHaveBeenNthCalledWith(2, "/api/scans/new-scan-1/retest-finding?checkId=headers.missing", expect.objectContaining({ headers: expect.objectContaining({ Authorization: "Bearer tok" }) }));
  });

  it("reports 'Still present' when the recheck scan completes and the checkId is still there", async () => {
    (fetch as ReturnType<typeof vi.fn>)
      .mockResolvedValueOnce({ ok: true, json: async () => ({ scanId: "new-scan-2", status: "queued" }) })
      .mockResolvedValueOnce({ ok: true, json: async () => ({ outcome: "still_present" }) });

    render(<FindingCard finding={retestable} scanId="scan-1" token="tok" />);
    document.querySelector("details")!.setAttribute("open", "");
    fireEvent.click(screen.getByText("Check it's fixed"));

    await waitFor(() => expect(screen.getByText(/Still present as of just now/)).toBeInTheDocument());
  });

  it("shows an error and offers a retry when starting the recheck fails", async () => {
    (fetch as ReturnType<typeof vi.fn>).mockResolvedValueOnce({ ok: false, json: async () => ({ error: "Rate limit exceeded" }) });

    render(<FindingCard finding={retestable} scanId="scan-1" token="tok" />);
    document.querySelector("details")!.setAttribute("open", "");
    fireEvent.click(screen.getByText("Check it's fixed"));

    await waitFor(() => expect(screen.getByText("Rate limit exceeded")).toBeInTheDocument());
    expect(screen.getByText("Try again")).toBeInTheDocument();
  });
});

describe("sortFindingsBySeverity", () => {
  it("orders critical > high > medium > low > info", () => {
    const input = [
      finding({ title: "info", severity: "info" }),
      finding({ title: "critical", severity: "critical" }),
      finding({ title: "low", severity: "low" }),
      finding({ title: "high", severity: "high" }),
      finding({ title: "medium", severity: "medium" }),
    ];
    const sorted = sortFindingsBySeverity(input);
    expect(sorted.map((f) => f.title)).toEqual(["critical", "high", "medium", "low", "info"]);
  });

  it("does not mutate the input array", () => {
    const input = [finding({ severity: "low" }), finding({ severity: "critical" })];
    const copy = [...input];
    sortFindingsBySeverity(input);
    expect(input).toEqual(copy);
  });

  it("puts known-exploited, then likelier, findings first within a severity — never above a higher severity", () => {
    const input = [
      finding({ title: "plain", severity: "high" }),
      finding({ title: "epss-low", severity: "high", threatIntel: { knownExploited: false, epss: 0.02 } }),
      finding({ title: "kev", severity: "high", threatIntel: { knownExploited: true, epss: 0.01 } }),
      finding({ title: "epss-high", severity: "high", threatIntel: { knownExploited: false, epss: 0.6 } }),
      finding({ title: "critical", severity: "critical" }),
      finding({ title: "kev-medium", severity: "medium", threatIntel: { knownExploited: true } }),
    ];
    expect(sortFindingsBySeverity(input).map((f) => f.title)).toEqual(["critical", "kev", "epss-high", "epss-low", "plain", "kev-medium"]);
  });
});

describe("FindingCard proof of exploit", () => {
  it("shows a Confirmed exploitable badge, with the evidence, only when a check reproduced the issue", () => {
    const proven = finding({ metadata: { proofOfExploit: { confirmed: true, evidence: "Marker reflected unencoded", request: "GET /s?q=x" } } });
    const { unmount } = render(<FindingCard finding={proven} />);
    expect(screen.getByText("Confirmed exploitable")).toHaveAttribute("title", "Marker reflected unencoded (GET /s?q=x)");
    unmount();
    render(<FindingCard finding={finding({ metadata: { proofOfExploit: { confirmed: true, evidence: "e" } } })} />);
    expect(screen.getByText("Confirmed exploitable")).toHaveAttribute("title", "e");
  });

  it("shows nothing for an unconfirmed finding", () => {
    render(<FindingCard finding={finding()} />);
    expect(screen.queryByText("Confirmed exploitable")).not.toBeInTheDocument();
  });

  it("sorts confirmed findings first within a severity", () => {
    const proven = finding({ title: "proven", severity: "high", metadata: { proofOfExploit: { confirmed: true } } });
    const kev = finding({ title: "kev", severity: "high", threatIntel: { knownExploited: true } });
    expect(sortFindingsBySeverity([kev, proven]).map((f) => f.title)).toEqual(["proven", "kev"]);
  });
});

describe("FindingCard evidence", () => {
  const evidence = {
    request: { method: "GET" as const, url: "https://example.com/.env" },
    response: { status: 200, headers: { "content-type": "text/plain" }, bodyExcerpt: "DB_PASSWORD=[redacted]", truncated: true },
    matched: "DB_",
    capturedAt: "2026-10-30T12:00:00.000Z",
  };

  it("shows the request, status, headers, match and redacted excerpt", () => {
    render(<FindingCard finding={finding({ evidence })} />);
    const block = screen.getByTestId("finding-evidence");
    expect(block).toHaveTextContent("GET https://example.com/.env → 200");
    expect(block).toHaveTextContent("content-type: text/plain");
    expect(block).toHaveTextContent("Matched: DB_");
    expect(block).toHaveTextContent("DB_PASSWORD=[redacted]");
    expect(block).toHaveTextContent("Captured 2026-10-30 12:00 UTC");
  });

  it("renders nothing for a finding without evidence, or with malformed stored evidence", () => {
    const { unmount } = render(<FindingCard finding={finding()} />);
    expect(screen.queryByTestId("finding-evidence")).not.toBeInTheDocument();
    unmount();
    render(<FindingCard finding={finding({ evidence: { request: {} } as never })} />);
    expect(screen.queryByTestId("finding-evidence")).not.toBeInTheDocument();
  });
});

describe("FindingCard AI triage", () => {
  const triage = (over: Record<string, unknown>) => finding({ metadata: { aiTriage: { reasoning: "r", ...over } } });

  it("shows AI-verified, with the quoted evidence, when the model's verdict was verified", () => {
    render(<FindingCard finding={triage({ verdict: "confirmed", evidence: "DB_PASSWORD=x", request: ["GET /debug", "Origin: a"].join(String.fromCharCode(10)) })} />);
    const title = screen.getByText("AI-verified").getAttribute("title");
    expect(title).toContain('"DB_PASSWORD=x"');
    expect(title).toContain("(GET /debug)");
    expect(title).not.toContain("Origin: a");
  });

  it("says 'not reproduced' without claiming the finding is fixed", () => {
    render(<FindingCard finding={triage({ verdict: "not_confirmed" })} />);
    expect(screen.getByText("AI: not reproduced")).toHaveAttribute("title", expect.stringContaining("not evidence it is fixed"));
  });

  it("shows nothing for an inconclusive verdict or no triage", () => {
    const { unmount } = render(<FindingCard finding={triage({ verdict: "inconclusive" })} />);
    expect(screen.queryByText(/AI/)).not.toBeInTheDocument();
    unmount();
    render(<FindingCard finding={finding()} />);
    expect(screen.queryByText(/AI/)).not.toBeInTheDocument();
  });

  it("does not add the AI badge when a deterministic proof already confirmed it", () => {
    render(<FindingCard finding={finding({ metadata: { proofOfExploit: { confirmed: true }, aiTriage: { verdict: "confirmed", reasoning: "r" } } })} />);
    expect(screen.getByText("Confirmed exploitable")).toBeInTheDocument();
    expect(screen.queryByText("AI-verified")).not.toBeInTheDocument();
  });

  it("ranks an AI-verified finding above an unverified one of the same severity, below a proven one", () => {
    const plain = finding({ title: "plain", severity: "high" });
    const ai = finding({ title: "ai", severity: "high", metadata: { aiTriage: { verdict: "confirmed", reasoning: "r" } } });
    const proven = finding({ title: "proven", severity: "high", metadata: { proofOfExploit: { confirmed: true } } });
    expect(sortFindingsBySeverity([plain, ai, proven]).map((f) => f.title)).toEqual(["proven", "ai", "plain"]);
  });
});

describe("FindingCard threat intel", () => {
  it("flags a CISA KEV finding as actively exploited, naming the CVEs and ransomware use", () => {
    render(
      <FindingCard
        finding={finding({
          severity: "high",
          cveIds: ["CVE-2021-44228"],
          threatIntel: { knownExploited: true, kevCveIds: ["CVE-2021-44228"], ransomware: true, epss: 0.975, epssPercentile: 0.9999 },
        })}
      />
    );
    const kev = screen.getByText("Actively exploited · ransomware");
    expect(kev).toHaveAttribute("title", expect.stringContaining("CVE-2021-44228"));
    expect(screen.getByText("EPSS 98%")).toHaveAttribute("title", expect.stringContaining("higher than 99% of scored CVEs"));
  });

  it("shows EPSS alone for a CVE that isn't in KEV, and small probabilities honestly", () => {
    render(<FindingCard finding={finding({ threatIntel: { knownExploited: false, epss: 0.004 } })} />);
    expect(screen.queryByText(/Actively exploited/)).not.toBeInTheDocument();
    expect(screen.getByText("EPSS <1%")).toBeInTheDocument();
  });

  it("shows nothing when threat intel wasn't looked up", () => {
    render(<FindingCard finding={finding({ cveIds: ["CVE-2020-11022"] })} />);
    expect(screen.queryByText(/EPSS|Actively exploited/)).not.toBeInTheDocument();
  });
});

// Regression: one badge per control showed "CIS Controls v8" twice on a finding.
describe("groupRefsByFramework", () => {
  it("groups controls under one framework, keeping order and dropping repeats", () => {
    expect(
      groupRefsByFramework([
        { framework: "cis-controls-v8", control: "CIS 3" },
        { framework: "iso-27001", control: "A.12" },
        { framework: "cis-controls-v8", control: "CIS 16" },
        { framework: "cis-controls-v8", control: "CIS 3" },
      ])
    ).toEqual([
      ["cis-controls-v8", ["CIS 3", "CIS 16"]],
      ["iso-27001", ["A.12"]],
    ]);
  });
});
