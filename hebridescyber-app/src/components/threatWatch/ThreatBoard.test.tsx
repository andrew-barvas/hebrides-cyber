import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ThreatCard } from "@/lib/threatWatch/board";
import { ThreatBoard, ThreatDetail, formatDate, formatEpss } from "./ThreatBoard";

const threat = (over: Partial<ThreatCard> = {}): ThreatCard => ({
  slug: "nemesiis",
  name: "NemesIIS",
  severity: "critical",
  summary: "A flaw in a Microsoft web server component.",
  affectedText: "Windows servers running affected .NET Framework versions.",
  fixText: "Install Microsoft's December 2026 updates.",
  mitigationText: null,
  blogPath: "/blog/nemesiis",
  disclosedAt: "2026-12-08",
  publishedAt: "2026-12-10T09:00:00Z",
  versionPublishedAt: "2026-12-12T09:00:00Z",
  version: 2,
  cves: [
    {
      cveId: "CVE-2026-142748",
      kevDateAdded: "2026-12-09",
      kevRansomware: true,
      epss: 0.9999,
      epssPercentile: 0.9998,
      publicExploit: "yes",
      publicExploitSeenAt: "2026-12-10T00:00:00Z",
      intelRefreshedAt: "2026-12-14T00:00:00Z",
    },
  ],
  guidance: { fix: [{ text: "Install the update", linkUrl: "https://msrc.microsoft.com/x" }], afterPatch: [{ text: "Check the logs", linkUrl: null }] },
  sources: [{ kind: "vendor", url: "https://msrc.microsoft.com/x", title: "MSRC advisory", retrievedAt: null }],
  checks: ["web_host", "service"],
  ...over,
});

const fetchMock = vi.fn();
const respond = (status: number, body: unknown) => fetchMock.mockResolvedValueOnce({ ok: status < 400, status, json: async () => body });

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("formatting", () => {
  it("formats dates and EPSS plainly", () => {
    expect(formatDate("2026-12-09")).toBe("9 December 2026");
    expect(formatDate(null)).toBeNull();
    expect(formatDate("not a date")).toBe("not a date");
    expect([formatEpss(0.9999), formatEpss(0.633), formatEpss(0.004)]).toEqual([">99.9%", "63%", "0.4%"]);
  });
});

describe("ThreatBoard", () => {
  it("lists published threats with a keyboard-reachable link to each, and severity in words", async () => {
    respond(200, { threats: [threat()] });
    render(<ThreatBoard token="t" />);
    const card = await screen.findByRole("article", { name: "NemesIIS" });
    expect(fetchMock).toHaveBeenCalledWith("/api/threats", { headers: { Authorization: "Bearer t" } });
    expect(within(card).getByText("Critical")).toBeInTheDocument();
    expect(within(card).getByText(/including in ransomware campaigns/)).toBeInTheDocument();
    expect(within(card).getByText(/Public exploit code: yes/)).toBeInTheDocument();
    expect(within(card).getByRole("link", { name: "NemesIIS" })).toHaveAttribute("href", "/dashboard/threats/nemesiis");
    await userEvent.tab();
    expect(within(card).getByRole("link", { name: "NemesIIS" })).toHaveFocus();
  });

  it("warns above the board, and on a threat's page, when the check is running late", async () => {
    const check = { lastFinishedAt: new Date(Date.now() - 30 * 3_600_000).toISOString(), late: true, failed: true };
    respond(200, { threats: [threat()], check });
    const { unmount } = render(<ThreatBoard token="t" />);
    expect(await screen.findByText("Threat checks are running late")).toBeInTheDocument();
    expect(screen.getByText(/last complete check was 30 hours ago, and the latest attempt had a problem/)).toBeInTheDocument();
    expect(screen.getByText(/last complete check was 30 hours ago, later than it should be/)).toBeInTheDocument();
    unmount();
    fetchMock.mockResolvedValue({ ok: true, status: 200, json: async () => ({ threat: threat(), check, exposures: [], nextCursor: null }) });
    render(<ThreatDetail token="t" slug="nemesiis" />);
    expect(await screen.findByText("Threat checks are running late")).toBeInTheDocument();
  });

  it("says nothing about lateness when the check is on time", async () => {
    respond(200, { threats: [threat()], check: { lastFinishedAt: new Date(Date.now() - 2 * 3_600_000).toISOString(), late: false, failed: true } });
    render(<ThreatBoard token="t" />);
    expect(await screen.findByText(/last complete check was 2 hours ago/)).toBeInTheDocument();
    expect(screen.queryByText("Threat checks are running late")).toBeNull();
  });

  it("puts the CVE being exploited now first, then the likeliest to be, and says how many more a phone hides", async () => {
    const [known] = threat().cves;
    const cve = (cveId: string, over: Partial<typeof known>) => ({ ...known, cveId, ...over });
    respond(200, {
      threats: [
        threat({
          cves: [
            cve("CVE-2026-100001", { kevDateAdded: null, epss: null }),
            cve("CVE-2026-100002", { kevDateAdded: null, epss: 0.9 }),
            cve("CVE-2026-100003", { epss: 0.1 }),
          ],
        }),
        threat({ slug: "two", name: "Two", cves: [cve("CVE-2026-100004", {}), cve("CVE-2026-100005", {})] }),
      ],
    });
    render(<ThreatBoard token="t" />);
    const three = await screen.findByRole("article", { name: "NemesIIS" });
    expect(within(three).getAllByText(/^CVE-2026-\d+$/).map((e) => e.textContent)).toEqual(["CVE-2026-100003", "CVE-2026-100002", "CVE-2026-100001"]);
    expect(within(three).getByText("The other 2 CVEs are on the details page.")).toBeInTheDocument();
    expect(within(screen.getByRole("article", { name: "Two" })).getByText("The other CVE is on the details page.")).toBeInTheDocument();
  });

  it("shows the caller's own status on each card, and flags the ones that affect them", async () => {
    const counts = { exposed: 0, possibly: 2, notSeen: 0, error: 0, fixed: 0, checkFailed: 0, updatedAt: "2026-12-14T00:00:00Z" };
    respond(200, { threats: [threat({ yourStatus: counts }), threat({ slug: "other", name: "Other", yourStatus: null }), threat({ slug: "manual", name: "Manual", checks: [] })] });
    render(<ThreatBoard token="t" />);
    const affected = await screen.findByRole("article", { name: "NemesIIS" });
    expect(within(affected).getByText("Affects you")).toBeInTheDocument();
    expect(within(affected).getByText("Across your systems: 2 possibly exposed.")).toBeInTheDocument();
    const other = screen.getByRole("article", { name: "Other" });
    expect(within(other).getByText("Your systems")).toBeInTheDocument();
    expect(within(other).getByText(/haven't checked your systems/)).toBeInTheDocument();
    expect(within(screen.getByRole("article", { name: "Manual" })).getByText(/can't check for this threat automatically/)).toBeInTheDocument();
  });

  it("says plainly when the board is empty, and never that the customer is safe", async () => {
    respond(200, { threats: [] });
    render(<ThreatBoard token="t" />);
    expect(await screen.findByText("No major threats on the board")).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/\bsafe\b/i);
  });

  it("shows the paused state, and an error with a working retry", async () => {
    respond(503, { error: "Paused for now.", code: "paused" });
    const { unmount } = render(<ThreatBoard token="t" />);
    expect(await screen.findByText("Paused for now.")).toBeInTheDocument();
    unmount();

    fetchMock.mockRejectedValueOnce(new Error("offline"));
    render(<ThreatBoard token="t" />);
    expect(await screen.findByText(/couldn't reach the server/)).toBeInTheDocument();
    respond(200, { threats: [threat({ cves: [{ ...threat().cves[0], kevDateAdded: null, publicExploit: "no", epss: null }] })] });
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/Not on CISA's list/)).toBeInTheDocument();
    expect(screen.getByText(/none seen in the public indexes/)).toBeInTheDocument();
    expect(screen.getByText("No EPSS score yet.")).toBeInTheDocument();
  });
});

describe("what a CVE's facts say when little is known", () => {
  it("says the lists haven't been checked yet, rather than that nothing was found", async () => {
    respond(200, { threats: [threat({ cves: [{ ...threat().cves[0], kevDateAdded: null, publicExploit: "unknown", publicExploitSeenAt: null, intelRefreshedAt: null }] })] });
    render(<ThreatBoard token="t" />);
    expect(await screen.findByText("CISA's list hasn't been checked yet.")).toBeInTheDocument();
    expect(screen.getByText("Public exploit code: not checked yet.")).toBeInTheDocument();
  });

  it("leaves out ransomware and the EPSS ranking when there is none", async () => {
    respond(200, { threats: [threat({ cves: [{ ...threat().cves[0], kevRansomware: false, epss: 0.2, epssPercentile: null }] })] });
    render(<ThreatBoard token="t" />);
    expect(await screen.findByText("On CISA's list of vulnerabilities attackers are exploiting, since 9 December 2026.")).toBeInTheDocument();
    expect(screen.getByText("EPSS 20%: the estimated chance of exploitation in the next 30 days.")).toBeInTheDocument();
  });

  it("still explains a failure when the server sends no message", async () => {
    respond(500, {});
    const { unmount } = render(<ThreatBoard token="t" />);
    expect(await screen.findByText(/Something went wrong\./)).toBeInTheDocument();
    unmount();
    respond(503, { code: "paused" });
    render(<ThreatBoard token="t" />);
    expect(await screen.findByText("The threat board is paused.")).toBeInTheDocument();
  });
});

describe("ThreatDetail", () => {
  it("shows the summary, CVE intel, the fix, after-patch steps and sources", async () => {
    respond(200, { threat: threat({ mitigationText: "Turn off the feature." }) });
    render(<ThreatDetail token="t" slug="nemesiis" />);
    expect(await screen.findByRole("heading", { level: 1, name: "NemesIIS" })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/api/threats/nemesiis", expect.anything());
    expect(screen.getByText(/Disclosed 8 December 2026 · On our board since 10 December 2026 · Updated 12 December 2026/)).toBeInTheDocument();
    expect(screen.getByText(/EPSS >99.9%/)).toBeInTheDocument();
    expect(screen.getByText("Turn off the feature.")).toBeInTheDocument();
    expect(screen.getByText("Check the logs")).toBeInTheDocument();
    const source = screen.getByRole("link", { name: /MSRC advisory/ });
    expect(source).toHaveAttribute("target", "_blank");
    expect(source).toHaveAttribute("rel", "noopener noreferrer");
    expect(source).toHaveTextContent("(opens in a new tab)");
    expect(screen.getByRole("link", { name: "Read our briefing on NemesIIS" })).toHaveAttribute("href", "/blog/nemesiis");
    expect(screen.getByRole("link", { name: "All threats" })).toHaveAttribute("href", "/dashboard/threats");
  });

  it("says when a threat isn't on the board", async () => {
    respond(404, { error: "Threat not found" });
    render(<ThreatDetail token="t" slug="iis2bleed" />);
    expect(await screen.findByRole("heading", { name: "Threat not found" })).toBeInTheDocument();
  });

  it("shows errors and the paused state", async () => {
    respond(500, { error: "Internal error." });
    const { unmount } = render(<ThreatDetail token="t" slug="nemesiis" />);
    expect(await screen.findByText(/Internal error\./)).toBeInTheDocument();
    unmount();
    respond(503, { error: "Paused for now.", code: "paused" });
    render(<ThreatDetail token="t" slug="nemesiis" />);
    expect(await screen.findByText("Paused for now.")).toBeInTheDocument();
  });
});
