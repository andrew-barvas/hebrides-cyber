import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ExposureView, YourStatus } from "@/lib/threatWatch/exposures";
import { AmIAffected, checksPhrase, statusSentence } from "./ExposureTable";
import { timeAgo } from "./timeAgo";

const status = (over: Partial<YourStatus> = {}): YourStatus => ({ exposed: 0, possibly: 0, notSeen: 0, error: 0, fixed: 0, checkFailed: 0, updatedAt: "2026-12-14T00:00:00Z", ...over });

const view = (id: string, over: Partial<ExposureView> = {}): ExposureView => ({
  id,
  asset: { kind: "web_host", kindLabel: "Website", label: `${id}.example.test` },
  verdict: "possibly_exposed",
  verdictLabel: "Possibly exposed",
  confidence: "low",
  confidenceLabel: "Low",
  confidenceText: "Only the product name was visible in the website's response.",
  reason: "version_unknown",
  reasonText: "We can see IIS, but not which version or update it has. Install the device agent on this machine, or check the version yourself.",
  nextStep: null,
  caveat: null,
  evidence: { source: "web_scan", observed: { product: "IIS", version: null }, ruleId: "web-iis", catalogueVersion: 1, observedAt: "2026-12-13T00:00:00Z" },
  status: "open",
  statusLabel: "Open",
  firstSeenAt: "2026-12-13T00:00:00Z",
  lastCheckedAt: new Date(Date.now() - 3 * 3_600_000).toISOString(),
  lastChangedAt: "2026-12-13T00:00:00Z",
  checkError: null,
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

describe("statusSentence", () => {
  it("says what the engine found, and never 'safe'", () => {
    expect(statusSentence(status({ exposed: 1, possibly: 2, error: 1, notSeen: 3, fixed: 1 }))).toBe("Across your systems: 1 exposed, 2 possibly exposed, 1 we couldn't check, 3 not seen. 1 confirmed fixed.");
    expect(statusSentence(null)).toContain("haven't checked your systems");
    expect(statusSentence(status())).toBe("Nothing we can check is in scope for this threat yet.");
    expect(statusSentence(status({ exposed: 1 }), [])).toContain("can't check for this threat automatically");
  });

  it("never leaves 'not checked yet' without saying when the check last finished", () => {
    const now = Date.parse("2026-12-26T12:00:00Z");
    const at = (hours: number) => new Date(now - hours * 3_600_000).toISOString();
    const say = (run: Parameters<typeof statusSentence>[2]) => statusSentence(null, undefined, run, now);
    expect(say({ lastFinishedAt: at(3), late: false, failed: false })).toBe("We haven't checked your systems against this threat yet. The last complete check was 3 hours ago, and yours should be included within a day.");
    expect(say({ lastFinishedAt: at(72), late: true, failed: false })).toBe("We haven't checked your systems against this threat yet. The last complete check was 3 days ago, later than it should be.");
    expect(say({ lastFinishedAt: null, late: true, failed: false })).toBe("We haven't checked your systems against this threat yet. No check has finished yet.");
    expect(say(null)).toBe("We haven't checked your systems against this threat yet, and we can't tell when the check last ran.");
  });

  it("checksPhrase and timeAgo", () => {
    expect(checksPhrase(["web_host"])).toBe("websites");
    expect(checksPhrase(["web_host", "service", "kit_item"])).toBe("websites, services and office kit");
    expect(checksPhrase([])).toBe("");
    const now = Date.parse("2026-12-14T12:00:00Z");
    expect(timeAgo("2026-12-14T11:59:30Z", now)).toBe("just now");
    expect(timeAgo("2026-12-14T11:30:00Z", now)).toBe("30 minutes ago");
    expect(timeAgo("2026-12-14T11:00:00Z", now)).toBe("1 hour ago");
    expect(timeAgo("2026-12-10T12:00:00Z", now)).toBe("4 days ago");
    expect(timeAgo("nope", now)).toBe("");
  });
});

describe("AmIAffected", () => {
  it("lists each asset with the verdict in words, worst first, and an evidence expander", async () => {
    respond(200, {
      exposures: [
        view("quiet", { verdict: "not_seen", verdictLabel: "Not seen", reason: "not_seen", reasonText: "Not seen: we looked and didn't see IIS.", caveat: "That isn't proof it's absent.", status: null, statusLabel: null }),
        view("iis"),
        view("dev", {
          asset: { kind: "device", kindLabel: "Device", label: "FILESERVER" },
          verdict: "exposed",
          verdictLabel: "Exposed",
          checkError: { text: "Couldn't check: the agent is quiet. We're showing the last result we could confirm.", at: new Date().toISOString() },
        }),
      ],
      nextCursor: null,
    });
    render(<AmIAffected token="tok" slug="nemesiis" status={status({ exposed: 1, possibly: 1, notSeen: 1 })} checks={["web_host", "service"]} />);
    expect(screen.getByText("Across your systems: 1 exposed, 1 possibly exposed, 1 not seen.")).toBeInTheDocument();
    expect(screen.getByText("For this threat we check your websites and services.")).toBeInTheDocument();
    const table = await screen.findByRole("table");
    expect(fetchMock).toHaveBeenCalledWith("/api/threats/nemesiis/exposures", { headers: { Authorization: "Bearer tok" } });
    const rows = within(table).getAllByRole("row").slice(1);
    expect(rows.map((r) => within(r).getAllByRole("cell")[0].textContent)).toEqual(["FILESERVERDevice", "iis.example.testWebsite", "quiet.example.testWebsite"]);
    expect(within(rows[1]).getByText("Possibly exposed")).toBeInTheDocument();
    expect(within(rows[1]).getByText(/We can see IIS, but not which version/)).toBeInTheDocument();
    expect(within(rows[1]).getByText(/Confidence: Low/)).toBeInTheDocument();
    expect(within(rows[0]).getByText(/the agent is quiet/)).toBeInTheDocument();
    expect(within(rows[1]).getByText("3 hours ago")).toBeInTheDocument();

    const button = screen.getByRole("button", { name: "Evidence for iis.example.test" });
    expect(button).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(button);
    expect(button).toHaveAttribute("aria-expanded", "true");
    const panel = document.getElementById(button.getAttribute("aria-controls")!)!;
    expect(within(panel).getByText("Website scan")).toBeInTheDocument();
    expect(within(panel).getByText("web-iis")).toBeInTheDocument();
    expect(within(panel).getByText("13 Dec 2026")).toBeInTheDocument();
    await userEvent.click(button);
    expect(button).toHaveAttribute("aria-expanded", "false");
  });

  it("loads more rows with the cursor", async () => {
    respond(200, { exposures: [view("a")], nextCursor: "c/2" });
    render(<AmIAffected token="tok" slug="nemesiis" status={null} checks={["web_host"]} />);
    await screen.findByRole("table");
    respond(200, { exposures: [view("b")], nextCursor: null });
    await userEvent.click(screen.getByRole("button", { name: "Show more" }));
    expect(await screen.findByText("b.example.test")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenLastCalledWith("/api/threats/nemesiis/exposures?cursor=c%2F2", expect.anything());
    expect(screen.queryByRole("button", { name: "Show more" })).not.toBeInTheDocument();
  });

  it("keeps the rows when loading more fails, and says the list isn't complete", async () => {
    respond(200, { exposures: [view("a")], nextCursor: "c2" });
    render(<AmIAffected token="tok" slug="nemesiis" status={null} checks={["web_host"]} />);
    await screen.findByRole("table");
    respond(500, { error: "Something went wrong." });
    await userEvent.click(screen.getByRole("button", { name: "Show more" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("This list isn't complete");
    expect(screen.getByRole("button", { name: "Show more" })).toBeEnabled();
    expect(screen.getByText("a.example.test")).toBeInTheDocument();
    respond(200, { exposures: [view("b")], nextCursor: null });
    await userEvent.click(screen.getByRole("button", { name: "Show more" }));
    expect(await screen.findByText("b.example.test")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("points Basic accounts at the plans", async () => {
    respond(403, { error: "Per-host answers with evidence are on Pro and above.", code: "plan_required" });
    render(<AmIAffected token="tok" slug="nemesiis" status={status({ possibly: 2 })} checks={["web_host"]} />);
    expect(await screen.findByText(/Per-host answers with evidence are on Pro and above/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Compare plans" })).toHaveAttribute("href", "/pricing");
    expect(screen.getByText("Across your systems: 2 possibly exposed.")).toBeInTheDocument();
  });

  it("shows a failure with a retry, never an empty 'all clear'", async () => {
    fetchMock.mockRejectedValueOnce(new Error("offline"));
    render(<AmIAffected token="tok" slug="nemesiis" status={null} checks={["web_host"]} />);
    expect(await screen.findByText(/We couldn't reach the server/)).toBeInTheDocument();
    respond(500, {});
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/Something went wrong/)).toBeInTheDocument();
    respond(200, { exposures: [], nextCursor: null });
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/We have nothing to check yet/)).toBeInTheDocument();
  });

  it("suggests the device agent only when it can be installed", async () => {
    respond(200, { exposures: [], nextCursor: null });
    const { unmount } = render(<AmIAffected token="tok" slug="nemesiis" status={null} checks={["web_host"]} agentAvailable={false} />);
    expect(await screen.findByText("We have nothing to check yet. Add a site or list your office kit.")).toBeInTheDocument();
    unmount();
    respond(200, { exposures: [], nextCursor: null });
    render(<AmIAffected token="tok" slug="nemesiis" status={null} checks={["web_host"]} agentAvailable />);
    expect(await screen.findByText("We have nothing to check yet. Add a site, list your office kit, or install the device agent.")).toBeInTheDocument();
  });

  it("says so when the threat has no automatic checks", async () => {
    respond(200, { exposures: [], nextCursor: null });
    render(<AmIAffected token="tok" slug="iis2bleed" status={null} checks={[]} />);
    expect(screen.getByText(/can't check for this threat automatically yet/)).toBeInTheDocument();
    await screen.findByText("Am I affected?");
    expect(screen.queryByText(/We have nothing to check yet/)).not.toBeInTheDocument();
  });
});
