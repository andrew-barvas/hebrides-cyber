import { beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import ThreatsTab from "./ThreatsTab";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", () => ({ apiFetch }));

const base = { status: "draft", severity: "critical", current_version: 0, published_at: null, retired_at: null, updated_at: "2026-12-16T00:00:00Z", created_at: "2026-12-16T00:00:00Z", kevDateAdded: null };
const threats = [
  { ...base, id: "t1", slug: "adv-iis", name: "IIS flaw", origin: "advisory_auto", cves: ["CVE-2026-105519"], sources: ["Microsoft"], score: 8.1, exploited: true },
  { ...base, id: "t2", slug: "adv-weblogic", name: "WebLogic flaw", origin: "advisory_auto", cves: ["CVE-2026-91569"], sources: ["Oracle"], score: 10, exploited: false },
];
const fact = {
  cve_id: "CVE-2026-105519",
  feed: "msrc",
  advisory_url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519",
  advisory_title: "Microsoft Security Update Guide: CVE-2026-105519",
  product: "Microsoft Internet Information Services",
  signal: "exploited",
  score: 8.1,
  vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N",
  exploited: true,
  publicly_disclosed: true,
  exploitability: "detected",
  cwes: ["CWE-41"],
  affected: ["Windows Server 2016"],
  affected_total: 31,
  fixes: [{ kb: "5143581", build: "10.0.14393.9784", restart: "yes", products: ["Windows Server 2016"] }],
  disclosed_at: "2026-12-10",
  revised_at: "2026-12-14T08:00:00Z",
  retrieved_at: "2026-12-16T22:00:00Z",
};
const draft = { slug: "adv-iis", name: "IIS flaw", severity: "critical", summary: "", affectedText: "", fixText: "", mitigationText: null, blogSlug: null, disclosedAt: null, cves: ["CVE-2026-105519"], rules: [], safeChecks: [], guidance: [], sources: [] };
const detail = {
  threat: { ...base, id: "t1" },
  draft,
  cves: [{ cve_id: "CVE-2026-105519", kev_date_added: null, epss: null, public_exploit_seen_at: null, intel_refreshed_at: null }],
  versions: [],
  problems: [],
  safeCheckAllowlist: [],
  facts: [fact],
  factsNote: null as string | null,
};
let factsNote: string | null;

beforeEach(() => {
  factsNote = null;
  apiFetch.mockReset();
  apiFetch.mockImplementation(async (url: string) =>
    url === "/api/admin/threats" ? { enabled: true, switches: [], switchesReadable: true, threats, factsNote, engine: null } : { ...detail, facts: factsNote ? [] : detail.facts, factsNote }
  );
});

describe("ThreatsTab", () => {
  it("shows when each source was last read, and a failed try before it is late", async () => {
    const line = (key: string, stale: boolean, lastError: string | null) => ({ key, stale, lastError, message: `${key} ran.` });
    apiFetch.mockImplementation(async () => ({ enabled: true, switches: [], switchesReadable: true, threats, factsNote: null, engine: line("engine", false, null), sources: [line("exploited", false, "timed out"), line("vendors", true, "HTTP 503")] }));
    render(<ThreatsTab token="t" />);
    expect(await screen.findByText("exploited ran. The last try failed: timed out")).not.toHaveAttribute("role");
    expect(screen.getByRole("alert")).toHaveTextContent("vendors ran. The last try failed: HTTP 503");
  });

  it("shows each threat's sources, score and whether it is exploited", async () => {
    render(<ThreatsTab token="t" />);
    const iis = (await screen.findByText("IIS flaw")).closest("button")!;
    for (const text of ["Exploited", "CVSS 8.1", "Microsoft"]) expect(within(iis).getByText(text)).toBeInTheDocument();
    expect(within(screen.getByText("WebLogic flaw").closest("button")!).queryByText("Exploited")).toBeNull();
  });

  it("filters and sorts the list", async () => {
    render(<ThreatsTab token="t" />);
    await screen.findByText("IIS flaw");
    const names = () => screen.queryAllByText(/ flaw$/).map((n) => n.textContent);
    fireEvent.click(screen.getByLabelText("Exploited only"));
    expect(names()).toEqual(["IIS flaw"]);
    expect(screen.getByText("Showing 1 of 2")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Exploited only"));
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "Oracle" } });
    expect(names()).toEqual(["WebLogic flaw"]);
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "" } });
    fireEvent.change(screen.getByLabelText("Sort"), { target: { value: "score" } });
    expect(names()).toEqual(["WebLogic flaw", "IIS flaw"]);
    fireEvent.change(screen.getByLabelText("Name or CVE"), { target: { value: "105519" } });
    expect(names()).toEqual(["IIS flaw"]);
  });

  it("shows how long each draft has waited, and how many are late", async () => {
    render(<ThreatsTab token="t" />);
    const iis = (await screen.findByText("IIS flaw")).closest("button")!;
    expect(within(iis).getByText(/days late$/)).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Drafts \(2\), 2 late/ })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Sort"), { target: { value: "due" } });
    expect(screen.queryAllByText(/ flaw$/).map((n) => n.textContent)).toEqual(["IIS flaw", "WebLogic flaw"]);
  });

  it("shows what the advisory says in the editor, without filling the draft from it", async () => {
    render(<ThreatsTab token="t" />);
    fireEvent.click(await screen.findByText("IIS flaw"));
    const panel = await screen.findByRole("region", { name: "What the advisories say" });
    for (const text of ["Reported as being exploited", "10.0.14393.9784", "Restart needed", "CWE-41", "And 30 more in the advisory."]) expect(within(panel).getByText(text)).toBeInTheDocument();
    expect(within(panel).getByText(/^KB5143581$/)).toBeInTheDocument();
    expect(within(panel).getByText(/over the network · no sign-in needed · no user action needed/)).toBeInTheDocument();
    expect(within(panel).getByRole("link", { name: /Microsoft Security Update Guide/ })).toHaveAttribute("href", fact.advisory_url);
    expect(screen.getByLabelText("The fix")).toHaveValue("");
  });

  it("says when the details couldn't be read", async () => {
    factsNote = "The advisory details couldn't be read: down";
    render(<ThreatsTab token="t" />);
    expect(await screen.findByText(factsNote)).toBeInTheDocument();
    fireEvent.click(screen.getByText("IIS flaw"));
    expect(await screen.findByRole("alert")).toHaveTextContent("couldn't be read");
    expect(screen.queryByText(/No details stored/)).toBeNull();
  });

  describe("public advisory pages", () => {
    const open = async () => {
      render(<ThreatsTab token="t" />);
      fireEvent.click(await screen.findByText("IIS flaw"));
      return screen.findByText(/Publishing makes this public/);
    };

    it("warns in the editor that publishing makes the text public", async () => {
      expect(await open()).toHaveTextContent("Publishing makes this public at www.hebridescyber.co.uk/threats/adv-iis. Write it for anyone to read.");
    });

    it("asks to confirm, naming the public URL, and sends nothing when cancelled", async () => {
      const confirm = vi.spyOn(window, "confirm").mockReturnValue(false);
      await open();
      fireEvent.click(screen.getByRole("button", { name: "Publish saved draft" }));
      expect(confirm).toHaveBeenCalledWith(expect.stringContaining("https://www.hebridescyber.co.uk/threats/adv-iis"));
      expect(apiFetch.mock.calls.some(([url]) => String(url).endsWith("/publish"))).toBe(false);
      confirm.mockReturnValue(true);
      fireEvent.click(screen.getByRole("button", { name: "Publish saved draft" }));
      await vi.waitFor(() => expect(apiFetch.mock.calls.some(([url]) => String(url).endsWith("/publish"))).toBe(true));
      confirm.mockRestore();
    });

    it("links a published threat's public page, and never a draft's", async () => {
      await open();
      expect(screen.queryByRole("link", { name: "View public page" })).toBeNull();
      expect(screen.getByLabelText("Slug")).not.toHaveAttribute("readonly");
      cleanup();
      apiFetch.mockImplementation(async (url: string) =>
        url === "/api/admin/threats"
          ? { enabled: true, switches: [], switchesReadable: true, threats: [{ ...threats[0], status: "published" }], factsNote: null, engine: null }
          : String(url).endsWith("/publish")
            ? { version: 2 }
            : { ...detail, threat: { ...detail.threat, status: "published", slug: "adv-iis", current_version: 1 } }
      );
      await open();
      const link = screen.getByRole("link", { name: "View public page" });
      expect(link).toHaveAttribute("href", "/threats/adv-iis");
      expect(link).toHaveAttribute("target", "_blank");
      expect(screen.getByLabelText("Slug")).toHaveAttribute("readonly");
    });
  });
});
