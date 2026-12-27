import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import ThreatBrowser, { type AdvisoryItem } from "./ThreatBrowser";
import { NO_VULN_FILTER, type ListItem } from "@/lib/threatWatch/vulnFilter";

vi.mock("./SavedSearches", () => ({ default: () => null }));

const item = (n: number, over: Partial<ListItem> = {}): ListItem => ({
  key: `CVE-2026-${n}`, href: `/threats/cve-2026-${n}`, cves: [`CVE-2026-${n}`], vendor: "Mitel", product: "Mitel MiCollab", name: "Mitel MiCollab SQL Injection Vulnerability", kind: "sql-injection", date: "2026-12-18", exploited: true, ransomware: false, critical: false, score: null, cwes: [], epss: null, sources: ["cisa"], ...over,
});
const EXCHANGE = item(10009, { vendor: "Microsoft", product: "Microsoft Exchange Server", name: "Exchange Remote Code Execution", kind: "code-execution", exploited: false, critical: true, score: 9.8, sources: ["msrc"], date: "2026-12-08" });
const OURS: AdvisoryItem = { ...item(1), key: "nemesiis", href: "/threats/nemesiis", vendor: null, product: "NemesIIS", name: "NemesIIS", kind: "code-execution", sources: ["ours"], severity: "critical", summary: "A flaw in .NET.", retired: false };
const show = (items: ListItem[] | null = [item(10001), item(10002), EXCHANGE], initial = NO_VULN_FILTER) => render(<ThreatBrowser items={items} advisories={[OURS]} initial={initial} today="2026-12-23" />);
const links = () => screen.queryAllByRole("link").map((a) => a.getAttribute("href")).filter((h) => !h?.startsWith("/threats/list."));
const search = (q: string) => fireEvent.change(screen.getByRole("searchbox"), { target: { value: q } });

afterEach(() => {
  vi.useRealTimers();
  window.history.replaceState(null, "", "/");
});

describe("ThreatBrowser", () => {
  it("lists automatic entries by day and product, then our advisories", () => {
    const { container } = show();
    expect(links()).toEqual(["/threats/cve-2026-10001", "/threats/cve-2026-10002", "/threats/cve-2026-10009", "/threats/nemesiis"]);
    expect(screen.getAllByRole("heading").map((h) => h.textContent)).toEqual(["Latest vulnerabilities", "18 Dec 2026", "8 Dec 2026", "Our advisories"]);
    expect(container.textContent).toContain("Severity 9.8");
    expect(screen.getByRole("status")).toHaveTextContent("4 results");
  });

  it("filters everything as you type, says when a match is only close, and clears", () => {
    show();
    search("exchagne");
    expect(links()).toEqual(["/threats/cve-2026-10009"]);
    expect(screen.getByRole("status")).toHaveTextContent('1 result. Nothing matches "exchagne" exactly, so these are close matches');
    expect(screen.queryByRole("heading", { name: "Our advisories" })).toBeNull();
    search("nothing like this");
    expect(screen.getByText(/Nothing matches\. Try fewer filters/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(links()).toHaveLength(4);
  });

  it("offers only what's in the list, and combines filters", () => {
    show();
    const vendor = screen.getByLabelText("Vendor");
    expect([...vendor.querySelectorAll("option")].map((o) => o.textContent)).toEqual(["Any vendor", "Microsoft", "Mitel"]);
    fireEvent.change(screen.getByLabelText("Source"), { target: { value: "cisa" } });
    expect(links()).toEqual(["/threats/cve-2026-10001", "/threats/cve-2026-10002"]);
    fireEvent.change(screen.getByLabelText("Status"), { target: { value: "critical" } });
    expect(links()).toEqual([]);
  });

  it("keeps the filters in the address, and starts from them", () => {
    vi.useFakeTimers();
    show(undefined, { ...NO_VULN_FILTER, kind: "code-execution" });
    expect(links()).toEqual(["/threats/cve-2026-10009", "/threats/nemesiis"]);
    act(() => void vi.advanceTimersByTime(1000));
    expect(window.location.search).toBe("");
    search("exchange");
    act(() => void vi.advanceTimersByTime(1000));
    expect(window.location.search).toBe("?q=exchange&kind=code-execution");
  });

  it("sorts by product with dates on each entry", () => {
    const { container } = show();
    fireEvent.change(screen.getByLabelText("Order"), { target: { value: "name" } });
    expect(links()[0]).toBe("/threats/cve-2026-10009");
    expect(container.textContent).toContain("Code execution, 8 Dec 2026");
  });

  it("says what it can about a flaw that fits no type", () => {
    const { container } = show([item(10003, { kind: "other", name: "Mitel MiCollab Improper Input Validation Vulnerability" }), item(10004, { kind: "other", name: "Mitel MiCollab vulnerability" })]);
    expect(container.textContent).toContain("CVE-2026-10003Improper Input Validation");
    expect(container.textContent).toContain("CVE-2026-10004Type not given");
  });

  it("shows a long list a part at a time", () => {
    show(Array.from({ length: 70 }, (_, i) => item(20000 + i)));
    expect(links()).toHaveLength(61);
    fireEvent.click(screen.getByRole("button", { name: "Show more (10 left)" }));
    expect(links()).toHaveLength(71);
  });

  it("has only our advisories while the automatic list is off", () => {
    show(null);
    expect(screen.queryByRole("heading", { name: "Latest vulnerabilities" })).toBeNull();
    expect(links()).toEqual(["/threats/nemesiis"]);
  });

  it("downloads the list as it is filtered, and offers nothing when there is nothing", () => {
    const { unmount } = render(<ThreatBrowser items={[item(1)]} advisories={[]} initial={{ ...NO_VULN_FILTER, vendor: "Mitel" }} today="2026-12-20" />);
    expect(screen.getByRole("link", { name: "CSV" })).toHaveAttribute("href", "/threats/list.csv?vendor=Mitel");
    expect(screen.getByRole("link", { name: "JSON" })).toHaveAttribute("href", "/threats/list.json?vendor=Mitel");
    unmount();
    render(<ThreatBrowser items={[]} advisories={[]} initial={NO_VULN_FILTER} today="2026-12-20" />);
    expect(screen.queryByRole("link", { name: "CSV" })).toBeNull();
  });
});
