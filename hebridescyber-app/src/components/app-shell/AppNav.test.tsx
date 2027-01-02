import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, within } from "@testing-library/react";

const state = vi.hoisted(() => ({ pathname: "/dashboard" }));
vi.mock("next/navigation", () => ({ usePathname: () => state.pathname }));

import { activeNavHref, AppMobileNav, AppSidebar, navItems } from "./AppNav";

beforeEach(() => {
  state.pathname = "/dashboard";
});

describe("activeNavHref", () => {
  it.each([
    ["/dashboard", "/dashboard"],
    ["/dashboard/scans", "/dashboard/scans"],
    ["/dashboard/scans/abc-123", "/dashboard/scans"],
    ["/dashboard/scans/abc-123/diff", "/dashboard/scans"],
    // Longest match wins — history is its own nav item, not "Scans".
    ["/dashboard/scans/history", "/dashboard/scans/history"],
    ["/dashboard/findings", "/dashboard/findings"],
    ["/dashboard/assets", "/dashboard/assets"],
    ["/dashboard/integrations", "/dashboard/integrations"],
    ["/dashboard/questionnaires/abc-123", "/dashboard/questionnaires"],
    ["/account", "/account"],
    ["/account/security", "/account"],
  ])("%s → %s", (pathname, expected) => {
    expect(activeNavHref(pathname)).toBe(expected);
  });

  it("does not treat a shared prefix as a segment match", () => {
    expect(activeNavHref("/dashboardx")).toBeNull();
    expect(activeNavHref("/accounting")).toBeNull();
  });
});

describe("AppSidebar", () => {
  it("marks exactly the current section with aria-current=page", () => {
    state.pathname = "/dashboard/scans/history";
    render(<AppSidebar summary={{ plan: "pro", billingPlan: "pro", planStatus: "active" }} />);
    const nav = screen.getByRole("navigation", { name: "Dashboard" });
    const current = within(nav).getAllByRole("link").filter((a) => a.getAttribute("aria-current") === "page");
    expect(current).toHaveLength(1);
    expect(current[0]).toHaveTextContent("Trends");
  });

  it("offers an upgrade path on the free tier", () => {
    render(<AppSidebar summary={{ plan: "none", billingPlan: "none", planStatus: null }} />);
    expect(screen.getByText("Free")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Upgrade →" })).toHaveAttribute("href", "/pricing");
  });

  it("links a paid plan to billing management", () => {
    render(<AppSidebar summary={{ plan: "agency", billingPlan: "agency", planStatus: "active" }} />);
    expect(screen.getByText("Agency")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Manage →" })).toHaveAttribute("href", "/account");
  });

  it("flags a failed payment instead of a plan name", () => {
    render(<AppSidebar summary={{ plan: "none", billingPlan: "pro", planStatus: "past_due" }} />);
    expect(screen.getByText("Payment failed")).toBeInTheDocument();
    expect(screen.getByText(/Pro features are paused/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Update billing →" })).toHaveAttribute("href", "/account");
  });

  it("puts the primary 'New scan' action first", () => {
    render(<AppSidebar summary={null} />);
    expect(screen.getByRole("link", { name: "New scan" })).toHaveAttribute("href", "/dashboard/scans#run-a-scan");
  });
});

describe("clients", () => {
  it("stays in the menu when an Agency payment has lapsed, so they can still be seen and deleted", () => {
    render(<AppSidebar summary={{ plan: "none", billingPlan: "agency", planStatus: "past_due" }} />);
    expect(screen.getByRole("link", { name: "Clients" })).toBeInTheDocument();
  });
  it("is in the menu for someone on an agency's team, whatever their own plan", () => {
    render(<AppSidebar summary={{ plan: "none", billingPlan: "none", planStatus: null }} teamClients />);
    expect(screen.getByRole("link", { name: "Clients" })).toHaveAttribute("href", "/dashboard/clients");
  });
  const plan = (p: "agency" | "pro") => render(<AppSidebar summary={{ plan: p, billingPlan: p, planStatus: "active" }} />);
  it("is in the menu on the Agency plan only", () => {
    plan("pro").unmount();
    expect(screen.queryByRole("link", { name: "Clients" })).toBeNull();
    plan("agency");
    expect(screen.getByRole("link", { name: "Clients" })).toHaveAttribute("href", "/dashboard/clients");
  });
});

describe("testing engagements", () => {
  it("is near the top for someone who has one, and absent otherwise", () => {
    expect(navItems().map((i) => i.label)).not.toContain("Testing engagements");
    expect(navItems({ testing: true }).map((i) => i.label).slice(0, 5)).toEqual(["Overview", "Notices", "Work list", "Testing engagements", "Scans"]);
    expect(activeNavHref("/dashboard/engagements/e1", navItems({ testing: true }))).toBe("/dashboard/engagements");
  });
});

describe("AppSidebar groups", () => {
  const listed = (name: string) => within(screen.getByRole("list", { name })).getAllByRole("link").map((a) => a.textContent);

  it("puts each page under its product", () => {
    render(<AppSidebar threatWatch summary={{ plan: "lookout_assured", billingPlan: "lookout_assured", planStatus: "active" }} />);
    expect(listed("Scanner")).toEqual(["Scans", "Trends", "Findings", "Assets", "SLAs"]);
    expect(listed("Threat Watch")).toEqual(["Threats"]);
    expect(listed("Lookout")).toEqual(["Reports"]);
    expect(listed("Settings")).toEqual(["Alerts", "Integrations", "Account", "Help"]);
  });

  it("shows Lookout reports only on a Lookout plan", () => {
    render(<AppSidebar threatWatch summary={{ plan: "agency", billingPlan: "agency", planStatus: "active" }} />);
    expect(screen.queryByRole("link", { name: "Reports" })).not.toBeInTheDocument();
  });
});

describe("AppMobileNav", () => {
  it("says how many notices are unread, in both menus, and nothing when none are", () => {
    const both = (unread: number) => (
      <>
        <AppMobileNav unread={unread} />
        <AppSidebar unread={unread} summary={{ plan: "pro", billingPlan: "pro", planStatus: "active" }} />
      </>
    );
    const { rerender } = render(both(4));
    expect(screen.getAllByRole("link", { name: "Notices 4 unread" })).toHaveLength(2);
    rerender(both(120));
    expect(screen.getAllByRole("link", { name: "Notices 99+ unread" })).toHaveLength(2);
    rerender(both(0));
    expect(screen.getAllByRole("link", { name: "Notices" })).toHaveLength(2);
  });

  it("renders every section with the current one marked", () => {
    state.pathname = "/dashboard/integrations";
    render(<AppMobileNav />);
    const links = screen.getAllByRole("link");
    expect(links.map((l) => l.textContent)).toEqual(["Overview", "Notices", "Work list", "Scans", "Trends", "Findings", "Assets", "SLAs", "Cyber Essentials", "Questionnaires", "Suppliers", "Alerts", "Integrations", "Account", "Help"]);
    expect(screen.getByRole("link", { name: "Integrations" })).toHaveAttribute("aria-current", "page");
  });

  it("scrolls its own row to centre the current page, and stays put when no item matches", () => {
    const rect = vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (this: Element) {
      return (this.tagName === "NAV" ? { left: 0, width: 360 } : { left: 700, width: 100 }) as DOMRect;
    });
    try {
      state.pathname = "/dashboard/integrations";
      const { unmount } = render(<AppMobileNav />);
      expect(screen.getByRole("navigation").scrollLeft).toBe(570);
      unmount();
      state.pathname = "/elsewhere";
      render(<AppMobileNav />);
      expect(screen.getByRole("navigation").scrollLeft).toBe(0);
    } finally {
      rect.mockRestore();
    }
  });
});

describe("AppMobileNav when a link arrives late", () => {
  it("centres the current page again, since the new link pushes it along", () => {
    let left = 700;
    const rect = vi.spyOn(Element.prototype, "getBoundingClientRect").mockImplementation(function (this: Element) {
      return (this.tagName === "NAV" ? { left: 0, width: 360 } : { left, width: 100 }) as DOMRect;
    });
    try {
      state.pathname = "/dashboard/integrations";
      const { rerender } = render(<AppMobileNav />);
      const row = screen.getByRole("navigation");
      expect(row.scrollLeft).toBe(570);
      left = 330;
      rerender(<AppMobileNav testing />);
      expect(row.scrollLeft).toBe(770);
    } finally {
      rect.mockRestore();
    }
  });
});

describe("navItems (Threat Watch)", () => {
  it("adds Threats after the Scanner pages only while the flag is on", () => {
    expect(navItems().some((i) => i.href === "/dashboard/threats")).toBe(false);
    const labels = navItems({ threatWatch: true }).map((i) => i.label);
    expect(labels.slice(labels.indexOf("SLAs"), labels.indexOf("SLAs") + 3)).toEqual(["SLAs", "Threats", "Cyber Essentials"]);
    expect(activeNavHref("/dashboard/threats/nemesiis", navItems({ threatWatch: true }))).toBe("/dashboard/threats");
  });

  it("shows the Threats link in the sidebar when enabled", () => {
    state.pathname = "/dashboard/threats";
    render(<AppSidebar threatWatch summary={{ plan: "basic", billingPlan: "basic", planStatus: "active" }} />);
    expect(screen.getByRole("link", { name: "Threats" })).toHaveAttribute("aria-current", "page");
  });
});
