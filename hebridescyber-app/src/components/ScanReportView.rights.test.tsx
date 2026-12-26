// A finding's buttons for someone reading a team's scan (src/lib/accountRights.ts).
import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { rightsFor } from "@/lib/accountRights";
import { FindingCard, TriagedFindings } from "./ScanReportView";

const finding = { checkId: "tls.expiry", severity: "high" as const, title: "Certificate expires soon", detail: "In 5 days.", remediation: "Renew it." };
const show = (role: string) => render(<FindingCard finding={finding} scanId="s1" token="tok" hasTicketIntegration onTriaged={vi.fn()} can={rightsFor(role)} />);
const buttons = () => screen.queryAllByRole("button", { hidden: true }).map((b) => b.textContent ?? "");

describe("a finding's buttons", () => {
  it("are all there for the account's owner", () => {
    show("owner");
    expect(buttons().join("|")).toMatch(/AI-tailored fix/);
    expect(buttons().join("|")).toMatch(/ticket/i);
    expect(buttons().length).toBeGreaterThanOrEqual(4);
  });

  it("leave out the owner's own for a team developer", () => {
    show("developer");
    expect(buttons().join("|")).not.toMatch(/AI-tailored fix/);
    expect(buttons().join("|")).toMatch(/ticket/i);
  });

  it.each(["auditor", "member"])("aren't shown to a team %s, who can still read the fix", (role) => {
    show(role);
    expect(buttons()).toEqual([]);
    expect(screen.getByText("Renew it.")).toBeInTheDocument();
    expect(screen.queryByText(/deep check/)).toBeNull();
  });

  it("has no Undo on a triaged finding for someone who can't triage", () => {
    const triaged = [{ ...finding, triage: { state: "accepted_risk", reason: "Agreed with the board" } }] as unknown as Parameters<typeof TriagedFindings>[0]["findings"];
    const { rerender } = render(<TriagedFindings findings={triaged} scanId="s1" token="tok" onTriaged={vi.fn()} can={rightsFor("admin")} />);
    expect(buttons()).toHaveLength(1);
    rerender(<TriagedFindings findings={triaged} scanId="s1" token="tok" onTriaged={vi.fn()} can={rightsFor("member")} />);
    expect(buttons()).toEqual([]);
  });
});
