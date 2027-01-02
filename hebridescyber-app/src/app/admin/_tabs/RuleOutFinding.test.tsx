import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import type { RuleOutShown } from "@/lib/ruleOut";
import RuleOutFinding from "./RuleOutFinding";

const act = vi.fn();
beforeEach(() => act.mockReset().mockResolvedValue(true));
const answer = (over: Partial<RuleOutShown> = {}): RuleOutShown => ({ stage: "suggested", reason: "duplicate", note: "Same as the login one.", at: "2026-12-03T09:00:00Z", mine: false, suggestedBy: "tess@example.test", by: null, agreedBy: null, ...over });
const show = (over: Partial<Parameters<typeof RuleOutFinding>[0]> = {}) => render(<RuleOutFinding findingId="f1" seen="S1" answer={null} twoPeople={false} tester={false} disabled={false} unsaved={false} act={act} {...over} />);
const open = () => fireEvent.click(screen.getByText(/^(Rule out|Suggest ruling it out|Decide)/, { selector: "summary" }));
const fill = () => {
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "false_alarm" } });
  fireEvent.change(screen.getByLabelText(/How it was checked/), { target: { value: " Read the banner " } });
};

describe("ruling out a finding", () => {
  it("needs a reason and how it was checked, and says the customer won't see the note", () => {
    show();
    open();
    expect(screen.getByRole("button", { name: "Rule out" })).toBeDisabled();
    expect(screen.getByText(/customer is told how many were ruled out and why, but not which/)).toBeInTheDocument();
    fill();
    fireEvent.click(screen.getByRole("button", { name: "Rule out" }));
    expect(act).toHaveBeenCalledWith("rule_out_finding", { findingId: "f1", reason: "false_alarm", note: "Read the banner", seen: "S1" }, expect.anything());
  });

  it("waits for unsaved changes to be saved first", () => {
    show({ unsaved: true });
    open();
    fill();
    expect(screen.getByRole("button", { name: "Rule out" })).toBeDisabled();
    expect(screen.getByText("Save your changes first.")).toBeInTheDocument();
  });

  it("lets a tester suggest it, and says so once they have", () => {
    const { unmount } = show({ tester: true });
    open();
    fill();
    expect(screen.getByRole("button", { name: "Suggest ruling it out" })).toBeEnabled();
    unmount();
    show({ tester: true, answer: answer({ suggestedBy: null }) });
    expect(screen.getByText(/Suggested ruling out/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Turn it down" })).toBeNull();
  });

  it("starts an admin from the tester's suggestion, which they can turn down", () => {
    show({ answer: answer() });
    expect(screen.getByText(/tess@example.test/)).toBeInTheDocument();
    open();
    expect(screen.getByLabelText("Reason")).toHaveValue("duplicate");
    expect(screen.getByLabelText(/How it was checked/)).toHaveValue("Same as the login one.");
    fireEvent.click(screen.getByRole("button", { name: "Turn it down" }));
    expect(act).toHaveBeenCalledWith("reopen_finding", { findingId: "f1" }, expect.anything());
  });

  it("asks a different admin to agree, never the one who decided", () => {
    const { unmount } = show({ twoPeople: true, answer: answer({ stage: "waiting", by: "one@example.test", mine: true }) });
    expect(screen.getByText(/waiting for a second admin/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Agree and rule out" })).toBeNull();
    unmount();
    show({ twoPeople: true, answer: answer({ stage: "waiting", by: "one@example.test" }) });
    fireEvent.click(screen.getByRole("button", { name: "Agree and rule out" }));
    expect(act).toHaveBeenCalledWith("agree_rule_out", { findingId: "f1", seen: "S1" }, expect.anything());
  });

  it("says who ruled it out, whether anyone else agreed, and can reopen it", () => {
    const { unmount } = show({ answer: answer({ stage: "done", by: "one@example.test" }) });
    expect(screen.getByText(/Already covered by another finding/)).toBeInTheDocument();
    expect(screen.getByText(/one@example.test decided this alone/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reopen it" }));
    expect(act).toHaveBeenCalledWith("reopen_finding", { findingId: "f1" }, expect.anything());
    unmount();
    show({ answer: answer({ stage: "done", by: "one@example.test", agreedBy: "two@example.test" }) });
    expect(screen.getByText(/two@example.test agreed/)).toBeInTheDocument();
  });

  it("says beforehand when a second admin will be needed", () => {
    show({ twoPeople: true });
    open();
    expect(screen.getByText(/A second admin has to agree/)).toBeInTheDocument();
  });
});
