import { describe, expect, it } from "vitest";
import { decideApproval, editMode, TEMPLATE_STATUS_LABELS, type ApprovalTemplate, type Approver } from "./approval";
import { lessonProblems, normaliseClues, CLUE_SUGGESTIONS } from "./lesson";

const ENG = "e1";
const ENG2 = "e2";
const OWNER = "o1";
const ADMIN = "a1";

const tpl = (over: Partial<ApprovalTemplate> = {}): ApprovalTemplate => ({ owner: OWNER, created_by: ADMIN, status: "draft", checksPassed: true, ...over });
const engineer = (id = ENG, engineerCount = 2): Approver => ({ userId: id, isEngineer: true, isCustomerApprover: false, customerApproverCount: 0, engineerCount });
const customer = (id: string, customerApproverCount = 2): Approver => ({ userId: id, isEngineer: false, isCustomerApprover: true, customerApproverCount, engineerCount: 1 });

describe("decideApproval: customer templates", () => {
  it("needs a second team admin, then our engineer's review", () => {
    const first = decideApproval(tpl(), customer(OWNER));
    expect(first).toEqual({ ok: true, update: { status: "in_review", approved_by: OWNER, sole_approver: false } });
    const review = decideApproval(tpl({ status: "in_review" }), engineer());
    expect(review).toEqual({ ok: true, update: { status: "approved", reviewed_by: ENG } });
  });

  it("refuses the author approving their own unless they're the only person", () => {
    expect(decideApproval(tpl(), customer(ADMIN))).toMatchObject({ ok: false });
    expect(decideApproval(tpl(), customer(ADMIN, 1))).toEqual({ ok: true, update: { status: "in_review", approved_by: ADMIN, sole_approver: true } });
  });

  it("refuses people who can't approve", () => {
    expect(decideApproval(tpl(), { ...customer("m1"), isCustomerApprover: false })).toMatchObject({ ok: false, reason: expect.stringMatching(/owner or a team admin/) });
    expect(decideApproval(tpl({ status: "in_review" }), customer(OWNER))).toMatchObject({ ok: false, reason: expect.stringMatching(/our engineer/) });
  });

  it("lets our engineer be the second person, and that is the review too", () => {
    expect(decideApproval(tpl(), engineer())).toEqual({ ok: true, update: { status: "approved", approved_by: ENG, sole_approver: false, reviewed_by: ENG } });
  });

  it("stops an engineer approving a template they wrote, unless they're our only engineer", () => {
    expect(decideApproval(tpl({ created_by: ENG }), engineer(ENG, 2))).toMatchObject({ ok: false });
    expect(decideApproval(tpl({ created_by: ENG }), engineer(ENG, 1))).toMatchObject({ ok: true, update: { sole_approver: true } });
    expect(decideApproval(tpl({ created_by: ENG, status: "in_review" }), engineer(ENG, 2))).toMatchObject({ ok: false });
  });

  it("refuses while checks fail, or once approved or retired", () => {
    expect(decideApproval(tpl({ checksPassed: false }), engineer())).toMatchObject({ ok: false, reason: expect.stringMatching(/checks/) });
    expect(decideApproval(tpl({ status: "approved" }), engineer())).toMatchObject({ ok: false });
    expect(decideApproval(tpl({ status: "retired" }), engineer())).toMatchObject({ ok: false });
  });
});

describe("decideApproval: library templates", () => {
  it("needs another engineer, or records the sole engineer", () => {
    const lib = tpl({ owner: null, created_by: ENG });
    expect(decideApproval(lib, engineer(ENG2))).toEqual({ ok: true, update: { status: "approved", approved_by: ENG2, sole_approver: false, reviewed_by: ENG2 } });
    expect(decideApproval(lib, engineer(ENG, 2))).toMatchObject({ ok: false });
    expect(decideApproval(lib, engineer(ENG, 1))).toMatchObject({ ok: true, update: { sole_approver: true } });
    expect(decideApproval(lib, customer(OWNER))).toMatchObject({ ok: false });
  });
});

describe("editMode and labels", () => {
  it("edits drafts in place and versions everything else", () => {
    expect(editMode("draft")).toBe("in_place");
    expect(editMode("in_review")).toBe("new_version");
    expect(editMode("approved")).toBe("new_version");
    expect(editMode("retired")).toBe("new_version");
    expect(TEMPLATE_STATUS_LABELS.in_review).toMatch(/review/);
  });
});

describe("lesson", () => {
  it("normalises clues", () => {
    expect(normaliseClues(["  A  clue here  ", "a clue here", "", 3, "Second clue here"])).toEqual(["A clue here", "Second clue here"]);
  });

  it("requires a short, plain lesson", () => {
    expect(lessonProblems([])).toHaveLength(1);
    expect(lessonProblems(["The sender's address is odd."])).toEqual([]);
    expect(lessonProblems(["short"])[0]).toMatch(/too short/);
    expect(lessonProblems(["x".repeat(301)])[0]).toMatch(/longer than/);
    expect(lessonProblems(["Contains <b>html</b> here"])[0]).toMatch(/HTML/);
    expect(lessonProblems(Array.from({ length: 6 }, (_, i) => `Clue number ${i} here`))[0]).toMatch(/5 clues/);
    for (const s of CLUE_SUGGESTIONS) expect(lessonProblems([s])).toEqual([]);
  });
});
