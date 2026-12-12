// Two-person approval for simulation templates (design §6.7, ⚑ D10). Pure.
//
//   Library template (ours, owner null): approved by one of our engineers
//   other than its author. If there is only one engineer, they may approve
//   their own, and that is recorded (sole_approver).
//
//   Customer template: a team admin other than its author approves it (on a
//   single-user account, the one person may, recorded as sole_approver). In
//   phase 1 our engineer must then review it too (ENGINEER_REVIEW_REQUIRED),
//   so the customer's approval moves it to in_review, and our engineer's
//   review approves it. When our engineer is the second person, their
//   approval is also the review.
import { ENGINEER_REVIEW_REQUIRED } from "./config";

export type TemplateStatus = "draft" | "in_review" | "approved" | "retired";

export type ApprovalTemplate = {
  owner: string | null;
  created_by: string | null;
  status: TemplateStatus;
  /** Whether templateChecks.ts found nothing blocking. */
  checksPassed: boolean;
};

export type Approver = {
  userId: string;
  /** One of our engineers (users.is_admin). */
  isEngineer: boolean;
  /** The template owner's account owner or one of its team admins. */
  isCustomerApprover: boolean;
  /** How many people could approve on this side: the customer's owner and team admins, or our engineers. */
  customerApproverCount: number;
  engineerCount: number;
};

export type ApprovalUpdate = {
  status: TemplateStatus;
  approved_by?: string;
  sole_approver?: boolean;
  reviewed_by?: string;
};

export type ApprovalDecision = { ok: true; update: ApprovalUpdate } | { ok: false; reason: string };

const refuse = (reason: string): ApprovalDecision => ({ ok: false, reason });

export function decideApproval(t: ApprovalTemplate, a: Approver): ApprovalDecision {
  if (t.status === "approved") return refuse("This template is already approved.");
  if (t.status === "retired") return refuse("This template is retired. Make a new version to use it again.");
  if (!t.checksPassed) return refuse("The template's checks haven't passed. Fix what they list, then ask for approval again.");
  const isAuthor = t.created_by !== null && t.created_by === a.userId;

  // Our library.
  if (t.owner === null) {
    if (!a.isEngineer) return refuse("Only our engineers can approve library templates.");
    if (isAuthor && a.engineerCount > 1) return refuse("Another engineer needs to approve this, as you wrote it.");
    return { ok: true, update: { status: "approved", approved_by: a.userId, sole_approver: isAuthor, reviewed_by: a.userId } };
  }

  // A customer's template, waiting for our engineer.
  if (t.status === "in_review") {
    if (!a.isEngineer) return refuse("This template is waiting for our engineer's review.");
    if (isAuthor && a.engineerCount > 1) return refuse("Another engineer needs to review this, as you wrote it.");
    return { ok: true, update: { status: "approved", reviewed_by: a.userId } };
  }

  // A customer's draft: the second person.
  if (a.isEngineer && !a.isCustomerApprover) {
    if (isAuthor && a.engineerCount > 1) return refuse("Another engineer, or the customer, needs to approve this, as you wrote it.");
    return { ok: true, update: { status: "approved", approved_by: a.userId, sole_approver: isAuthor, reviewed_by: a.userId } };
  }
  if (!a.isCustomerApprover) return refuse("Only the account owner or a team admin can approve templates.");
  if (isAuthor && a.customerApproverCount > 1) return refuse("Another team admin needs to approve this, as you wrote it.");
  const update: ApprovalUpdate = { status: ENGINEER_REVIEW_REQUIRED ? "in_review" : "approved", approved_by: a.userId, sole_approver: isAuthor };
  return { ok: true, update };
}

/**
 * What saving an edit does: a draft is changed in place (and any approval is
 * cleared); anything already in review, approved or retired gets a new draft
 * version, so a campaign that sent the old version keeps its exact text.
 */
export function editMode(status: TemplateStatus): "in_place" | "new_version" {
  return status === "draft" ? "in_place" : "new_version";
}

export const TEMPLATE_STATUS_LABELS: Record<TemplateStatus, string> = {
  draft: "Draft",
  in_review: "Waiting for our review",
  approved: "Approved",
  retired: "Retired",
};
