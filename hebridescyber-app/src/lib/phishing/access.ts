// Who may do what on a customer's phishing awareness pages (design §6.7,
// §6.8). The account is the owner's; a caller can also act on a team they
// belong to:
//   - the owner: everything;
//   - a team admin: templates (write, test to themselves, be the second
//     approver) and results;
//   - the named compliance contact (the escalation address on one of the
//     owner's training rules, and on the owner's team): the assignment list,
//     waivers and exports;
//   - any other team member: results only.
// Training rules are the owner's alone.
import type { SupabaseClient } from "@supabase/supabase-js";
import { listViewableAccounts } from "../teamAccess";
import { normaliseEmail } from "./sender";

export type AwarenessPermissions = {
  manageTemplates: boolean;
  editRules: boolean;
  viewAssignments: boolean;
  waive: boolean;
  viewResults: boolean;
};

/** Pure. */
export function awarenessPermissions(input: { isOwner: boolean; teamRole: string | null; isComplianceContact: boolean }): AwarenessPermissions {
  const owner = input.isOwner;
  const admin = owner || input.teamRole === "admin";
  const contact = owner || input.isComplianceContact;
  return { manageTemplates: admin, editRules: owner, viewAssignments: contact, waive: contact, viewResults: owner || input.teamRole !== null };
}

export type AwarenessAccess = {
  ownerId: string;
  callerId: string;
  callerEmail: string | null;
  isOwner: boolean;
  teamRole: string | null;
  isComplianceContact: boolean;
  can: AwarenessPermissions;
  /** Other accounts the caller may open here, for the account picker. */
  accounts: Array<{ ownerId: string; email: string | null; role: string }>;
};

export type AccessResult = { ok: true; access: AwarenessAccess } | { ok: false; status: 404; error: string };

export async function resolveAwarenessAccess(sb: SupabaseClient, callerId: string, account: string | null | undefined): Promise<AccessResult> {
  const [{ data: me }, accounts] = await Promise.all([sb.from("users").select("email").eq("id", callerId).maybeSingle(), listViewableAccounts(sb, callerId)]);
  const callerEmail = normaliseEmail((me as { email?: string | null } | null)?.email ?? null);
  const ownerId = account && account !== callerId ? account : callerId;
  const isOwner = ownerId === callerId;
  const membership = isOwner ? null : accounts.find((a) => a.ownerId === ownerId);
  if (!isOwner && !membership) return { ok: false, status: 404, error: "That account isn't one you can open." };

  let isComplianceContact = false;
  if (!isOwner && callerEmail) {
    const { data: rules } = await sb.from("training_rules").select("escalate_to_email").eq("owner", ownerId).eq("enabled", true);
    isComplianceContact = ((rules ?? []) as Array<{ escalate_to_email: string | null }>).some((r) => normaliseEmail(r.escalate_to_email) === callerEmail);
  }
  const teamRole = membership?.role ?? null;
  return {
    ok: true,
    access: { ownerId, callerId, callerEmail, isOwner, teamRole, isComplianceContact, can: awarenessPermissions({ isOwner, teamRole, isComplianceContact }), accounts },
  };
}
