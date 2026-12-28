// Who may see and change what in the asset register (docs/ASSET-REGISTER.md
// §9, §10.2, §10.3), and the feature flag.
//
//   - The flag ASSET_REGISTER_ENABLED=true shows the register page, its nav
//     item and its list/detail API. Off by default. The sync hooks, the
//     reconcile job and the monitored-sites criticality edit run either way,
//     so the data is ready when the owner switches it on.
//   - Plans (§9, the doc's recommended default while OT-84 Q3 is open): the
//     register and single-asset edits on every paid plan; device rows follow
//     the device agent's gate and kit rows Kit Watch's (Pro and above).
//   - Roles (§10.2, OT-84 Q4 decided 2026-12-14): the account owner and team
//     admins change criticality, environment, internet-facing, whose it is
//     and status;
//     developers also set the responsible person, display name and notes;
//     members and auditors only view.
//   - Devices are visible to the account owner only (§10.3, the default while
//     OT-84 Q5 is open), matching /api/agent/devices.
import { turnsAway, type TwoStepTeam } from "../teamTwoStep";
import type { SupabaseClient } from "@supabase/supabase-js";
import { planGate, type PlanTier } from "../planAccess";
import { DEVICE_AGENT_TIER } from "../deviceAgent/access";
import { KIT_WATCH_TIER } from "../kitWatch/tier";
import type { AssetKind } from "./keys";

export const ASSET_REGISTER_TIER: PlanTier = "basic";

export function assetRegisterEnabled(env: Record<string, string | undefined> = process.env): boolean {
  return env.ASSET_REGISTER_ENABLED === "true";
}

export const REGISTER_ROLES = ["owner", "admin", "developer", "member", "auditor"] as const;
export type RegisterRole = (typeof REGISTER_ROLES)[number];

export const EDIT_FIELDS = ["criticality", "environment", "internet_facing", "ownership", "status", "responsible", "display_name", "notes"] as const;
export type AssetEditField = (typeof EDIT_FIELDS)[number];

/** Business decisions: account owner and team admins only. */
const ADMIN_FIELDS: ReadonlySet<AssetEditField> = new Set(["criticality", "environment", "internet_facing", "ownership", "status"]);
/** Day-to-day upkeep: developers as well. */
const UPKEEP_FIELDS: ReadonlySet<AssetEditField> = new Set(["responsible", "display_name", "notes"]);

export function canEditField(role: RegisterRole, field: AssetEditField): boolean {
  if (role === "owner" || role === "admin") return true;
  if (role === "developer") return UPKEEP_FIELDS.has(field);
  return false;
}

/** The fields this role may change: what the detail page offers. */
export function editableFields(role: RegisterRole): AssetEditField[] {
  return EDIT_FIELDS.filter((f) => canEditField(role, f));
}

/** True when the role may change any field at all. */
export const canEditAny = (role: RegisterRole): boolean => editableFields(role).length > 0;

export const isAdminField = (field: AssetEditField): boolean => ADMIN_FIELDS.has(field);

/** Device assets are the account owner's alone (§10.3). */
export function canViewKind(role: RegisterRole, kind: AssetKind): boolean {
  return kind !== "device" || role === "owner";
}

export function asRegisterRole(teamRole: string | null | undefined): RegisterRole {
  return teamRole === "admin" || teamRole === "developer" || teamRole === "auditor" ? teamRole : "member";
}

/**
 * The caller's role on `ownerId`'s account: "owner" for the account itself,
 * their team role for a member of its team, null when they're neither, or
 * "error" when the team tables couldn't be read (never treated as "no").
 */
export async function resolveRegisterRole(supabaseAdmin: SupabaseClient, callerId: string, ownerId: string): Promise<RegisterRole | null | "error"> {
  if (callerId === ownerId) return "owner";
  const { data: team, error: teamError } = await supabaseAdmin.from("teams").select("id, two_step_required_from").eq("owner_id", ownerId).maybeSingle();
  if (teamError) return "error";
  if (!team) return null;
  const { data: membership, error } = await supabaseAdmin
    .from("team_members")
    .select("role")
    .eq("team_id", (team as { id: string }).id)
    .eq("user_id", callerId)
    .maybeSingle();
  if (error) return "error";
  if (!membership) return null;
  try {
    if (await turnsAway(supabaseAdmin, team as TwoStepTeam, callerId)) return null;
  } catch {
    return "error";
  }
  return asRegisterRole((membership as { role: string | null }).role);
}

export function assetRegisterGate(supabaseAdmin: SupabaseClient, ownerId: string): Promise<"ok" | "denied" | "error"> {
  return planGate(supabaseAdmin, ownerId, ASSET_REGISTER_TIER);
}

/**
 * Which kinds this account's plan shows. Device rows follow the device agent's
 * gate and kit rows Kit Watch's; a gate that couldn't be read hides the kind
 * and marks the result incomplete rather than guessing.
 */
export async function visibleKinds(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  role: RegisterRole
): Promise<{ kinds: AssetKind[]; complete: boolean }> {
  const [device, kit] = await Promise.all([
    role === "owner" ? planGate(supabaseAdmin, ownerId, DEVICE_AGENT_TIER) : Promise.resolve("denied" as const),
    planGate(supabaseAdmin, ownerId, KIT_WATCH_TIER),
  ]);
  const kinds: AssetKind[] = ["web_host"];
  if (device === "ok") kinds.push("device");
  if (kit === "ok") kinds.push("kit_item");
  return { kinds, complete: device !== "error" && kit !== "error" };
}
