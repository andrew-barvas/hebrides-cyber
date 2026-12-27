// A person's edit to one asset (docs/ASSET-REGISTER.md §4, §10.2, §11). Pure:
// validates the body, checks each changed field against the caller's role,
// and returns the row patch, the customer-visible history and the audit
// events. The route does the I/O. One function for the register's detail
// page and the monitored-sites card, so both edit criticality the same way.
import { z } from "zod";
import { CRITICALITIES, ENVIRONMENTS, type Criticality, type Environment } from "../targetCriticality";
import { canEditField, type AssetEditField, type RegisterRole } from "./access";
import type { AssetKind } from "./keys";
import { OWNERSHIP_MARKS, type OwnershipMark } from "./ownershipState";
import { computeStatus, type AssetStatus, type ExistingSource, type StatusReason } from "./sync";

const optionalText = (max: number) =>
  z
    .union([z.string(), z.null()])
    .optional()
    .transform((v) => (v === undefined ? undefined : v === null ? null : v.trim() === "" ? null : v.trim()))
    .refine((v) => v === undefined || v === null || Array.from(v).length <= max, { message: `At most ${max} characters.` });

export const assetEditSchema = z
  .object({
    criticality: z.enum(CRITICALITIES).optional(),
    environment: z.enum(ENVIRONMENTS).nullable().optional(),
    internet_facing_manual: z.boolean().nullable().optional(),
    internet_facing_note: optionalText(200),
    // Never "confirmed": only a current ownership proof makes a site that.
    ownership_mark: z.enum(OWNERSHIP_MARKS).optional(),
    status: z.enum(["retired", "active"]).optional(),
    responsible_user: z.string().uuid().nullable().optional(),
    responsible_name: optionalText(80),
    display_name: optionalText(80),
    notes: optionalText(1000),
  })
  .strip();

// Partial: the transform on the optional text fields makes zod mark them required in the output type.
export type AssetEdit = Partial<z.output<typeof assetEditSchema>>;

/** The asset as the edit sees it. */
export type EditableAsset = {
  id: string;
  kind: AssetKind;
  criticality: Criticality;
  environment: Environment | null;
  internet_facing_manual: boolean | null;
  internet_facing_note: string | null;
  ownership_mark: OwnershipMark | null;
  status: AssetStatus;
  status_reason: StatusReason | null;
  responsible_user: string | null;
  responsible_name: string | null;
  display_name: string | null;
  notes: string | null;
};

export type AssetEditPatch = Partial<{
  criticality: Criticality;
  environment: Environment | null;
  internet_facing_manual: boolean | null;
  internet_facing_note: string | null;
  ownership_mark: OwnershipMark;
  ownership_set_at: string;
  ownership_set_by: string;
  status: AssetStatus;
  status_reason: StatusReason | null;
  status_changed_at: string;
  retired_at: string | null;
  retired_by: string | null;
  reappeared_at: string | null;
  responsible_user: string | null;
  responsible_name: string | null;
  display_name: string | null;
  notes: string | null;
  context_updated_at: string;
  context_updated_by: string;
  updated_at: string;
}>;

export type EditEvent = { kind: "context_changed" | "status_changed"; from_value: string | null; to_value: string | null; detail: Record<string, unknown> | null };
export type EditAudit = { action: string; metadata: Record<string, unknown> };

export type EditPlan =
  | { ok: false; status: 400 | 403; error: string }
  | {
      ok: true;
      patch: AssetEditPatch;
      events: EditEvent[];
      audits: EditAudit[];
      /** Criticality and environment to mirror onto the host's monitored targets (web hosts only), or null. */
      mirror: { criticality: Criticality; environment: Environment | null } | null;
    };

const FIELD_OF: Record<keyof AssetEdit, AssetEditField> = {
  criticality: "criticality",
  environment: "environment",
  internet_facing_manual: "internet_facing",
  internet_facing_note: "internet_facing",
  ownership_mark: "ownership",
  status: "status",
  responsible_user: "responsible",
  responsible_name: "responsible",
  display_name: "display_name",
  notes: "notes",
};

const FIELD_NAMES: Record<AssetEditField, string> = {
  criticality: "criticality",
  environment: "environment",
  internet_facing: "internet-facing",
  ownership: "whose it is",
  status: "status",
  responsible: "the responsible person",
  display_name: "the display name",
  notes: "notes",
};

const responsibleText = (user: string | null, name: string | null): string => (user ? "team member" : name ? "named person" : "unassigned");

export function planAssetEdit(input: {
  asset: EditableAsset;
  edit: AssetEdit;
  role: RegisterRole;
  actorId: string;
  /** The asset's links, so reactivating can work out active or unknown. */
  sources: ReadonlyArray<Pick<ExistingSource, "lastSeenAt" | "removedAt">>;
  /** User ids allowed as the responsible person: the account holder and their team. */
  teamUserIds: ReadonlySet<string>;
  now: Date;
}): EditPlan {
  const { asset, edit, role, actorId, now } = input;
  const nowIso = now.toISOString();

  // Only fields actually changing are checked and written.
  const changed = (Object.keys(edit) as Array<keyof AssetEdit>).filter((k) => {
    const v = edit[k];
    if (v === undefined) return false;
    if (k === "status") return v === "retired" ? asset.status !== "retired" : asset.status === "retired";
    return (asset as unknown as Record<string, unknown>)[k] !== v;
  });

  for (const k of changed) {
    const field = FIELD_OF[k];
    if (!canEditField(role, field)) return { ok: false, status: 403, error: `Your team role can't change ${FIELD_NAMES[field]}.` };
  }

  if (edit.responsible_user && edit.responsible_name) return { ok: false, status: 400, error: "Choose a team member or type a name, not both." };
  if (edit.responsible_user && !input.teamUserIds.has(edit.responsible_user)) {
    return { ok: false, status: 400, error: "The responsible person must be you or a member of your team." };
  }

  if (changed.includes("ownership_mark") && asset.kind !== "web_host") return { ok: false, status: 400, error: "Only a website can be marked as yours or not." };

  const patch: AssetEditPatch = {};
  const events: EditEvent[] = [];
  const audits: EditAudit[] = [];
  const has = (k: keyof AssetEdit) => changed.includes(k);

  for (const k of ["criticality", "environment"] as const) {
    if (!has(k)) continue;
    const to = edit[k] as string | null;
    (patch as Record<string, unknown>)[k] = to;
    events.push({ kind: "context_changed", from_value: asset[k], to_value: to, detail: { field: k } });
    audits.push({ action: "asset.context_changed", metadata: { field: k, from: asset[k], to } });
  }
  // A person setting criticality or environment marks the context as theirs (§4.2), even when re-saving the same value.
  const contextTouched = (edit.criticality !== undefined || edit.environment !== undefined) && canEditField(role, "criticality");
  if (contextTouched) {
    patch.context_updated_at = nowIso;
    patch.context_updated_by = actorId;
  }

  if (has("internet_facing_manual")) {
    const to = edit.internet_facing_manual ?? null;
    patch.internet_facing_manual = to;
    const text = (v: boolean | null) => (v === null ? "not set" : v ? "yes" : "no");
    events.push({ kind: "context_changed", from_value: text(asset.internet_facing_manual), to_value: text(to), detail: { field: "internet_facing" } });
    audits.push({ action: "asset.context_changed", metadata: { field: "internet_facing_manual", from: asset.internet_facing_manual, to } });
  }
  if (has("internet_facing_note")) {
    patch.internet_facing_note = edit.internet_facing_note ?? null;
    events.push({ kind: "context_changed", from_value: null, to_value: null, detail: { field: "internet_facing_note" } });
  }

  if (has("ownership_mark") && edit.ownership_mark) {
    const from = asset.ownership_mark;
    const to = edit.ownership_mark;
    Object.assign(patch, { ownership_mark: to, ownership_set_at: nowIso, ownership_set_by: actorId });
    events.push({ kind: "context_changed", from_value: from, to_value: to, detail: { field: "ownership" } });
    audits.push({ action: "asset.ownership_changed", metadata: { from, to } });
  }

  if (has("display_name")) {
    patch.display_name = edit.display_name ?? null;
    events.push({ kind: "context_changed", from_value: asset.display_name, to_value: edit.display_name ?? null, detail: { field: "display_name" } });
    // Free text may name a person: the audit log records that it changed, not the words.
    audits.push({ action: "asset.context_changed", metadata: { field: "display_name" } });
  }

  if (has("notes")) {
    patch.notes = edit.notes ?? null;
    events.push({ kind: "context_changed", from_value: null, to_value: null, detail: { field: "notes" } });
    audits.push({ action: "asset.context_changed", metadata: { field: "notes" } });
  }

  if (has("responsible_user") || has("responsible_name")) {
    // At most one of the two is ever set (the table's check constraint).
    let user = asset.responsible_user;
    let name = asset.responsible_name;
    if (edit.responsible_user !== undefined) {
      user = edit.responsible_user;
      if (user) name = null;
    }
    if (edit.responsible_name !== undefined) {
      name = edit.responsible_name;
      if (name) user = null;
    }
    if (user !== asset.responsible_user || name !== asset.responsible_name) {
      patch.responsible_user = user;
      patch.responsible_name = name;
      const to = responsibleText(user, name);
      events.push({ kind: "context_changed", from_value: responsibleText(asset.responsible_user, asset.responsible_name), to_value: to, detail: { field: "responsible" } });
      audits.push({ action: "asset.responsible_changed", metadata: { to: user ? `user:${user}` : name ? "free text" : "unassigned" } });
    }
  }

  if (has("status")) {
    if (edit.status === "retired") {
      Object.assign(patch, { status: "retired", status_reason: null, status_changed_at: nowIso, retired_at: nowIso, retired_by: actorId, reappeared_at: null });
      events.push({ kind: "status_changed", from_value: asset.status, to_value: "retired", detail: null });
      audits.push({ action: "asset.retired", metadata: { kind: asset.kind } });
    } else {
      const next = computeStatus(asset.kind, input.sources, now);
      Object.assign(patch, { status: next.status, status_reason: next.reason, status_changed_at: nowIso, retired_at: null, retired_by: null, reappeared_at: null });
      events.push({ kind: "status_changed", from_value: "retired", to_value: next.status, detail: { reason: next.reason } });
      audits.push({ action: "asset.reactivated", metadata: { kind: asset.kind, status: next.status } });
    }
  }

  if (Object.keys(patch).length > 0) patch.updated_at = nowIso;

  const mirror =
    asset.kind === "web_host" && contextTouched
      ? { criticality: patch.criticality ?? asset.criticality, environment: patch.environment !== undefined ? patch.environment : asset.environment }
      : null;

  return { ok: true, patch, events, audits, mirror };
}
