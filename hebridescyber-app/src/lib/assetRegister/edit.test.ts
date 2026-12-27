import { describe, expect, it } from "vitest";
import { assetEditSchema, planAssetEdit, type AssetEdit, type EditableAsset } from "./edit";
import type { RegisterRole } from "./access";

const now = new Date("2026-12-14T12:00:00Z");
const nowIso = now.toISOString();
const member = "22222222-2222-4222-8222-222222222222";
const stranger = "33333333-3333-4333-8333-333333333333";

const asset = (over: Partial<EditableAsset> = {}): EditableAsset => ({
  id: "a1",
  kind: "web_host",
  criticality: "normal",
  environment: null,
  internet_facing_manual: null,
  internet_facing_note: null,
  ownership_mark: null,
  status: "active",
  status_reason: "seen",
  responsible_user: null,
  responsible_name: null,
  display_name: null,
  notes: null,
  ...over,
});

const plan = (edit: AssetEdit, opts: { role?: RegisterRole; asset?: Partial<EditableAsset>; sources?: Array<{ lastSeenAt: string | null; removedAt: string | null }> } = {}) =>
  planAssetEdit({
    asset: asset(opts.asset),
    edit,
    role: opts.role ?? "owner",
    actorId: "o1",
    sources: opts.sources ?? [{ lastSeenAt: "2026-12-13T00:00:00Z", removedAt: null }],
    teamUserIds: new Set(["o1", member]),
    now,
  });

describe("assetEditSchema", () => {
  it("validates enums and lengths, trims text, and turns blanks into null", () => {
    const ok = assetEditSchema.safeParse({ criticality: "high", display_name: "  Shop  ", notes: "   ", evil: 1 });
    expect(ok.success && ok.data).toEqual({ criticality: "high", display_name: "Shop", notes: null });
    expect(assetEditSchema.safeParse({ criticality: "extreme" }).success).toBe(false);
    expect(assetEditSchema.safeParse({ display_name: "x".repeat(81) }).success).toBe(false);
    expect(assetEditSchema.safeParse({ notes: "x".repeat(1001) }).success).toBe(false);
    expect(assetEditSchema.safeParse({ internet_facing_note: "x".repeat(201) }).success).toBe(false);
    expect(assetEditSchema.safeParse({ responsible_user: "not-a-uuid" }).success).toBe(false);
    expect(assetEditSchema.safeParse({ status: "unknown" }).success).toBe(false);
  });
});

describe("planAssetEdit: roles (§10.2)", () => {
  it("lets an admin change criticality, but not a developer, member or auditor", () => {
    expect(plan({ criticality: "high" }, { role: "admin" }).ok).toBe(true);
    for (const role of ["developer", "member", "auditor"] as const) {
      expect(plan({ criticality: "high" }, { role })).toEqual({ ok: false, status: 403, error: "Your team role can't change criticality." });
    }
  });

  it("lets a developer set the responsible person and notes", () => {
    const r = plan({ responsible_user: member, notes: "Behind the VPN" }, { role: "developer" });
    expect(r.ok).toBe(true);
  });

  it("refuses a viewer even for notes", () => {
    expect(plan({ notes: "x" }, { role: "member" })).toMatchObject({ ok: false, status: 403 });
  });

  it("checks only fields that actually change", () => {
    const r = plan({ criticality: "normal", notes: "hello" }, { role: "developer" });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.patch.context_updated_at).toBeUndefined();
      expect(r.mirror).toBeNull();
    }
  });
});

describe("planAssetEdit: criticality and environment (§4.2)", () => {
  it("writes the asset, marks the context a person's, and mirrors onto monitored targets", () => {
    const r = plan({ criticality: "high", environment: "staging" });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.patch).toEqual({ criticality: "high", environment: "staging", context_updated_at: nowIso, context_updated_by: "o1", updated_at: nowIso });
    expect(r.mirror).toEqual({ criticality: "high", environment: "staging" });
    expect(r.audits).toEqual([
      { action: "asset.context_changed", metadata: { field: "criticality", from: "normal", to: "high" } },
      { action: "asset.context_changed", metadata: { field: "environment", from: null, to: "staging" } },
    ]);
    expect(r.events.map((e) => e.kind)).toEqual(["context_changed", "context_changed"]);
  });

  it("re-saving the same value still marks it a person's choice and mirrors it", () => {
    const r = plan({ criticality: "normal" });
    expect(r.ok && r.patch.context_updated_at).toBe(nowIso);
    expect(r.ok && r.mirror).toEqual({ criticality: "normal", environment: null });
    expect(r.ok && r.audits).toEqual([]);
  });

  it("never mirrors for a device or kit item", () => {
    const r = plan({ criticality: "high" }, { asset: { kind: "device" } });
    expect(r.ok && r.mirror).toBeNull();
  });
});

describe("planAssetEdit: responsible person (§4.1)", () => {
  it("sets a team member and clears any typed name", () => {
    const r = plan({ responsible_user: member }, { asset: { responsible_name: "IT contractor" } });
    expect(r.ok && r.patch).toMatchObject({ responsible_user: member, responsible_name: null });
    expect(r.ok && r.audits).toEqual([{ action: "asset.responsible_changed", metadata: { to: `user:${member}` } }]);
  });

  it("sets a typed name and clears the team member, never logging the words", () => {
    const r = plan({ responsible_name: "Head office" }, { asset: { responsible_user: member } });
    expect(r.ok && r.patch).toMatchObject({ responsible_user: null, responsible_name: "Head office" });
    expect(r.ok && r.audits).toEqual([{ action: "asset.responsible_changed", metadata: { to: "free text" } }]);
    expect(JSON.stringify(r)).not.toMatch(/Head office.*Head office/);
  });

  it("clears to unassigned", () => {
    const r = plan({ responsible_user: null, responsible_name: null }, { asset: { responsible_user: member } });
    expect(r.ok && r.audits).toEqual([{ action: "asset.responsible_changed", metadata: { to: "unassigned" } }]);
  });

  it("refuses both at once, and anyone outside the team", () => {
    expect(plan({ responsible_user: member, responsible_name: "X" })).toMatchObject({ ok: false, status: 400 });
    expect(plan({ responsible_user: stranger })).toEqual({ ok: false, status: 400, error: "The responsible person must be you or a member of your team." });
  });
});

describe("planAssetEdit: status (§4.4)", () => {
  it("retires with who and when, and clears any reappearance flag", () => {
    const r = plan({ status: "retired" });
    expect(r.ok && r.patch).toMatchObject({ status: "retired", status_reason: null, retired_at: nowIso, retired_by: "o1", reappeared_at: null });
    expect(r.ok && r.audits).toEqual([{ action: "asset.retired", metadata: { kind: "web_host" } }]);
  });

  it("reactivates to what the sources say", () => {
    const fresh = plan({ status: "active" }, { asset: { status: "retired", status_reason: null } });
    expect(fresh.ok && fresh.patch).toMatchObject({ status: "active", status_reason: "seen", retired_at: null, retired_by: null });
    const stale = plan({ status: "active" }, { asset: { status: "retired" }, sources: [{ lastSeenAt: "2026-10-01T00:00:00Z", removedAt: null }] });
    expect(stale.ok && stale.patch).toMatchObject({ status: "unknown", status_reason: "not_seen_recently" });
    expect(stale.ok && stale.audits[0]).toEqual({ action: "asset.reactivated", metadata: { kind: "web_host", status: "unknown" } });
  });

  it("is a no-op to retire what is retired or reactivate what is active", () => {
    expect(plan({ status: "retired" }, { asset: { status: "retired" } })).toEqual({ ok: true, patch: {}, events: [], audits: [], mirror: null });
    expect(plan({ status: "active" })).toEqual({ ok: true, patch: {}, events: [], audits: [], mirror: null });
  });

  it("refuses a developer", () => {
    expect(plan({ status: "retired" }, { role: "developer" })).toMatchObject({ ok: false, status: 403 });
  });
});

describe("planAssetEdit: internet-facing, display name and notes", () => {
  it("records the manual value and note", () => {
    const r = plan({ internet_facing_manual: false, internet_facing_note: "VPN only" });
    expect(r.ok && r.patch).toMatchObject({ internet_facing_manual: false, internet_facing_note: "VPN only" });
    expect(r.ok && r.events[0]).toMatchObject({ from_value: "not set", to_value: "no" });
    expect(r.ok && r.audits).toEqual([{ action: "asset.context_changed", metadata: { field: "internet_facing_manual", from: null, to: false } }]);
  });

  it("audits that free text changed without its words", () => {
    const r = plan({ display_name: "Shop", notes: "Ask Sam" });
    expect(r.ok && r.audits).toEqual([
      { action: "asset.context_changed", metadata: { field: "display_name" } },
      { action: "asset.context_changed", metadata: { field: "notes" } },
    ]);
    expect(JSON.stringify(r.ok && r.audits)).not.toContain("Ask Sam");
  });

  it("plans nothing for an empty edit", () => {
    expect(plan({})).toEqual({ ok: true, patch: {}, events: [], audits: [], mirror: null });
  });
});

describe("whose it is", () => {
  it("records who decided and when, in the history and the audit log", () => {
    const p = plan({ ownership_mark: "excluded" }, { asset: { ownership_mark: "ours" } });
    if (!p.ok) throw new Error(p.error);
    expect(p.patch).toMatchObject({ ownership_mark: "excluded", ownership_set_at: nowIso, ownership_set_by: "o1" });
    expect(p.events).toEqual([{ kind: "context_changed", from_value: "ours", to_value: "excluded", detail: { field: "ownership" } }]);
    expect(p.audits).toEqual([{ action: "asset.ownership_changed", metadata: { from: "ours", to: "excluded" } }]);
  });

  it("is for account owners and team admins, and for websites", () => {
    expect(plan({ ownership_mark: "ours" }, { role: "admin" }).ok).toBe(true);
    expect(plan({ ownership_mark: "ours" }, { role: "developer" })).toMatchObject({ ok: false, status: 403 });
    expect(plan({ ownership_mark: "ours" }, { asset: { kind: "device" } })).toMatchObject({ ok: false, status: 400 });
  });
});
