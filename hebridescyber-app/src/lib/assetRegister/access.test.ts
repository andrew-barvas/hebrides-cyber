import { describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const gate = vi.hoisted(() => vi.fn());
vi.mock("../planAccess", async (orig) => ({ ...(await orig<typeof import("../planAccess")>()), planGate: gate }));

import {
  asRegisterRole,
  assetRegisterEnabled,
  assetRegisterGate,
  canEditAny,
  canEditField,
  canViewKind,
  editableFields,
  EDIT_FIELDS,
  isAdminField,
  resolveRegisterRole,
  visibleKinds,
  type RegisterRole,
} from "./access";

describe("the role table (§10.2, OT-84 Q4)", () => {
  const table: Record<RegisterRole, string[]> = {
    owner: [...EDIT_FIELDS],
    admin: [...EDIT_FIELDS],
    developer: ["responsible", "display_name", "notes"],
    member: [],
    auditor: [],
  };

  it.each(Object.entries(table))("%s may edit exactly %j", (role, fields) => {
    expect(editableFields(role as RegisterRole)).toEqual(fields);
    for (const f of EDIT_FIELDS) expect(canEditField(role as RegisterRole, f)).toBe(fields.includes(f));
    expect(canEditAny(role as RegisterRole)).toBe(fields.length > 0);
  });

  it("keeps criticality and environment a business decision", () => {
    expect(isAdminField("criticality")).toBe(true);
    expect(isAdminField("environment")).toBe(true);
    expect(isAdminField("notes")).toBe(false);
  });

  it("shows device assets to the account owner only (§10.3)", () => {
    expect(canViewKind("owner", "device")).toBe(true);
    for (const r of ["admin", "developer", "member", "auditor"] as const) expect(canViewKind(r, "device")).toBe(false);
    expect(canViewKind("member", "web_host")).toBe(true);
    expect(canViewKind("auditor", "kit_item")).toBe(true);
  });

  it("reads unknown team roles as read-only members", () => {
    expect(asRegisterRole("admin")).toBe("admin");
    expect(asRegisterRole("developer")).toBe("developer");
    expect(asRegisterRole("auditor")).toBe("auditor");
    expect(asRegisterRole("member")).toBe("member");
    expect(asRegisterRole("superuser")).toBe("member");
    expect(asRegisterRole(null)).toBe("member");
  });
});

describe("assetRegisterEnabled", () => {
  it("is off unless set to exactly true", () => {
    expect(assetRegisterEnabled({})).toBe(false);
    expect(assetRegisterEnabled({ ASSET_REGISTER_ENABLED: "1" })).toBe(false);
    expect(assetRegisterEnabled({ ASSET_REGISTER_ENABLED: "true" })).toBe(true);
  });
});

function teamClient(team: { data: unknown; error: unknown }, member: { data: unknown; error: unknown }) {
  const maybeTeam = vi.fn().mockResolvedValue(team);
  const maybeMember = vi.fn().mockResolvedValue(member);
  const memberChain = { eq: vi.fn(() => memberChain), maybeSingle: maybeMember };
  const from = vi.fn((table: string) =>
    table === "teams" ? { select: () => ({ eq: () => ({ maybeSingle: maybeTeam }) }) } : { select: () => memberChain }
  );
  return { from } as unknown as SupabaseClient;
}

describe("resolveRegisterRole", () => {
  it("is owner for the account itself without a query", async () => {
    const c = teamClient({ data: null, error: null }, { data: null, error: null });
    expect(await resolveRegisterRole(c, "o1", "o1")).toBe("owner");
    expect((c.from as unknown as ReturnType<typeof vi.fn>).mock.calls).toHaveLength(0);
  });

  it("returns the team role, or null for a stranger", async () => {
    expect(await resolveRegisterRole(teamClient({ data: { id: "t1" }, error: null }, { data: { role: "admin" }, error: null }), "u1", "o1")).toBe("admin");
    expect(await resolveRegisterRole(teamClient({ data: { id: "t1" }, error: null }, { data: null, error: null }), "u1", "o1")).toBeNull();
    expect(await resolveRegisterRole(teamClient({ data: null, error: null }, { data: null, error: null }), "u1", "o1")).toBeNull();
  });

  it("says error, never no, when the team tables can't be read", async () => {
    expect(await resolveRegisterRole(teamClient({ data: null, error: { message: "x" } }, { data: null, error: null }), "u1", "o1")).toBe("error");
    expect(await resolveRegisterRole(teamClient({ data: { id: "t1" }, error: null }, { data: null, error: { message: "x" } }), "u1", "o1")).toBe("error");
  });
});

describe("plan gates (§9)", () => {
  const sb = {} as SupabaseClient;

  it("puts the register on every paid plan", async () => {
    gate.mockReset();
    gate.mockResolvedValue("ok");
    expect(await assetRegisterGate(sb, "o1")).toBe("ok");
    expect(gate).toHaveBeenCalledWith(sb, "o1", "basic");
  });

  it("shows devices and kit on Pro and up, devices to the owner only", async () => {
    gate.mockReset();
    gate.mockResolvedValue("ok");
    expect(await visibleKinds(sb, "o1", "owner")).toEqual({ kinds: ["web_host", "device", "kit_item"], complete: true });
    expect(await visibleKinds(sb, "o1", "admin")).toEqual({ kinds: ["web_host", "kit_item"], complete: true });
    gate.mockResolvedValue("denied");
    expect(await visibleKinds(sb, "o1", "owner")).toEqual({ kinds: ["web_host"], complete: true });
  });

  it("hides a kind whose gate couldn't be read, and says the list is incomplete", async () => {
    gate.mockReset();
    gate.mockResolvedValueOnce("error").mockResolvedValueOnce("ok");
    expect(await visibleKinds(sb, "o1", "owner")).toEqual({ kinds: ["web_host", "kit_item"], complete: false });
  });
});
