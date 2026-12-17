import { describe, it, expect } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { SUBSCRIPTION_PLANS, hasAgencyAccess, hasPlanAccess, hasProAccess, hasTierAAccess, isSubscriptionPlan, planGate, planGates, planIncludes, plansFor, profileAllowedForPlan, subscriptionGrants } from "./planAccess";

type Reply = { data: unknown; error?: { message: string } | null };

function client(sub: Reply | unknown, user: Reply | unknown): SupabaseClient {
  const asReply = (r: unknown): Reply => (r && typeof r === "object" && "data" in (r as object) ? (r as Reply) : { data: r, error: null });
  const table = (r: unknown) => ({ select: () => ({ eq: () => ({ maybeSingle: () => Promise.resolve(asReply(r)) }) }) });
  return { from: (name: string) => (name === "subscriptions" ? table(sub) : table(user)) } as unknown as SupabaseClient;
}

describe("planGates", () => {
  const many = (subs: Reply, users: Reply) => ({ from: (name: string) => ({ select: () => ({ in: () => Promise.resolve(name === "subscriptions" ? subs : users) }) }) }) as unknown as SupabaseClient;
  const users = { data: [{ id: "admin", is_admin: true }, { id: "pro", is_admin: false }], error: null };
  const subs = { data: [{ owner: "pro", plan: "pro", status: "active" }, { owner: "old", plan: "pro", status: "cancelled" }, { owner: "two", plan: "pro", status: "active" }, { owner: "two", plan: "basic", status: "active" }], error: null };

  it("gives each account planGate's answer", async () => {
    const gate = await planGates(many(subs, users), ["admin", "pro", "old", "two", "none"]);
    expect(["admin", "pro", "old", "two", "none"].map((o) => gate(o, "pro"))).toEqual(["ok", "ok", "denied", "error", "denied"]);
    expect(gate("pro", "agency")).toBe("denied");
  });

  it("a read that failed is an error, never a refusal", async () => {
    const down = { data: null, error: { message: "down" } };
    expect((await planGates(many(down, users), ["pro"]))("pro", "pro")).toBe("error");
    expect((await planGates(many(subs, down), ["old"]))("old", "pro")).toBe("error");
    expect((await planGates(many(down, users), ["admin"]))("admin", "pro")).toBe("ok");
    expect((await planGates(many(down, down), []))("pro", "pro")).toBe("denied");
  });
});

describe("subscriptionGrants", () => {
  it("needs an active subscription; Agency includes Pro", () => {
    expect(subscriptionGrants({ plan: "pro", status: "active" }, "pro")).toBe(true);
    expect(subscriptionGrants({ plan: "agency", status: "active" }, "pro")).toBe(true);
    expect(subscriptionGrants({ plan: "agency", status: "active" }, "agency")).toBe(true);
    expect(subscriptionGrants({ plan: "pro", status: "active" }, "agency")).toBe(false);
    expect(subscriptionGrants({ plan: "basic", status: "active" }, "pro")).toBe(false);
  });

  it("nests upward: Tier A grants agency and pro; agency/pro do not grant Tier A", () => {
    expect(subscriptionGrants({ plan: "tier_a", status: "active" }, "tier_a")).toBe(true);
    expect(subscriptionGrants({ plan: "tier_a", status: "active" }, "agency")).toBe(true);
    expect(subscriptionGrants({ plan: "tier_a", status: "active" }, "pro")).toBe(true);
    expect(subscriptionGrants({ plan: "agency", status: "active" }, "tier_a")).toBe(false);
    expect(subscriptionGrants({ plan: "pro", status: "active" }, "tier_a")).toBe(false);
    expect(subscriptionGrants({ plan: "tier_a", status: "cancelled" }, "tier_a")).toBe(false);
  });

  it("refuses a lapsed or cancelled subscription whose plan the webhook left unchanged", () => {
    for (const status of ["cancelled", "past_due", "incomplete", null, undefined]) {
      expect(subscriptionGrants({ plan: "agency", status }, "agency")).toBe(false);
    }
    expect(subscriptionGrants(null, "pro")).toBe(false);
    expect(subscriptionGrants(undefined, "pro")).toBe(false);
  });
});

describe("planIncludes / plansFor", () => {
  it("'basic' is any paid plan, Tier A included; nothing else is", () => {
    for (const plan of ["basic", "pro", "agency", "tier_a"]) expect(planIncludes(plan, "basic")).toBe(true);
    for (const plan of [null, undefined, "", "none", "free"]) expect(planIncludes(plan, "basic")).toBe(false);
    expect(subscriptionGrants({ plan: "tier_a", status: "active" }, "basic")).toBe(true);
    expect(subscriptionGrants({ plan: "tier_a", status: "past_due" }, "basic")).toBe(false);
  });

  it("nests upward, with no status check", () => {
    expect(planIncludes("tier_a", "pro")).toBe(true);
    expect(planIncludes("tier_a", "agency")).toBe(true);
    expect(planIncludes("agency", "tier_a")).toBe(false);
    expect(planIncludes("basic", "pro")).toBe(false);
  });

  it("lists the plans that satisfy a tier, for queries that filter on plan", () => {
    expect([...plansFor("basic")]).toEqual(["basic", "pro", "agency", "tier_a", "lookout_essentials", "lookout_assured"]);
    expect([...plansFor("agency")]).toEqual(["agency", "tier_a", "lookout_assured"]);
  });

  it("Lookout Essentials grants Pro, Assured grants Agency, and neither grants Tier A", () => {
    expect(planIncludes("lookout_essentials", "basic")).toBe(true);
    expect(planIncludes("lookout_essentials", "pro")).toBe(true);
    expect(planIncludes("lookout_essentials", "agency")).toBe(false);
    expect(planIncludes("lookout_assured", "agency")).toBe(true);
    for (const plan of ["lookout_essentials", "lookout_assured"]) {
      expect(planIncludes(plan, "tier_a")).toBe(false);
      expect(subscriptionGrants({ plan, status: "past_due" }, "basic")).toBe(false);
    }
  });
});

describe("SUBSCRIPTION_PLANS / isSubscriptionPlan", () => {
  it("accepts every plan a tier can name, and nothing else", () => {
    for (const tier of ["basic", "pro", "agency", "tier_a"] as const) {
      for (const plan of plansFor(tier)) expect(isSubscriptionPlan(plan)).toBe(true);
    }
    expect([...SUBSCRIPTION_PLANS].sort()).toEqual([...plansFor("basic")].sort());
    for (const value of [undefined, null, "", "none", "enterprise", "__proto__", 1]) expect(isSubscriptionPlan(value)).toBe(false);
  });
});

describe("planGate", () => {
  it("is ok for an active plan or an admin, denied otherwise", async () => {
    expect(await planGate(client({ plan: "agency", status: "active" }, null), "o", "agency")).toBe("ok");
    expect(await planGate(client(null, { is_admin: true }), "o", "agency")).toBe("ok");
    expect(await planGate(client({ plan: "agency", status: "cancelled" }, { is_admin: false }), "o", "agency")).toBe("denied");
  });

  it("is an error, not a denial, when the plan can't be read; an admin is still let through", async () => {
    expect(await planGate(client({ data: null, error: { message: "down" } }, null), "o", "pro")).toBe("error");
    expect(await planGate(client({ plan: "pro", status: "active" }, { data: null, error: { message: "down" } }), "o", "pro")).toBe("error");
    expect(await planGate(client({ data: null, error: { message: "down" } }, { is_admin: true }), "o", "pro")).toBe("ok");
  });
});

describe("hasProAccess / hasAgencyAccess", () => {
  it("allows active Pro and Agency plans and admins", async () => {
    expect(await hasProAccess(client({ plan: "pro", status: "active" }, null), "o")).toBe(true);
    expect(await hasProAccess(client({ plan: "agency", status: "active" }, { is_admin: false }), "o")).toBe(true);
    expect(await hasProAccess(client(null, { is_admin: true }), "o")).toBe(true);
    expect(await hasAgencyAccess(client({ plan: "agency", status: "active" }, null), "o")).toBe(true);
  });

  it("refuses Basic, inactive, absent and unreadable subscriptions", async () => {
    expect(await hasProAccess(client({ plan: "basic", status: "active" }, null), "o")).toBe(false);
    expect(await hasProAccess(client({ plan: "pro", status: "past_due" }, null), "o")).toBe(false);
    expect(await hasProAccess(client(null, null), "o")).toBe(false);
    expect(await hasAgencyAccess(client({ plan: "pro", status: "active" }, null), "o")).toBe(false);
    expect(await hasPlanAccess(client({ data: null, error: { message: "down" } }, null), "o", "pro")).toBe(false);
  });
});

describe("hasTierAAccess", () => {
  it("allows only active Tier A and admins", async () => {
    expect(await hasTierAAccess(client({ plan: "tier_a", status: "active" }, null), "o")).toBe(true);
    expect(await hasTierAAccess(client(null, { is_admin: true }), "o")).toBe(true);
    expect(await hasTierAAccess(client({ plan: "agency", status: "active" }, { is_admin: false }), "o")).toBe(false);
    expect(await hasTierAAccess(client({ plan: "tier_a", status: "cancelled" }, null), "o")).toBe(false);
  });
});

// Billing safety contract: a basic-plan (or inactive) subscription MUST NOT
// grant access to paid tiers. This is the invariant the webhook's
// silent-downgrade fix (Sprint 1) is designed to protect — any regression here
// would mean a customer could access Pro/Agency features without paying.
describe("billing safety: basic does not grant paid tiers", () => {
  it("subscriptionGrants({plan:'basic',status:'active'}, 'pro') is false", () => {
    expect(subscriptionGrants({ plan: "basic", status: "active" }, "pro")).toBe(false);
  });

  it("subscriptionGrants({plan:'basic',status:'active'}, 'agency') is false", () => {
    expect(subscriptionGrants({ plan: "basic", status: "active" }, "agency")).toBe(false);
  });

  it("subscriptionGrants({plan:'basic',status:'active'}, 'tier_a') is false", () => {
    expect(subscriptionGrants({ plan: "basic", status: "active" }, "tier_a")).toBe(false);
  });

  it("an inactive pro subscription does not grant pro", () => {
    expect(subscriptionGrants({ plan: "pro", status: "past_due" }, "pro")).toBe(false);
    expect(subscriptionGrants({ plan: "pro", status: "cancelled" }, "pro")).toBe(false);
  });
});

describe("profileAllowedForPlan", () => {
  const lookout = { plan: "lookout_essentials", status: "active" };
  it("lowers a Lookout customer's broader profile to exposure", () => {
    for (const p of ["full", "api", "cms", "osint", "offensive", "ai-pentest"]) expect(profileAllowedForPlan(p, lookout, false)).toBe("exposure");
    expect(profileAllowedForPlan("full", { plan: "lookout_assured", status: "active" }, false)).toBe("exposure");
  });
  it("never raises: safe and exposure pass through", () => {
    expect(profileAllowedForPlan("safe", lookout, false)).toBe("safe");
    expect(profileAllowedForPlan("exposure", lookout, false)).toBe("exposure");
  });
  it("leaves scanner plans, lapsed Lookout plans, no plan and admins alone", () => {
    expect(profileAllowedForPlan("full", { plan: "pro", status: "active" }, false)).toBe("full");
    expect(profileAllowedForPlan("full", { plan: "lookout_essentials", status: "past_due" }, false)).toBe("full");
    expect(profileAllowedForPlan("full", null, false)).toBe("full");
    expect(profileAllowedForPlan("full", lookout, true)).toBe("full");
  });
});
