import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { inventorySchema, LIMITS } from "./inventorySchema";
import { ubuntuInventory } from "./testFixtures";

// The Go agent's own golden payloads (agent/internal/collect/testdata), so a
// field renamed on either side fails here or in `go test`.
const GOLDEN_DIR = join(process.cwd(), "..", "agent", "internal", "collect", "testdata");
const golden = (os: string) => JSON.parse(readFileSync(join(GOLDEN_DIR, `inventory-${os}.golden.json`), "utf8")) as unknown;

function issueOf(body: unknown): string {
  const r = inventorySchema.safeParse(body);
  if (r.success) return "ok";
  const i = r.error.issues[0];
  return `${i.path.join(".")}: ${i.message}`;
}

describe("inventorySchema", () => {
  it.each(["linux", "macos", "windows"])("accepts the Go agent's %s payload", (os) => {
    const r = inventorySchema.safeParse(golden(os));
    expect(r.success, r.success ? "" : JSON.stringify(r.error.issues[0])).toBe(true);
  });

  it("fills omitted optional fields with defaults, as the agent omits empty ones", () => {
    const r = inventorySchema.parse(golden("windows"));
    expect(r.os.distro_id).toBe("");
    expect(r.software[1].installed_at).toBe("");
    expect(r.pending_updates.some((p) => p.security)).toBe(true);
  });

  it("strips unknown keys rather than storing them", () => {
    const r = inventorySchema.parse({ ...ubuntuInventory(), extra: "x", os: { ...ubuntuInventory().os, injected: "<script>" } });
    expect(r).not.toHaveProperty("extra");
    expect(r.os).not.toHaveProperty("injected");
  });

  it("refuses another schema version", () => {
    expect(issueOf({ ...ubuntuInventory(), schema_version: 3 })).toMatch(/^schema_version:/);
    expect(issueOf({ ...ubuntuInventory(), schema_version: 0 })).toMatch(/^schema_version:/);
  });

  describe("security settings, health and ports", () => {
    it("reads what the Go agent sends, and leaves an older agent's report alone", () => {
      for (const os of ["linux", "windows"]) {
        const r = inventorySchema.parse(golden(os));
        expect([r.settings?.checked, r.health?.checked, r.ports?.checked], os).toEqual([true, true, true]);
        expect(r.settings?.items.length, os).toBe(8);
      }
      expect(inventorySchema.parse(golden("macos")).settings?.checked).toBe(false);
      expect(inventorySchema.parse(ubuntuInventory()).settings).toBeUndefined();
    });

    it("drops a block that doesn't validate, never the whole report", () => {
      const r = inventorySchema.parse({ ...(golden("linux") as object), settings: { checked: true, items: [{ id: "<b>", state: "on" }] }, health: { checked: true, disks: [{ name: "/", total_mb: 1, used_percent: 101 }] }, ports: { checked: true, open: [{ protocol: "tcp", port: 70000 }] } });
      expect([r.settings, r.health, r.ports]).toEqual([undefined, undefined, undefined]);
      expect(r.software.length).toBeGreaterThan(0);
    });
  });

  describe("Threat Watch facts (schema 2)", () => {
    const facts = () => ({
      dotnet: { checked: true, releases: ["3.5", "4.8.1"], updates: ["KB5137282"], runtimes: [{ name: "Microsoft.NETCore.App", version: "8.0.11" }] },
      java: { checked: true, runtimes: [{ version: "17.0.9", vendor: "Eclipse Adoptium", build: "17.0.9+9", path: "C:\\Program Files\\Java\\jdk-17" }] },
      http_sys: { checked: true, version: "10.0.20348.2340" },
      iis: { checked: true, installed: true, version: "10.0" },
      cpu: { checked: true, features: ["avx2", "avx512vbmi"], virtual_machine: true, hypervisor: "KVMKVMKVM" },
    });

    it("keeps an old (schema 1) agent's report working, with no facts", () => {
      const r = inventorySchema.parse(ubuntuInventory());
      expect(r.schema_version).toBe(1);
      expect(r.facts).toBeUndefined();
    });

    it("keeps the facts a schema 2 agent sends, and the Go agent's golden facts", () => {
      const r = inventorySchema.parse({ ...ubuntuInventory(), schema_version: 2, facts: facts() });
      expect(r.facts?.dotnet?.updates).toEqual(["KB5137282"]);
      expect(r.facts?.java?.runtimes[0].vendor).toBe("Eclipse Adoptium");
      expect(r.facts?.cpu?.features).toContain("avx512vbmi");
      const win = inventorySchema.parse(golden("windows"));
      expect(win.schema_version).toBe(2);
      expect(win.facts?.iis).toEqual({ checked: true, installed: true, version: "10.0" });
      expect(win.facts?.http_sys?.version).toMatch(/^10\.0\./);
    });

    it("drops a facts block that doesn't validate, never the whole report", () => {
      const bad = { ...facts(), dotnet: { checked: true, updates: ["not a kb"] }, cpu: { checked: true, features: Array.from({ length: LIMITS.cpuFeatures + 1 }, () => "avx") } };
      const r = inventorySchema.safeParse({ ...ubuntuInventory(), schema_version: 2, facts: bad });
      expect(r.success).toBe(true);
      expect(r.data?.facts?.dotnet).toBeUndefined();
      expect(r.data?.facts?.cpu).toBeUndefined();
      expect(r.data?.facts?.java?.checked).toBe(true);
      expect(inventorySchema.parse({ ...ubuntuInventory(), schema_version: 2, facts: "junk" }).facts).toBeUndefined();
    });

    it("caps fact lists and strips unknown fact keys", () => {
      const f = facts();
      const many = Array.from({ length: LIMITS.javaRuntimes + 1 }, () => f.java.runtimes[0]);
      const r = inventorySchema.parse({ ...ubuntuInventory(), schema_version: 2, facts: { ...f, java: { checked: true, runtimes: many }, extra: 1, iis: { ...f.iis, secret: "x" } } });
      expect(r.facts?.java).toBeUndefined();
      expect(r.facts).not.toHaveProperty("extra");
      expect(r.facts?.iis).not.toHaveProperty("secret");
    });
  });

  it("refuses oversized lists and strings", () => {
    const sw = ubuntuInventory().software[0];
    expect(issueOf({ ...ubuntuInventory(), software: Array.from({ length: LIMITS.software + 1 }, () => sw) })).toMatch(/^software:/);
    expect(issueOf({ ...ubuntuInventory(), software: [{ ...sw, name: "x".repeat(LIMITS.name + 1) }] })).toMatch(/^software\.0\.name: must be 200/);
    expect(issueOf({ ...ubuntuInventory(), hostname: "h".repeat(LIMITS.name + 1) })).toMatch(/^hostname:/);
    expect(issueOf({ ...ubuntuInventory(), errors: Array.from({ length: LIMITS.errors + 1 }, () => "e") })).toMatch(/^errors:/);
  });

  it("refuses control characters, bad enums, bad dates and wrong types", () => {
    const base = ubuntuInventory();
    expect(issueOf({ ...base, hostname: "web\u0000-01" })).toMatch(/control characters/);
    expect(issueOf({ ...base, os: { ...base.os, family: "plan9" } })).toMatch(/^os\.family:/);
    expect(issueOf({ ...base, software: [{ ...base.software[0], source: "npm" }] })).toMatch(/^software\.0\.source:/);
    expect(issueOf({ ...base, pending_updates: [{ ...base.pending_updates[0], released_at: "last week" }] })).toMatch(/YYYY-MM-DD/);
    expect(issueOf({ ...base, pending_updates: [{ ...base.pending_updates[0], severity: "urgent" }] })).toMatch(/severity/);
    expect(issueOf({ ...base, pending_updates_checked: "yes" })).toMatch(/^pending_updates_checked:/);
    expect(issueOf({ ...base, collected_at: "not a time" })).toMatch(/RFC 3339/);
    expect(issueOf({ ...base, software: [{ ...base.software[0], name: "" }] })).toMatch(/required/);
  });

  it("refuses a body that isn't an object", () => {
    for (const body of [null, "[]", [], 42]) expect(inventorySchema.safeParse(body).success).toBe(false);
  });

  it("keeps tab and newline-free text but allows ordinary punctuation and unicode", () => {
    expect(issueOf({ ...ubuntuInventory(), hostname: "Café-PC (Ünïcode) #2" })).toBe("ok");
  });
});
