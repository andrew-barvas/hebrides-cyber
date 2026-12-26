import { execFileSync } from "node:child_process";
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { decryptCredentials, decryptSecret, encryptCredentials, encryptSecret, isEncryptedBlob, isEncryptedSecret } from "./credentialEncryption";
import { STRING_SECRET_TARGETS, allOnCurrentKey, encryptExistingSecrets } from "./secretMigration";

const TEST_KEY = Buffer.alloc(32, 7).toString("base64");

type Row = Record<string, unknown> & { id: string };

/** A tiny in-memory stand-in for the three calls the migration makes. */
function fakeDb(tables: Record<string, Row[]>, opts: { failUpdatesFor?: string[]; missing?: string[]; beforeUpdate?: (row: Row) => void; afterPage?: (table: string) => void; cap?: number } = {}) {
  const updates: Array<{ table: string; id: string; patch: Record<string, unknown> }> = [];
  const db = {
    from(table: string) {
      return {
        select() {
          let after = "";
          let count = Infinity;
          const q = {
            order: () => q,
            gt: (_col: string, id: string) => {
              after = id;
              return q;
            },
            limit: (n: number) => {
              count = Math.min(n, opts.cap ?? Infinity);
              return q;
            },
            then: (resolve: (v: unknown) => void) => {
              if (opts.missing?.includes(table)) return resolve({ data: null, error: { code: "42P01", message: "no such table" } });
              // Copies, as a real answer is: a later save doesn't change what was read.
              const page = (tables[table] ?? []).filter((r) => r.id > after).slice(0, count).map((r) => ({ ...r }));
              opts.afterPage?.(table);
              resolve({ data: page, error: null });
            },
          };
          return q;
        },
        update(patch: Record<string, unknown>) {
          const tests: Array<(row: Row) => boolean> = [];
          let id = "";
          const q = {
            eq: (col: string, value: string) => {
              if (col === "id") id = value;
              const [name, key] = col.split("->>");
              tests.push((row) => (key ? (row[name] as Record<string, unknown>)[key] : row[name]) === value);
              return q;
            },
            like: (col: string, pattern: string) => {
              expect(pattern.endsWith(":%")).toBe(true);
              tests.push((row) => String(row[col]).startsWith(pattern.slice(0, -1)));
              return q;
            },
            not: (col: string, op: string, pattern: string) => {
              expect([op, pattern]).toEqual(["like", "enc:v1:%"]);
              tests.push((row) => typeof row[col] === "string" && !String(row[col]).startsWith("enc:v1:")); // NULL never matches
              return q;
            },
            is: (col: string, value: null) => {
              const [name, key] = col.split("->>");
              tests.push((row) => ((row[name] as Record<string, unknown>)[key] ?? null) === value);
              return q;
            },
            select: async () => {
              if (opts.failUpdatesFor?.includes(id)) return { data: null, error: { message: "boom" } };
              const row = tables[table].find((r) => r.id === id)!;
              opts.beforeUpdate?.(row);
              if (!tests.every((t) => t(row))) return { data: [], error: null };
              Object.assign(row, patch);
              updates.push({ table, id, patch });
              return { data: [{ id }], error: null };
            },
          };
          return q;
        },
      };
    },
  };
  return { db: db as unknown as SupabaseClient, updates };
}

describe("encryptExistingSecrets", () => {
  const original = process.env.CREDENTIALS_ENC_KEY;
  beforeEach(() => {
    process.env.CREDENTIALS_ENC_KEY = TEST_KEY;
  });
  afterEach(() => {
    if (original === undefined) delete process.env.CREDENTIALS_ENC_KEY;
    else process.env.CREDENTIALS_ENC_KEY = original;
  });

  function seed() {
    return {
      ticket_integrations: [
        { id: "t1", provider: "github", github_token: "ghp_plain", github_owner: "acme" },
        { id: "t2", provider: "jira", jira_api_token: encryptSecret("already"), jira_email: "a@acme.test" },
        { id: "t3", provider: "pagerduty", pagerduty_routing_key: "pd-plain", opsgenie_api_key: null },
      ] as Row[],
      target_auth_credentials: [
        { id: "a1", auth_type: "cookie", cookie_value: "session=1", basic_password: null },
        { id: "a2", auth_type: "basic", cookie_value: null, basic_password: "pw", basic_username: "svc" },
      ] as Row[],
      uptime_integrations: [{ id: "u1", provider: "uptimerobot", api_key: "ur-plain" }] as Row[],
      workspace_connections: [{ id: "w1", owner: "o1", refresh_token: "1//plain-refresh" }] as Row[],
      cloud_credentials: [
        { id: "c1", provider: "aws", credentials_encrypted: { accessKeyId: "AKIA", secretAccessKey: "s" } },
        { id: "c2", provider: "azure", credentials_encrypted: encryptCredentials({ clientSecret: "x" }) },
      ] as Row[],
    };
  }

  it("encrypts every legacy plaintext secret, leaving non-secret columns and already-encrypted values alone", async () => {
    const tables = seed();
    const { db } = fakeDb(tables);
    const report = await encryptExistingSecrets(db, { dryRun: false });

    expect(report).toEqual([
      { table: "ticket_integrations", scanned: 3, rewritten: 2, alreadySecure: 1, failed: 0 },
      { table: "target_auth_credentials", scanned: 2, rewritten: 2, alreadySecure: 0, failed: 0 },
      { table: "uptime_integrations", scanned: 1, rewritten: 1, alreadySecure: 0, failed: 0 },
      { table: "workspace_connections", scanned: 1, rewritten: 1, alreadySecure: 0, failed: 0 },
      { table: "engagement_secrets", scanned: 0, rewritten: 0, alreadySecure: 0, failed: 0 },
      { table: "cloud_credentials", scanned: 2, rewritten: 1, alreadySecure: 1, failed: 0 },
    ]);
    expect(decryptSecret(tables.uptime_integrations[0].api_key as string)).toBe("ur-plain");
    expect(decryptSecret(tables.workspace_connections[0].refresh_token as string)).toBe("1//plain-refresh");

    expect(isEncryptedSecret(tables.ticket_integrations[0].github_token)).toBe(true);
    expect(decryptSecret(tables.ticket_integrations[0].github_token as string)).toBe("ghp_plain");
    expect(tables.ticket_integrations[0].github_owner).toBe("acme");
    expect(decryptSecret(tables.ticket_integrations[1].jira_api_token as string)).toBe("already");
    expect(decryptSecret(tables.ticket_integrations[2].pagerduty_routing_key as string)).toBe("pd-plain");
    expect(tables.ticket_integrations[2].opsgenie_api_key).toBeNull();
    expect(decryptSecret(tables.target_auth_credentials[0].cookie_value as string)).toBe("session=1");
    expect(tables.target_auth_credentials[0].basic_password).toBeNull();
    expect(decryptSecret(tables.target_auth_credentials[1].basic_password as string)).toBe("pw");
    expect(tables.target_auth_credentials[1].basic_username).toBe("svc");
    expect(isEncryptedBlob(tables.cloud_credentials[0].credentials_encrypted)).toBe(true);
    expect(decryptCredentials(tables.cloud_credentials[0].credentials_encrypted)).toEqual({ accessKeyId: "AKIA", secretAccessKey: "s" });
  });

  it("is idempotent: a second run changes nothing", async () => {
    const tables = seed();
    const { db } = fakeDb(tables);
    await encryptExistingSecrets(db, { dryRun: false });
    const snapshot = JSON.stringify(tables);
    const second = fakeDb(tables);
    const report = await encryptExistingSecrets(second.db, { dryRun: false });
    expect(second.updates).toHaveLength(0);
    expect(report.every((r) => r.rewritten === 0 && r.failed === 0)).toBe(true);
    expect(JSON.stringify(tables)).toBe(snapshot);
  });

  it("a dry run reports what it would rewrite and writes nothing", async () => {
    const tables = seed();
    const before = JSON.stringify(tables);
    const { db, updates } = fakeDb(tables);
    const report = await encryptExistingSecrets(db, { dryRun: true });
    expect(updates).toHaveLength(0);
    expect(JSON.stringify(tables)).toBe(before);
    expect(report.map((r) => r.rewritten)).toEqual([2, 2, 1, 1, 0, 1]);
  });

  it("keeps going past a row it cannot update and counts it as failed", async () => {
    const tables = seed();
    const { db } = fakeDb(tables, { failUpdatesFor: ["t1"] });
    const report = await encryptExistingSecrets(db, { dryRun: false });
    expect(report[0]).toMatchObject({ table: "ticket_integrations", rewritten: 1, failed: 1 });
    expect(tables.ticket_integrations[0].github_token).toBe("ghp_plain");
    expect(isEncryptedSecret(tables.ticket_integrations[2].pagerduty_routing_key)).toBe(true);
  });

  it("skips a table whose migration hasn't been applied yet", async () => {
    const { db } = fakeDb(seed(), { missing: ["cloud_credentials"] });
    const report = await encryptExistingSecrets(db, { dryRun: false });
    expect(report[5]).toMatchObject({ table: "cloud_credentials", missing: true, scanned: 0 });
    expect(report[0].rewritten).toBe(2);
  });

  it("never writes an old plaintext value over one saved while it ran", async () => {
    const tables = seed();
    const saved = encryptSecret("newer");
    const { db } = fakeDb(tables, {
      beforeUpdate: (row) => {
        if (row.id === "t1") row.github_token = saved;
        if (row.id === "a2") row.basic_password = null; // switched to a cookie
        if (row.id === "c1") row.credentials_encrypted = encryptCredentials({ clientSecret: "newer" });
      },
    });
    const report = await encryptExistingSecrets(db, { dryRun: false });
    expect(tables.ticket_integrations[0].github_token).toBe(saved);
    expect(tables.target_auth_credentials[1].basic_password).toBeNull();
    expect(decryptCredentials(tables.cloud_credentials[0].credentials_encrypted)).toEqual({ clientSecret: "newer" });
    expect(report.map((r) => r.changed ?? 0)).toEqual([1, 1, 0, 0, 0, 1]);
  });

  it("reads every row when one is deleted meanwhile, or the server sends short pages", async () => {
    const many: Row[] = Array.from({ length: 1203 }, (_, i) => ({ id: `r${String(i).padStart(5, "0")}`, github_token: `tok-${i}` }));
    let deleted = false;
    const { db } = fakeDb({ ticket_integrations: many }, {
      cap: 100,
      afterPage: () => {
        if (!deleted) many.splice(0, 1);
        deleted = true;
      },
      beforeUpdate: () => undefined,
      failUpdatesFor: ["r00000"],
    });
    const report = await encryptExistingSecrets(db, { dryRun: false });
    expect(report[0].scanned).toBe(1203);
    expect(many.every((r) => isEncryptedSecret(r.github_token))).toBe(true);
  });

  it("pages through more rows than one request returns", async () => {
    const many: Row[] = Array.from({ length: 1203 }, (_, i) => ({ id: `r${String(i).padStart(5, "0")}`, provider: "github", github_token: `tok-${i}` }));
    const tables = { ticket_integrations: many, target_auth_credentials: [] as Row[], cloud_credentials: [] as Row[] };
    const { db } = fakeDb(tables);
    const report = await encryptExistingSecrets(db, { dryRun: false });
    expect(report[0]).toMatchObject({ scanned: 1203, rewritten: 1203, failed: 0 });
    expect(decryptSecret(many[1202].github_token as string)).toBe("tok-1202");
  });
});

describe("changing the key", () => {
  const OLD = Buffer.alloc(32, 7).toString("base64");
  const NEW = Buffer.alloc(32, 9).toString("base64");
  const before = { ...process.env };
  afterEach(() => {
    process.env = { ...before };
  });

  function sealedWithOld() {
    process.env.CREDENTIALS_ENC_KEY = OLD;
    delete process.env.CREDENTIALS_ENC_KEY_SECOND;
    const tables = {
      ticket_integrations: [{ id: "t1", github_token: encryptSecret("ghp") }] as Row[],
      target_auth_credentials: [{ id: "a1", cookie_value: encryptSecret("c".repeat(9000)), totp_secret: encryptSecret("otp") }] as Row[],
      engagement_secrets: [{ id: "e1", username_sealed: null, secret_sealed: encryptSecret("found") }, { id: "e2", username_sealed: encryptSecret("svc"), secret_sealed: null }] as Row[],
      cloud_credentials: [{ id: "c1", credentials_encrypted: encryptCredentials({ clientSecret: "x" }) }] as Row[],
    };
    process.env.CREDENTIALS_ENC_KEY = NEW;
    process.env.CREDENTIALS_ENC_KEY_SECOND = OLD;
    return tables;
  }

  it("seals everything again with the new key, after which the old one isn't needed", async () => {
    const tables = sealedWithOld();
    const dry = await encryptExistingSecrets(fakeDb(tables).db, { dryRun: true });
    expect(dry.reduce((n, r) => n + (r.resealed ?? 0), 0)).toBe(5);
    await encryptExistingSecrets(fakeDb(tables).db, { dryRun: false });
    delete process.env.CREDENTIALS_ENC_KEY_SECOND;
    expect(decryptSecret(tables.ticket_integrations[0].github_token as string)).toBe("ghp");
    expect(decryptSecret(tables.target_auth_credentials[0].cookie_value as string)).toHaveLength(9000);
    expect(decryptSecret(tables.engagement_secrets[0].secret_sealed as string)).toBe("found");
    expect(decryptSecret(tables.engagement_secrets[1].username_sealed as string)).toBe("svc");
    expect(decryptCredentials(tables.cloud_credentials[0].credentials_encrypted)).toEqual({ clientSecret: "x" });
  });

  it("can stop half-way: both kinds are readable, and a second run finishes only what is left", async () => {
    const tables = sealedWithOld();
    const first = await encryptExistingSecrets(fakeDb(tables, { failUpdatesFor: ["a1", "c1"] }).db, { dryRun: false });
    expect(first.reduce((n, r) => n + r.failed, 0)).toBe(2);
    expect(decryptSecret(tables.ticket_integrations[0].github_token as string)).toBe("ghp");
    expect(decryptSecret(tables.target_auth_credentials[0].totp_secret as string)).toBe("otp");
    const second = fakeDb(tables);
    await encryptExistingSecrets(second.db, { dryRun: false });
    expect(second.updates.map((u) => u.id)).toEqual(["a1", "c1"]);
  });

  it("never writes over a value saved while it ran", async () => {
    const tables = sealedWithOld();
    const saved = encryptSecret("newer");
    const { db } = fakeDb(tables, {
      beforeUpdate: (row) => {
        if (row.id === "t1") row.github_token = saved;
        if (row.id === "c1") row.credentials_encrypted = encryptCredentials({ clientSecret: "newer" });
      },
    });
    const report = await encryptExistingSecrets(db, { dryRun: false });
    expect(tables.ticket_integrations[0].github_token).toBe(saved);
    expect(decryptCredentials(tables.cloud_credentials[0].credentials_encrypted)).toEqual({ clientSecret: "newer" });
    expect(report[0]).toMatchObject({ rewritten: 0, changed: 1 });
    expect(report[5]).toMatchObject({ rewritten: 0, changed: 1 });
  });

  it("reports what neither key opens, and leaves it alone", async () => {
    const tables = sealedWithOld();
    process.env.CREDENTIALS_ENC_KEY_SECOND = Buffer.alloc(32, 1).toString("base64");
    const { db, updates } = fakeDb(tables);
    const report = await encryptExistingSecrets(db, { dryRun: false });
    expect(updates).toHaveLength(0);
    expect(report.map((r) => r.unreadable ?? 0)).toEqual([1, 1, 0, 0, 2, 1]);
    expect(report.every((r) => r.alreadySecure === 0)).toBe(true);
  });

  it("says the second key can go only when every table was read and nothing is left on it", async () => {
    const tables = sealedWithOld();
    expect(allOnCurrentKey(await encryptExistingSecrets(fakeDb(tables).db, { dryRun: true }))).toBe(false);
    await encryptExistingSecrets(fakeDb(tables).db, { dryRun: false });
    expect(allOnCurrentKey(await encryptExistingSecrets(fakeDb(tables).db, { dryRun: true }))).toBe(true);
    expect(allOnCurrentKey(await encryptExistingSecrets(fakeDb(tables, { missing: ["engagement_secrets"] }).db, { dryRun: true }))).toBe(false);
  });

  // A key change would leave a forgotten one unreadable. If this fails, add the
  // column to STRING_SECRET_TARGETS, then the file here.
  it("knows every file that seals something", () => {
    const files = execFileSync("git", ["grep", "-lE", "\\b(sealSecrets|encryptSecret|encryptCredentials)\\(", "--", "src", ":!*.test.ts", ":!*.test.tsx"], { encoding: "utf8" }).trim().split("\n");
    expect(files.sort()).toEqual([
      "src/lib/credentialEncryption.ts",
      "src/lib/engagementHandling.ts", // engagement_secrets
      "src/lib/secretMigration.ts",
      "src/pages/api/account/aws-role-credential.ts", // cloud_credentials
      "src/pages/api/account/cloud-credentials.ts", // cloud_credentials
      "src/pages/api/account/oncall-integration.ts", // ticket_integrations
      "src/pages/api/account/record-login.ts", // target_auth_credentials
      "src/pages/api/account/target-auth.ts", // target_auth_credentials
      "src/pages/api/account/ticket-integration.ts", // ticket_integrations
      "src/pages/api/account/uptime-integration.ts", // uptime_integrations
      "src/pages/api/account/workspace-callback.ts", // workspace_connections
    ]);
    expect(STRING_SECRET_TARGETS.map((t) => t.table)).toEqual(["ticket_integrations", "target_auth_credentials", "uptime_integrations", "workspace_connections", "engagement_secrets"]);
  });
});
