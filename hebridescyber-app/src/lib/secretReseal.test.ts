// @vitest-environment node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { decryptCredentials, decryptSecret, encryptCredentials, encryptSecret } from "./credentialEncryption";
import { STRING_SECRET_TARGETS } from "./secretMigration";
import { resealReport, resealSecrets, totals, type ResealCount } from "./secretReseal";

const OLD = Buffer.alloc(32, 7).toString("base64");
const NEW = Buffer.alloc(32, 8).toString("base64");
const LOST = Buffer.alloc(32, 9).toString("base64");

/** Runs `make` as if `key` were the only key. */
function under<T>(key: string, make: () => T): T {
  vi.stubEnv("CREDENTIALS_ENC_KEY", key);
  vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", "");
  const out = make();
  vi.stubEnv("CREDENTIALS_ENC_KEY", NEW);
  vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", OLD);
  return out;
}
const only = (key: string) => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", key);
  vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", "");
};
/** The first 8 characters of the key's SHA-256, worked out apart from the code under test. */
const codeOf = (key: string) => createHash("sha256").update(Buffer.from(key, "base64")).digest("hex").slice(0, 8);
const run = (db: ReturnType<typeof fakeDb>, dryRun = false, newKeyCode = codeOf(NEW)) =>
  resealSecrets(db as unknown as SupabaseClient, dryRun ? { dryRun } : { dryRun, newKeyCode });
const of = (counts: ResealCount[], table: string) => counts.find((c) => c.table === table)!;

function seed() {
  return under(OLD, () => ({
    ticket_integrations: [
      { id: "t1", provider: "github", github_token: encryptSecret("ghp_1"), github_owner: "acme" },
      { id: "t2", provider: "jira", jira_api_token: "typed-in-plain" },
    ],
    target_auth_credentials: [{ id: "a1", basic_password: encryptSecret("pw"), totp_secret: encryptSecret("SEED") }],
    uptime_integrations: [{ id: "u1", api_key: encryptSecret("ur") }],
    workspace_connections: [{ id: "w1", refresh_token: encryptSecret("1//r") }],
    engagement_secrets: [
      { id: "e1", username_sealed: encryptSecret("svc"), secret_sealed: encryptSecret("found"), erased_at: null },
      { id: "e2", username_sealed: null, secret_sealed: null, erased_at: "2026-12-01" },
    ],
    engagement_screenshots: [
      { id: "p1", key_sealed: encryptSecret("picture key"), deleted_at: null },
      { id: "p2", key_sealed: null, deleted_at: "2026-12-01" },
    ],
    finding_files: [{ id: "f1", key_sealed: encryptSecret("file key") }],
    siem_integrations: [{ id: "s1", auth_header: encryptSecret("Bearer abc") }],
    cloud_credentials: [
      { id: "c1", credentials_encrypted: encryptCredentials({ clientSecret: "x" }) },
      { id: "c2", credentials_encrypted: { accessKeyId: "AKIA" } },
    ],
  }));
}

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", NEW);
  vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", OLD);
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("resealReport", () => {
  const zero: ResealCount = { table: "uptime_integrations", onMain: 0, toMove: 0, moved: 0, unreadable: 0, changedMeanwhile: 0, failed: 0 };
  it("only calls it finished when a fresh count finds nothing left on another key", () => {
    expect(resealReport([{ ...zero, onMain: 3 }])).toEqual({ finished: true, lines: ["uptime_integrations: 3 on the main key", `Every saved secret is on the main key, ${codeOf(NEW)}.`] });
    const left = resealReport([{ ...zero, onMain: 3, toMove: 2 }]);
    expect(left.finished).toBe(false);
    expect(left.lines.at(-1)).toContain("2 still to move");
    const lost = resealReport([{ ...zero, unreadable: 1 }]);
    expect(lost.finished).toBe(false);
    expect(lost.lines.at(-1)).toContain("1 can't be opened");
  });
  it("doesn't count a table that isn't there as checked", () => {
    expect(resealReport([{ ...zero, missing: true }]).lines[0]).toBe("uptime_integrations: not there yet, skipped");
  });
});

describe("resealSecrets", () => {
  it("moves every saved secret to the main key, so the old one can go", async () => {
    const db = fakeDb(seed());
    expect(totals(await run(db))).toMatchObject({ moved: 13, onMain: 0, unreadable: 0, failed: 0 });

    only(NEW);
    const t = db.tables;
    expect(decryptSecret(t.ticket_integrations[0].github_token as string)).toBe("ghp_1");
    expect(decryptSecret(t.ticket_integrations[1].jira_api_token as string)).toBe("typed-in-plain");
    expect(t.ticket_integrations[1].jira_api_token).toMatch(/^enc:v1:/);
    expect(decryptSecret(t.target_auth_credentials[0].totp_secret as string)).toBe("SEED");
    expect(decryptSecret(t.engagement_secrets[0].username_sealed as string)).toBe("svc");
    expect(decryptSecret(t.engagement_secrets[0].secret_sealed as string)).toBe("found");
    expect(decryptCredentials(t.cloud_credentials[0].credentials_encrypted)).toEqual({ clientSecret: "x" });
    expect(decryptCredentials(t.cloud_credentials[1].credentials_encrypted)).toEqual({ accessKeyId: "AKIA" });
    expect(t.cloud_credentials[1].credentials_encrypted).toHaveProperty("tag");
    expect(t.ticket_integrations[0].github_owner).toBe("acme");
    expect(t.engagement_secrets[1].secret_sealed).toBeNull();
    expect(decryptSecret(t.engagement_screenshots[0].key_sealed as string)).toBe("picture key");
    expect(t.engagement_screenshots[1].key_sealed).toBeNull();
  });

  it("only counts on a dry run", async () => {
    const db = fakeDb(seed());
    const before = JSON.stringify(db.tables);
    expect(totals(await run(db, true))).toMatchObject({ toMove: 13, moved: 0, onMain: 0 });
    expect(JSON.stringify(db.tables)).toBe(before);
  });

  it("carries on from where a stopped run got to, leaving what is done alone", async () => {
    const tables = seed();
    const db = fakeDb(tables);
    db.failing.workspace_connections = { message: "connection lost" };
    await expect(run(db)).rejects.toThrow("connection lost");
    const done = db.tables.ticket_integrations[0].github_token;
    // Everything still opens part way through, with both keys in place.
    expect(decryptSecret(db.tables.workspace_connections[0].refresh_token as string)).toBe("1//r");
    expect(decryptSecret(done as string)).toBe("ghp_1");

    delete db.failing.workspace_connections;
    expect(totals(await run(db))).toMatchObject({ onMain: 5, moved: 8 });
    expect(db.tables.ticket_integrations[0].github_token).toBe(done);
    expect(totals(await run(db))).toMatchObject({ onMain: 13, moved: 0 });
  });

  it("leaves a value neither key opens untouched, and says so", async () => {
    const lost = under(LOST, () => encryptSecret("gone"));
    const db = fakeDb({ uptime_integrations: [{ id: "u1", api_key: lost }] });
    expect(of(await run(db), "uptime_integrations")).toMatchObject({ unreadable: 1, moved: 0 });
    expect(db.tables.uptime_integrations[0].api_key).toBe(lost);
  });

  it("never puts back a secret the customer replaced, or that was erased, while it ran", async () => {
    const tables = seed();
    const db = fakeDb(tables);
    const fresh = encryptSecret("ghp_new");
    const from = db.from;
    // The change lands after the job has read the row and before it writes.
    db.from = (table) => {
      const q = from(table) as Record<string, (...a: unknown[]) => unknown>;
      const update = q.update;
      q.update = (...a) => {
        tables.ticket_integrations[0].github_token = fresh;
        Object.assign(tables.engagement_secrets[0], { username_sealed: null, secret_sealed: null, erased_at: "2026-12-26" });
        tables.cloud_credentials[0].credentials_encrypted = encryptCredentials({ clientSecret: "new" });
        return update(...a);
      };
      return q;
    };
    const counts = await run(db);
    expect(tables.ticket_integrations[0].github_token).toBe(fresh);
    expect(tables.engagement_secrets[0].secret_sealed).toBeNull();
    expect(decryptCredentials(tables.cloud_credentials[0].credentials_encrypted)).toEqual({ clientSecret: "new" });
    expect(of(counts, "ticket_integrations")).toMatchObject({ changedMeanwhile: 1, moved: 1 });
  });

  it("skips a table that doesn't exist yet", async () => {
    const db = fakeDb(seed());
    db.failing.engagement_secrets = { code: "42P01", message: "no such table" };
    expect(of(await run(db), "engagement_secrets")).toMatchObject({ missing: true });
  });

  it("refuses to write without a usable second key that differs from the main one", async () => {
    const db = fakeDb(seed());
    for (const second of ["", "too-short", NEW]) {
      vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", second);
      await expect(run(db)).rejects.toThrow(/CREDENTIALS_ENC_KEY_SECOND/);
    }
    // The same key written another way is still the same key.
    vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", Buffer.alloc(32, 8).toString("hex"));
    await expect(run(db)).rejects.toThrow(/same/);
  });

  // GitHub never got the swap: its main key is still the old one. The move used
  // to put everything on the old key and call it finished.
  it("refuses to move anything to the old key, and says the swap is missing", async () => {
    const db = fakeDb(seed());
    vi.stubEnv("CREDENTIALS_ENC_KEY", OLD);
    vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", NEW);
    const before = JSON.stringify(db.tables);
    await expect(run(db)).rejects.toThrow(/keys haven't been swapped/);
    expect(JSON.stringify(db.tables)).toBe(before);
  });

  it("refuses a code that is neither key's, or none", async () => {
    const db = fakeDb(seed());
    const before = JSON.stringify(db.tables);
    await expect(run(db, false, codeOf(LOST))).rejects.toThrow(/doesn't match/);
    await expect(run(db, false, "")).rejects.toThrow(/new key's check code/);
    expect(JSON.stringify(db.tables)).toBe(before);
  });

  it("takes the code however it was typed, and for a key saved as hex", async () => {
    const db = fakeDb(seed());
    vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 8).toString("hex"));
    expect(totals(await run(db, false, ` ${codeOf(NEW).toUpperCase()} `))).toMatchObject({ moved: 13 });
  });

  it("without the second key, a dry run shows what would stop opening", async () => {
    const db = fakeDb(seed());
    only(NEW);
    expect(totals(await run(db, true))).toMatchObject({ unreadable: 11, toMove: 2 });
  });
});

// A key change would leave a forgotten column unreadable. If this fails, add the
// column to STRING_SECRET_TARGETS, then the file here.
describe("what a key change covers", () => {
  it("knows every file that seals something", () => {
    const files = execFileSync("git", ["grep", "-lE", "\\b(sealSecrets|encryptSecret|encryptCredentials)\\(", "--", "src", ":!*.test.ts", ":!*.test.tsx"], { encoding: "utf8" }).trim().split("\n");
    expect(files.sort()).toEqual([
      "src/lib/credentialEncryption.ts",
      "src/lib/engagementHandling.ts", // engagement_secrets
      "src/lib/engagementScreenshots.ts", // engagement_screenshots
      "src/lib/findingFiles.ts", // finding_files
      "src/lib/secretMigration.ts",
      "src/lib/secretReseal.ts",
      "src/pages/api/account/aws-role-credential.ts", // cloud_credentials
      "src/pages/api/account/cloud-credentials.ts", // cloud_credentials
      "src/pages/api/account/oncall-integration.ts", // ticket_integrations
      "src/pages/api/account/record-login.ts", // target_auth_credentials
      "src/pages/api/account/siem-integration.ts", // siem_integrations
      "src/pages/api/account/target-auth.ts", // target_auth_credentials
      "src/pages/api/account/ticket-integration.ts", // ticket_integrations
      "src/pages/api/account/uptime-integration.ts", // uptime_integrations
      "src/pages/api/account/workspace-callback.ts", // workspace_connections
    ]);
    expect(STRING_SECRET_TARGETS.map((t) => t.table)).toEqual(["ticket_integrations", "target_auth_credentials", "uptime_integrations", "workspace_connections", "engagement_secrets", "engagement_screenshots", "finding_files", "siem_integrations"]);
  });
});
