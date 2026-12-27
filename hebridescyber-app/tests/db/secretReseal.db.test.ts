// @vitest-environment node
// Moving saved secrets to a new key (src/lib/secretReseal.ts), against the real
// tables: their checks accept what it writes, and PostgREST understands the
// "only if it is still the value I read" conditions, which a fake can't show.
import { createHash } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { decryptCredentials, decryptSecret, encryptCredentials, encryptSecret } from "@/lib/credentialEncryption";
import { resealSecrets, totals } from "@/lib/secretReseal";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";

const PORT = 3977;
const OWNER = "aaaaaaaa-0000-4000-8000-0000000000f1";
const OLD = "ab".repeat(32);
const NEW = "cd".repeat(32);

describe.skipIf(!DB_TESTS_ENABLED || !POSTGREST_BIN)("moving saved secrets to a new key", () => {
  let db: TestDb;
  let api: Postgrest;
  beforeAll(async () => {
    db = await createTestDb();
    api = await startPostgrest(db, PORT);
    vi.stubEnv("CREDENTIALS_ENC_KEY", OLD);
    await db.pool.query(`insert into auth.users (id, email) values ($1, 'reseal@example.test')`, [OWNER]);
    await db.pool.query(`insert into public.uptime_integrations (owner, provider, api_key) values ($1, 'uptimerobot', $2)`, [OWNER, encryptSecret("ur-key+/=")]);
    await db.pool.query(`insert into public.cloud_credentials (owner, provider, label, credentials_encrypted) values ($1, 'aws', 'sealed', $2), ($1, 'aws', 'plain', $3)`, [
      OWNER,
      JSON.stringify(encryptCredentials({ secretAccessKey: "s" })),
      JSON.stringify({ accessKeyId: "AKIA" }),
    ]);
  }, 120_000);
  afterAll(async () => {
    vi.unstubAllEnvs();
    api?.stop();
    await db?.drop();
  });

  it("moves them, and they open with the new key alone", async () => {
    vi.stubEnv("CREDENTIALS_ENC_KEY", NEW);
    vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", OLD);
    expect(totals(await resealSecrets(api.client, { dryRun: true }))).toMatchObject({ toMove: 3, unreadable: 0 });
    expect(totals(await resealSecrets(api.client, { dryRun: false, newKeyCode: createHash("sha256").update(Buffer.from(NEW, "hex")).digest("hex").slice(0, 8) }))).toMatchObject({ moved: 3, changedMeanwhile: 0, failed: 0 });
    vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", "");
    expect(totals(await resealSecrets(api.client, { dryRun: true }))).toMatchObject({ onMain: 3, toMove: 0, unreadable: 0 });
    const uptime = await api.client.from("uptime_integrations").select("api_key").eq("owner", OWNER).single();
    expect(decryptSecret((uptime.data as { api_key: string }).api_key)).toBe("ur-key+/=");
    const cloud = await api.client.from("cloud_credentials").select("credentials_encrypted").eq("owner", OWNER).order("label");
    expect((cloud.data as Array<{ credentials_encrypted: unknown }>).map((r) => decryptCredentials(r.credentials_encrypted))).toEqual([{ accessKeyId: "AKIA" }, { secretAccessKey: "s" }]);
  });
});
