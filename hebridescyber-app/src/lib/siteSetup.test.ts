import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ clean: vi.fn(), sealed: vi.fn() }));
vi.mock("./assetRegister/compareStore", () => ({ loadCleanDays: m.clean }));
vi.mock("./credentialEncryption", () => ({ isCredentialEncryptionConfigured: m.sealed }));

import { createFakeDb } from "./assetRegister/testFakeDb";
import { siteSetup } from "./siteSetup";

const NOW = new Date("2027-01-02T12:00:00Z");
const ENV = { RESEND_API_KEY: "r", SENTRY_DSN: "s", CONTACT_EMAIL: "team@example.test", GITHUB_PAT: "pat", JOB_CLOCK_SECRET: "c", ONE_ASSET_LIST: "estate_map", TRIALS_ENABLED: "true" };
const BUILT = { browserErrors: "s", statusPage: "https://status.example.test" };
const OURS = "andrew-barvas/hebrides-cyber";

type World = { buckets?: unknown; users?: Record<string, unknown>; repos?: Array<{ full_name: string }> | number; ran?: string | null; env?: Record<string, string | undefined>; built?: typeof BUILT | Record<string, undefined> };
async function check({ buckets = { data: [{ name: "files", public: false }], error: null }, users = { a1: { factors: [{ status: "verified" }] } }, repos = [{ full_name: OURS }], ran = "2027-01-02T11:58:00Z", env = ENV, built = BUILT }: World = {}) {
  const db = createFakeDb({ users: Object.keys(users).map((id) => ({ id, is_admin: true })), job_clock: ran ? [{ workflow: "uptime.yml", started_at: ran }] : [] });
  Object.assign(db.client, {
    storage: { listBuckets: async () => buckets },
    auth: { admin: { getUserById: async (id: string) => (users[id] ? { data: { user: users[id] }, error: null } : { data: { user: null }, error: { message: "down" } }) } },
  });
  const fetcher = vi.fn(async () => (typeof repos === "number" ? new Response("no", { status: repos }) : Response.json(repos)));
  const checks = await siteSetup(db.client, { env, built, now: NOW, fetcher });
  return { by: Object.fromEntries(checks.map((c) => [c.id, c])), checks, fetcher, db };
}

beforeEach(() => {
  m.clean.mockReset().mockResolvedValue(7);
  m.sealed.mockReset().mockReturnValue(true);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});
afterEach(() => vi.restoreAllMocks());

describe("siteSetup", () => {
  it("says nothing is left when everything is set up", async () => {
    const { checks } = await check();
    expect(checks.filter((c) => c.status === "todo" || c.status === "unknown")).toEqual([]);
  });

  it("names each setting that is missing", async () => {
    m.sealed.mockReturnValue(false);
    const { by } = await check({ env: {}, built: {} });
    for (const [id, name] of Object.entries({ sealed: "CREDENTIALS_ENC_KEY", email: "RESEND_API_KEY", errors: "SENTRY_DSN", browser_errors: "NEXT_PUBLIC_SENTRY_DSN", status_page: "NEXT_PUBLIC_STATUS_PAGE_URL", clock: "JOB_CLOCK_SECRET" })) {
      expect(by[id].status, id).toBe("todo");
      expect(by[id].detail, id).toContain(name);
    }
    expect(by.trials.status).toBe("info");
  });

  it("names a storage bucket that isn't private, and doesn't guess when it can't look", async () => {
    const open = await check({ buckets: { data: [{ name: "files", public: false }, { name: "pictures", public: true }], error: null } });
    expect(open.by.buckets).toMatchObject({ status: "todo", detail: expect.stringContaining("pictures") });
    expect(open.by.buckets.detail).not.toContain("files");
    expect((await check({ buckets: { data: null, error: { message: "down" } } })).by.buckets.status).toBe("unknown");
  });

  it("counts an admin as protected only by an authenticator they finished adding", async () => {
    const half = await check({ users: { a1: { factors: [{ status: "verified" }] }, a2: { factors: [{ status: "unverified" }] }, a3: {} } });
    expect(half.by.admins).toMatchObject({ status: "todo", detail: expect.stringContaining("2 of 3") });
    expect((await check({ users: {} })).by.admins.status).toBe("unknown");
  });

  it("says which other repositories the site's GitHub token reaches", async () => {
    const { by, fetcher } = await check({ repos: [{ full_name: OURS }, { full_name: "someone/other" }] });
    expect(by.github).toMatchObject({ status: "todo", detail: expect.stringContaining("someone/other") });
    expect(String((fetcher.mock.calls as unknown[][])[0][0])).toMatch(/^https:\/\/api\.github\.com\//);
    expect((await check({ repos: 401 })).by.github.status).toBe("todo");
    expect((await check({ repos: 500 })).by.github.status).toBe("unknown");
    const full = Array.from({ length: 100 }, () => ({ full_name: OURS }));
    expect((await check({ repos: full })).by.github.status).toBe("unknown");
  });

  it("calls the job clock on only when it has started something lately", async () => {
    expect((await check({ ran: null })).by.clock.status).toBe("todo");
    expect((await check({ ran: "2027-01-02T09:00:00Z" })).by.clock).toMatchObject({ status: "todo", detail: expect.stringContaining("stopped") });
  });

  it("says when the one asset list can be switched on", async () => {
    const env = { ...ENV, ONE_ASSET_LIST: undefined };
    expect((await check({ env })).by.asset_list).toMatchObject({ status: "todo", detail: expect.stringMatching(/7 nights.*ONE_ASSET_LIST/) });
    m.clean.mockResolvedValue(0);
    expect((await check({ env })).by.asset_list).toMatchObject({ status: "info", detail: expect.stringContaining("Wait") });
    m.clean.mockRejectedValue(new Error("down"));
    expect((await check({ env })).by.asset_list.status).toBe("unknown");
  });

  it("still answers the rest when one check breaks", async () => {
    const { by } = await check({ buckets: null });
    expect(by.buckets.status).toBe("unknown");
    expect(by.admins.status).toBe("done");
  });
});
