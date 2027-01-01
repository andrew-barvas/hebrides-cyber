// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const { send } = vi.hoisted(() => ({ send: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail: send }));
import { browserHash, checkSignIn, deleteOldSignInChecks, sweepSignIns } from "./signInChecks";

const HOME = "h".repeat(43);
const OTHER = "o".repeat(43);
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";
const at = new Date("2026-12-31T21:05:00Z");
const signIn = (session: string) => ({ session, userId: "u1", signedIn: at, userAgent: CHROME });
let db: MemoryDb;
beforeEach(() => {
  send.mockReset().mockResolvedValue({ ok: true });
  db = memoryDb({ users: [{ id: "u1", email: "sam@example.test" }, { id: "u2", email: "jo@example.test" }], sign_in_checks: [], notices: [], audit_logs: [] });
});

describe("a sign-in from a browser", () => {
  it("is quiet for the first, and for one we know", async () => {
    expect(await checkSignIn(db.client, signIn("s1"), HOME)).toBe("first");
    expect(await checkSignIn(db.client, signIn("s2"), HOME)).toBe("known");
    expect(send).not.toHaveBeenCalled();
  });

  it("emails the person once about a new one, even when it says it is the same kind of browser", async () => {
    await checkSignIn(db.client, signIn("s1"), HOME);
    expect(await checkSignIn(db.client, signIn("s2"), OTHER)).toBe("told");
    expect(await checkSignIn(db.client, signIn("s2"), OTHER)).toBe("done");
    expect(await checkSignIn(db.client, signIn("s3"), OTHER)).toBe("known");
    expect(send).toHaveBeenCalledOnce();
    const mail = send.mock.calls[0][0];
    expect(mail).toMatchObject({ to: "sam@example.test", subject: "New sign-in to your account" });
    expect(mail.html).toContain("31 December 2026");
    expect(mail.html).toContain("Chrome on Windows");
    expect(mail.html).not.toContain("hasn't opened our website");
    expect(db.rows("notices")).toMatchObject([{ person: "u1", kind: "new-sign-in", path: "/account" }]);
    expect(db.rows("audit_logs")).toMatchObject([{ action: "session.new_browser", owner: "u1", metadata: { device: "Chrome on Windows" } }]);
  });

  it("doesn't take a browser someone else uses as theirs", async () => {
    await checkSignIn(db.client, signIn("s1"), HOME);
    await checkSignIn(db.client, { ...signIn("s2"), userId: "u2" }, OTHER);
    expect(await checkSignIn(db.client, signIn("s3"), OTHER)).toBe("told");
    expect(browserHash("u1", HOME)).not.toBe(browserHash("u2", HOME));
    expect(JSON.stringify(db.rows("sign_in_checks"))).not.toContain(HOME);
  });

  it("is tried again when the email doesn't go", async () => {
    await checkSignIn(db.client, signIn("s1"), HOME);
    send.mockResolvedValueOnce({ ok: false });
    await expect(checkSignIn(db.client, signIn("s2"), OTHER)).rejects.toThrow("wasn't accepted");
    expect(db.rows("notices")).toEqual([]);
    expect(await checkSignIn(db.client, signIn("s2"), OTHER)).toBe("told");
  });

  it("isn't taken as known when earlier ones can't be read", async () => {
    db.fail({ table: "sign_in_checks", op: "select", message: "down" });
    await expect(checkSignIn(db.client, signIn("s1"), HOME)).rejects.toThrow("down");
    expect(db.rows("sign_in_checks")).toEqual([]);
  });
});

describe("the sweep", () => {
  const sweep = (data: unknown, error: unknown = null) => sweepSignIns({ from: db.client.from, rpc: async () => ({ data, error }) } as never);
  const row = { session_id: "s9", user_id: "u1", signed_in: at.toISOString(), user_agent: "curl/8", stopped: true };

  it("tells the person about a sign-in that never opened our site, once", async () => {
    await checkSignIn(db.client, signIn("s1"), HOME);
    expect(await sweep([row])).toEqual({ told: 1, errors: [] });
    expect(await sweep([row])).toEqual({ told: 0, errors: [] });
    const { html } = send.mock.calls[0][0];
    for (const said of ["hasn't opened our website", "hasn't passed your two-factor check", "We couldn't tell"]) expect(html).toContain(said);
    // It opens our site after all: no second email, then or next time.
    expect(await checkSignIn(db.client, signIn("s9"), OTHER)).toBe("done");
    expect(await checkSignIn(db.client, signIn("s10"), OTHER)).toBe("known");
    expect(send).toHaveBeenCalledOnce();
  });

  it("does nothing before the migration, and names nobody when it fails", async () => {
    expect(await sweep(null, { code: "PGRST202", message: "no function" })).toEqual({ told: 0, errors: [] });
    await expect(sweep(null, { code: "57014", message: "timeout" })).rejects.toThrow("timeout");
    await checkSignIn(db.client, signIn("s1"), HOME);
    send.mockRejectedValue(new Error("no mailbox sam@example.test"));
    const { errors } = await sweep([row]);
    expect(errors).toHaveLength(1);
    expect(errors[0]).not.toContain("sam@");
  });
});

it("forgets browsers after a year", async () => {
  db.rows("sign_in_checks").push({ id: "a", session_id: "old", user_id: "u1", seen_at: "2025-12-01T00:00:00Z" }, { id: "b", session_id: "new", user_id: "u1", seen_at: "2026-12-01T00:00:00Z" });
  expect((await deleteOldSignInChecks(db.client, at)).error).toBeNull();
  expect(db.rows("sign_in_checks").map((r) => r.session_id)).toEqual(["new"]);
});
