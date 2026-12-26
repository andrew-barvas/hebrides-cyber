// The job runs in this public repo's Actions, whose logs anyone can read: it
// must never print a customer's domain or email address.
import { describe, it, expect, vi, afterEach } from "vitest";

const DOMAIN = "harbour-bakery.co.uk";
const EMAIL = "owner@harbour-bakery.co.uk";
const DAY_MS = 86_400_000;

const m = vi.hoisted(() => ({ verify: vi.fn(), send: vi.fn(), audit: vi.fn(), db: { current: null as unknown } }));
vi.mock("../lib/scriptSupabase", () => ({ createScriptSupabase: () => m.db.current }));
vi.mock("../lib/ownership", () => ({ verifyDomain: m.verify }));
vi.mock("../lib/audit", () => ({ logAuditEvent: m.audit }));
vi.mock("../lib/email", async (original) => ({ ...(await original<typeof import("../lib/email")>()), sendEmail: m.send }));

let exit: ReturnType<typeof vi.spyOn>;
let updates: Array<Record<string, unknown>> = [];
function fakeDb(rows: unknown[], email: string | null) {
  return {
    from: (table: string) => {
      const b: Record<string, unknown> = {};
      for (const name of ["select", "not", "is", "gte", "lte", "order", "eq"]) b[name] = () => b;
      b.update = (patch: Record<string, unknown>) => (updates.push(patch), b);
      b.range = async () => ({ data: rows, error: null });
      b.maybeSingle = async () => ({ data: table === "users" ? { email } : null, error: null });
      b.then = (resolve: (v: unknown) => void) => resolve({ error: null });
      return b;
    },
  };
}

const row = (id: string, daysLeft: number) => ({
  id,
  owner: "o1",
  domain: DOMAIN,
  token: "tok",
  verified_at: "2026-09-01T00:00:00Z",
  expires_at: new Date(Date.now() + daysLeft * DAY_MS).toISOString(),
  last_checked_at: null,
  expiry_notice_stage: null,
});

async function run(rows: unknown[], email: string | null): Promise<string> {
  const lines: string[] = [];
  for (const level of ["log", "warn", "error"] as const) {
    vi.spyOn(console, level).mockImplementation((...args: unknown[]) => {
      lines.push(args.map(String).join(" "));
    });
  }
  exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
  m.db.current = fakeDb(rows, email);
  vi.resetModules();
  await import("./reverify-domains");
  await vi.waitFor(() => expect(lines.join("\n")).toContain("checked,"));
  return lines.join("\n");
}

describe("reverify-domains", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    m.verify.mockReset();
    m.send.mockReset();
    updates = [];
  });

  it("leaves a refused notice to be sent the next day, and fails the run", async () => {
    m.verify.mockResolvedValue({ verified: false });
    m.send.mockResolvedValue({ ok: false, error: "refused" });
    await run([row("v1", 2)], EMAIL);
    expect(updates.at(-1)).toEqual({ expiry_notice_stage: null });
    await vi.waitFor(() => expect(exit).toHaveBeenCalledWith(1));
  });

  it("never logs a customer's domain or email, whatever happens to the row", async () => {
    m.verify
      .mockResolvedValueOnce({ verified: true })
      .mockResolvedValueOnce({ verified: false })
      .mockRejectedValueOnce(new Error(`Could not resolve hostname: ${DOMAIN}`));
    m.send.mockResolvedValue({ ok: false, error: `can't send to ${EMAIL}` });
    const output = await run([row("v1", 10), row("v2", 2), row("v3", -1)], EMAIL);
    expect(output).toContain("v1: renewed");
    expect(output).toContain("v2: not found, notice t3");
    expect(output).toContain("v3: not found, notice expired");
    expect(output).not.toContain(DOMAIN);

    m.verify.mockResolvedValue({ verified: false });
    expect(await run([row("v4", 10)], null)).not.toContain(DOMAIN);
  });

  it("emails the owner, naming the domain there", async () => {
    m.verify.mockResolvedValue({ verified: false });
    m.send.mockResolvedValue({ ok: true });
    const output = await run([row("v1", 2)], EMAIL);
    expect(m.send).toHaveBeenCalledWith(expect.objectContaining({ to: EMAIL, subject: expect.stringContaining(DOMAIN) }));
    expect(output).toContain("1 notice(s) sent");
  });
});
