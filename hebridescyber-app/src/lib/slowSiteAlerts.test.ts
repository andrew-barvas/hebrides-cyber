import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const { sendEmailMock } = vi.hoisted(() => ({ sendEmailMock: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: sendEmailMock }));

import { sendSlowSiteAlert } from "./slowSiteAlerts";

type Reply = { data: unknown; error: { message: string } | null };
let replies: Record<string, Reply>;
const db = {
  from: (table: string) => {
    const q: Record<string, unknown> = {};
    const done = async () => replies[table] ?? { data: [], error: null };
    for (const m of ["select", "eq", "neq", "lt", "or", "in", "order", "limit", "insert"]) q[m] = () => q;
    q.maybeSingle = async () => (table === "scans" ? { data: { created_at: "2026-12-24T00:00:00Z" }, error: null } : done());
    q.then = (ok: (r: Reply) => unknown) => done().then(ok);
    return q;
  },
} as unknown as SupabaseClient;

const SITE = "https://shop.test/";
/** Newest first. The results come back in another order, as a database may send them. */
function earlier(times: Array<number | null>, url = SITE) {
  replies.scans = { data: times.map((_, i) => ({ id: `s${i}`, target_url: url, created_at: "2026-12-20T00:00:00Z" })), error: null };
  replies.scan_results = { data: times.map((t, i) => ({ scan_id: `s${i}`, largest: t })).reverse(), error: null };
}
beforeEach(() => {
  sendEmailMock.mockReset().mockResolvedValue({ ok: true });
  replies = {
    subscriptions: { data: { plan: "basic", status: "active", alerts_off: [] }, error: null },
    users: { data: { email: "a@shop.test", is_admin: false }, error: null },
  };
  earlier([4000, 1000, 1100, 900]);
});
const run = (largestPaintMs: number | null) =>
  sendSlowSiteAlert(db, "o1", "scan-9", SITE, { speed: { firstResponseMs: 100, firstPaintMs: 200, largestPaintMs, loadMs: 300, requests: 3, bytes: null }, accessibility: null, outside: null }, { siteUrl: "https://www.example.test" });

describe("sendSlowSiteAlert", () => {
  it("emails the owner with both times and a link to the scan", async () => {
    expect(await run(4200)).toEqual({ delivered: true, errors: [] });
    const mail = sendEmailMock.mock.calls[0][0];
    expect(mail.to).toBe("a@shop.test");
    expect(mail.subject).toBe("shop.test is loading more slowly");
    expect(mail.html).toContain("4.2 s");
    expect(mail.html).toContain("1.0 s");
    expect(mail.html).toContain("https://www.example.test/dashboard/scans/scan-9");
  });

  it("stays quiet when nothing changed, when it wasn't timed, and on old scans that weren't", async () => {
    await run(1000);
    await run(null);
    earlier([null, null, null, null, null]);
    await run(4200);
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("compares only visits to the same page of the site", async () => {
    earlier([4000, 1000, 1100, 900], "https://shop.test/basket");
    await run(4200);
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("can be switched off", async () => {
    replies.subscriptions = { data: { plan: "basic", status: "active", alerts_off: ["slow_site"] }, error: null };
    await run(4200);
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("reports a failed read instead of throwing: the scan is already complete", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    replies.scan_results = { data: null, error: { message: "down" } };
    expect((await run(4200)).errors).toHaveLength(1);
    expect(sendEmailMock).not.toHaveBeenCalled();
  });
});
