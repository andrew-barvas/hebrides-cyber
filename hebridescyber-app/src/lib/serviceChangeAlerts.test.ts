import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const { sendEmailMock } = vi.hoisted(() => ({ sendEmailMock: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: sendEmailMock }));

import { sendServiceChangeAlerts } from "./serviceChangeAlerts";

const ports = (...n: number[]) => ({ status: "checked", openPorts: n.map((port) => ({ port, service: "MySQL<b>", risk: "high", reason: "" })), riskyPorts: [] });
type Reply = { data: unknown; error: { message: string } | null };
let replies: Record<string, Reply>;
let asked: Array<[string, string, unknown[]]>;
const db = {
  from: (table: string) => {
    const q: Record<string, unknown> = {};
    for (const m of ["select", "eq", "neq", "lt", "or", "in", "order", "limit"]) q[m] = (...args: unknown[]) => (asked.push([table, m, args]), q);
    q.maybeSingle = async () => (table === "scans" ? { data: { created_at: "2026-12-24T00:00:00Z" }, error: null } : done());
    const done = async () => replies[table] ?? { data: [], error: null };
    q.then = (ok: (r: Reply) => unknown) => done().then(ok);
    return q;
  },
} as unknown as SupabaseClient;

beforeEach(() => {
  asked = [];
  sendEmailMock.mockReset().mockResolvedValue({ ok: true });
  replies = {
    scans: { data: [{ id: "s0", target_url: "https://shop.test", created_at: "2026-12-20T00:00:00Z" }], error: null },
    scan_results: { data: [{ scan_id: "s0", ports: ports(443) }], error: null },
    subscriptions: { data: { plan: "basic", status: "active" }, error: null },
    users: { data: { email: "a@shop.test", is_admin: false }, error: null },
  };
});
const run = (results: Record<string, unknown>) => sendServiceChangeAlerts(db, "o1", "s1", "https://shop.test", results, { siteUrl: "https://www.example.test" });

describe("sendServiceChangeAlerts", () => {
  it("emails about a service no recent scan saw, and escapes what the site told us", async () => {
    expect(await run({ ports: ports(443, 3306) })).toMatchObject({ delivered: true, errors: [] });
    const mail = sendEmailMock.mock.calls[0][0];
    expect(mail.to).toBe("a@shop.test");
    expect(mail.subject).toBe("New service or software seen on shop.test");
    expect(mail.html).toContain("Port 3306 (MySQL&lt;b&gt;)");
    expect(mail.html).toContain("https://www.example.test/dashboard/assets/changes");
  });

  it("says nothing when nothing is new, on a first scan, or when this scan's check failed", async () => {
    await run({ ports: ports(443) });
    await run({ ports: { status: "error", note: "x" } });
    replies.scans = { data: [], error: null };
    await run({ ports: ports(443, 3306) });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("compares only with scans that started before this one", async () => {
    await run({ ports: ports(443, 3306) });
    expect(asked).toContainEqual(["scans", "lt", ["created_at", "2026-12-24T00:00:00Z"]]);
  });

  it("compares a deep scan with the last deep one, however many quick scans came since", async () => {
    const deep = (...n: number[]) => ({ status: "completed", ports: n.map((port) => ({ port, service: "db" })) });
    const ids = ["q1", "q2", "q3", "q4", "q5", "d1"];
    replies.scans = { data: ids.map((id) => ({ id, target_url: "https://shop.test", created_at: "2026-12-20T00:00:00Z" })), error: null };
    replies.scan_results = { data: ids.map((id) => ({ scan_id: id, ports: ports(443), ...(id === "d1" ? { networkExposure: deep(443, 9000) } : {}) })), error: null };
    expect((await run({ ports: ports(443), networkExposure: deep(443, 9000, 9999) })).seen?.ports.map((p) => p.port)).toEqual([9999]);
  });

  it("ignores another site whose address merely looks alike", async () => {
    replies.scans = { data: [{ id: "s0", target_url: "https://shop.test:x", created_at: "2026-12-20T00:00:00Z" }], error: null };
    await run({ ports: ports(443, 3306) });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("sends nothing when the owner switched this alert off", async () => {
    replies.subscriptions = { data: { plan: "basic", status: "active", alerts_off: ["new_services"] }, error: null };
    await run({ ports: ports(443, 3306) });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("sends nothing without an active plan", async () => {
    replies.subscriptions = { data: { plan: "basic", status: "cancelled" }, error: null };
    await run({ ports: ports(443, 3306) });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it.each(["scans", "scan_results", "subscriptions"])("never guesses or throws when %s can't be read", async (table) => {
    replies[table] = { data: null, error: { message: "down" } };
    const r = await run({ ports: ports(443, 3306) });
    expect(r.errors[0]).toContain("down");
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  const cert = (issuer: string) => ({ status: "checked", certificateExpiresAt: "2027-01-01T00:00:00Z", certFingerprint: issuer, issuer });
  const before = (...issuers: string[]) => {
    replies.scans = { data: issuers.map((_, n) => ({ id: `s${n}`, target_url: "https://shop.test", created_at: "2026-12-20T00:00:00Z" })), error: null };
    replies.scan_results = { data: issuers.map((i, n) => ({ scan_id: `s${n}`, tls: cert(i) })), error: null };
  };

  it("emails when the certificate comes from an issuer no recent scan saw", async () => {
    before("Let's Encrypt", "Google Trust Services");
    expect(await run({ tls: cert("Odd CA <x>") })).toMatchObject({ delivered: true, issuer: { now: "Odd CA <x>", before: "Let's Encrypt" }, errors: [] });
    const mail = sendEmailMock.mock.calls[0][0];
    expect(mail.subject).toBe("The certificate on shop.test comes from a new issuer");
    expect(mail.html).toContain("Odd CA &lt;x&gt;");
    expect(mail.html).toContain("Let's Encrypt");
  });

  it("isn't fooled by an issuer that alternates, or the same one spelled differently", async () => {
    before("Let's Encrypt", "Google Trust Services LLC", "DigiCert Inc");
    for (const same of ["Let's Encrypt", "Google Trust Services", "DigiCert, Inc."]) await run({ tls: cert(same) });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("says nothing about an issuer it can't compare or read", async () => {
    replies.scan_results = { data: [{ scan_id: "s0", tls: { status: "error" } }], error: null };
    await run({ tls: cert("Odd CA") });
    before("Let's Encrypt");
    await run({ tls: { status: "error" } });
    await run({ tls: cert("unknown") });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  const at = (...ips: string[]) => ({ ips });
  const seenAt = (...scans: string[][]) => {
    replies.scans = { data: scans.map((_, n) => ({ id: `s${n}`, target_url: "https://shop.test", created_at: "2026-12-20T00:00:00Z" })), error: null };
    replies.scan_results = { data: scans.map((ips, n) => ({ scan_id: `s${n}`, ...at(...ips) })), error: null };
  };

  it("emails when a site that stayed put answers from another network", async () => {
    seenAt(["203.0.113.4"], ["203.0.44.9", "198.51.100.1"]);
    expect(await run(at("192.0.2.1"))).toMatchObject({ delivered: true, address: { now: ["192.0.2.1"], before: ["203.0.113.4"] } });
    expect(sendEmailMock.mock.calls[0][0].subject).toBe("shop.test now answers from a different network");
  });

  it("isn't put off by an older deep scan it only reads for its ports", async () => {
    const deep = { networkExposure: { status: "completed", ports: [{ port: 443, service: "https" }] } };
    seenAt(...Array.from({ length: 5 }, () => ["203.0.113.4"]), ["198.51.100.1"]);
    const results = replies.scan_results.data as Array<Record<string, unknown>>;
    results.forEach((r, n) => (r.tls = cert(n === 5 ? "Odd CA" : "Let's Encrypt")));
    Object.assign(results[5], deep);
    const seen = await run({ ...at("192.0.2.1"), ...deep, tls: cert("Odd CA") });
    expect(seen.address?.now).toEqual(["192.0.2.1"]);
    expect(seen.issuer?.now).toBe("Odd CA");
  });

  it("says nothing about an address when it can't tell a move from normal behaviour", async () => {
    seenAt(["203.0.113.4"], ["203.0.113.4"]);
    await run(at("203.0.9.9")); // same network
    await run(at("192.0.2.1", "203.0.113.4")); // one more address
    await run({}); // not read
    seenAt(["203.0.113.4"]); // too little history
    await run(at("192.0.2.1"));
    seenAt(["203.0.113.4"], ["198.51.100.1"]); // moves about by design
    await run(at("192.0.2.1"));
    expect(sendEmailMock).not.toHaveBeenCalled();
    seenAt(["203.0.113.4"], ["203.0.113.4"]);
    replies.subscriptions = { data: { plan: "basic", status: "active", alerts_off: ["dns_changes"] }, error: null };
    await run(at("192.0.2.1"));
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("sends the issuer and the service alerts apart, each under its own switch", async () => {
    replies.scan_results = { data: [{ scan_id: "s0", ports: ports(443), tls: cert("Let's Encrypt") }], error: null };
    await run({ ports: ports(443, 3306), tls: cert("Odd CA") });
    expect(sendEmailMock).toHaveBeenCalledTimes(2);
    sendEmailMock.mockClear();
    replies.subscriptions = { data: { plan: "basic", status: "active", alerts_off: ["certificates"] }, error: null };
    await run({ ports: ports(443, 3306), tls: cert("Odd CA") });
    expect(sendEmailMock.mock.calls.map((c) => c[0].subject)).toEqual(["New service or software seen on shop.test"]);
  });

  it("reports a failed delivery", async () => {
    sendEmailMock.mockResolvedValue({ ok: false, error: "smtp" });
    expect(await run({ ports: ports(443, 3306) })).toMatchObject({ delivered: false, errors: ["email failed: smtp"] });
  });
});
