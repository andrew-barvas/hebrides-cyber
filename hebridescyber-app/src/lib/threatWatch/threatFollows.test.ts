// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "./testDb";
import { confirmFollow, MAX_EMAILS_A_DAY, MAX_FOLLOWS, requestFollow, runThreatFollows, stopFollow } from "./threatFollows";
import type { ListItem } from "./vulnFilter";

const NOW = new Date("2026-12-27T10:00:00Z");
const later = (hours: number) => new Date(NOW.getTime() + hours * 3_600_000);
const item = (n: number, over: Partial<ListItem> = {}): ListItem => ({ key: `CVE-2026-${n}`, href: `/threats/cve-2026-${n}`, cves: [`CVE-2026-${n}`], vendor: "Cisco", product: "Cisco Widget", name: "Widget flaw", kind: "other", date: "2026-12-26", exploited: false, ransomware: false, critical: true, score: 9.8, cwes: [], epss: null, sources: ["nvd"], ...over });
const follow = (n: number, over: Record<string, unknown> = {}) => ({ id: `f${String(n).padStart(3, "0")}`, email: `p${n}@example.test`, query: "?vendor=Cisco", token: `tok${n}`, seen: [], confirmed_at: NOW.toISOString(), emailed_at: null, created_at: NOW.toISOString(), ...over });

let db: MemoryDb;
let items: ListItem[] | null;
const send = vi.fn();
const load = vi.fn();
beforeEach(() => {
  db = memoryDb({ threat_follows: [] });
  db.setNow(NOW.toISOString());
  items = [item(1)];
  send.mockReset().mockResolvedValue({ ok: true });
  load.mockReset().mockImplementation(async () => ({ ok: true, value: items }));
});
const opts = (at = NOW) => ({ load, now: at, sendEmail: send, siteUrl: "https://www.example.test" });
const ask = (email = "Ann@Example.test ", query = "?vendor=Cisco&days=7") => requestFollow(db.client, email, query, opts());
const run = (at = NOW, dryRun = false) => runThreatFollows(db.client, { ...opts(at), dryRun });
const rows = () => db.rows("threat_follows");

describe("asking to follow", () => {
  it("sends one confirmation to the address, and starts nothing by itself", async () => {
    expect(await ask()).toBe("ok");
    expect(rows()).toMatchObject([{ email: "ann@example.test", query: "?vendor=Cisco", seen: ["CVE-2026-1"] }]);
    expect(rows()[0].confirmed_at ?? null).toBeNull();
    const mail = send.mock.calls[0][0];
    expect(mail.to).toBe("ann@example.test");
    expect(mail.html).toContain("https://www.example.test/threats/follow#confirm=");
    items = [item(2), item(1)];
    send.mockClear();
    expect(await run(later(24))).toMatchObject({ following: 0, emailsSent: 0 });
    expect(send).not.toHaveBeenCalled();
  });

  it("answers the same, and sends nothing, for one already followed or too many", async () => {
    rows().push(follow(1, { email: "ann@example.test" }));
    expect(await ask()).toBe("ok");
    for (let i = 2; i <= MAX_FOLLOWS; i++) rows().push(follow(i, { email: "ann@example.test", query: `?q=thing${i}` }));
    expect(await ask("ann@example.test", "?q=onemore")).toBe("ok");
    expect(rows()).toHaveLength(MAX_FOLLOWS);
    expect(send).not.toHaveBeenCalled();
  });

  it("sends the link again when the first one wasn't used", async () => {
    rows().push(follow(1, { email: "ann@example.test", confirmed_at: null }));
    expect(await ask()).toBe("ok");
    expect(send.mock.calls[0][0].html).toContain("#confirm=tok1");
    expect(rows()).toHaveLength(1);
  });

  it("refuses to follow everything, and throws when it couldn't be done", async () => {
    expect(await ask("ann@example.test", "?days=7")).toBe("empty");
    send.mockResolvedValue({ ok: false, error: "x" });
    await expect(ask()).rejects.toThrow("not sent");
    items = null;
    expect(await ask()).toBe("off");
  });
});

describe("the link", () => {
  it("starts the emails, and answers the same twice", async () => {
    rows().push(follow(1, { confirmed_at: null }));
    expect(await confirmFollow(db.client, "tok1", NOW)).toBe("?vendor=Cisco");
    expect(rows()[0].confirmed_at).toBe(NOW.toISOString());
    expect(await confirmFollow(db.client, "tok1", later(1))).toBe("?vendor=Cisco");
    expect(rows()[0].confirmed_at).toBe(NOW.toISOString());
    expect(await confirmFollow(db.client, "other", NOW)).toBeNull();
  });

  it("stops one thing, or everything that address follows and nobody else's", async () => {
    rows().push(follow(1), follow(2, { email: "p1@example.test", query: "?q=vpn" }), follow(3));
    await stopFollow(db.client, "tok1", false);
    expect(rows().map((r) => r.token)).toEqual(["tok2", "tok3"]);
    await stopFollow(db.client, "tok1", true);
    expect(rows()).toHaveLength(2);
    await stopFollow(db.client, "tok2", true);
    expect(rows().map((r) => r.token)).toEqual(["tok3"]);
  });
});

describe("the daily emails", () => {
  it("sends one email per address with only what's new, and how to stop", async () => {
    rows().push(follow(1, { seen: ["CVE-2026-1"] }), follow(2, { email: "p1@example.test", query: "?q=widget", seen: ["CVE-2026-1"] }));
    items = [item(2), item(1)];
    expect(await run()).toMatchObject({ following: 2, due: 1, emailsSent: 1 });
    expect(send).toHaveBeenCalledTimes(1);
    const mail = send.mock.calls[0][0];
    expect(mail.to).toBe("p1@example.test");
    expect(mail.html).toContain("/threats/cve-2026-2");
    expect(mail.html).not.toContain("/threats/cve-2026-1\"");
    expect(mail.html).toContain("https://www.example.test/threats/follow#stop=tok1");
    expect(mail.html).toContain("https://www.example.test/threats/follow#stop=tok2");
    expect(mail.html).not.toContain("saved-searches");
    expect(mail.headers).toEqual({ "List-Unsubscribe": "<https://www.example.test/api/threat-follows/stop?token=tok1&all=1>", "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" });
    items = [item(3), item(2), item(1)];
    expect((await run(later(4))).emailsSent).toBe(0);
    expect((await run(later(21))).emailsSent).toBe(1);
  });

  it("keeps what it couldn't send for next time", async () => {
    rows().push(follow(1));
    send.mockResolvedValueOnce({ ok: false, error: "refused" });
    expect(await run()).toMatchObject({ emailsSent: 0, errors: [expect.any(String)] });
    expect(rows()[0]).toMatchObject({ seen: [], emailed_at: null });
    expect((await run()).emailsSent).toBe(1);
  });

  it("stops at the day's limit across runs, and starts with whoever waited longest", async () => {
    for (let n = 1; n <= MAX_EMAILS_A_DAY + 2; n++) rows().push(follow(n, n <= 2 ? { emailed_at: later(-30).toISOString() } : {}));
    expect(await run()).toMatchObject({ emailsSent: MAX_EMAILS_A_DAY, waiting: 2 });
    expect(send.mock.calls.map((c) => c[0].to)).not.toContain("p1@example.test");
    expect(await run(later(6))).toMatchObject({ emailsSent: 0, waiting: 2 });
    expect((await run(later(25))).emailsSent).toBe(2);
  });

  it("deletes a request nobody confirmed after a week, and only that", async () => {
    rows().push(follow(1, { confirmed_at: null, created_at: later(-8 * 24).toISOString() }), follow(2, { confirmed_at: null }), follow(3, { created_at: later(-90 * 24).toISOString() }));
    expect((await run(NOW, true)).expired).toBe(0);
    expect((await run()).expired).toBe(1);
    expect(rows().map((r) => r.token)).toEqual(["tok2", "tok3"]);
  });

  it("says when it couldn't read, and names no address in what is logged", async () => {
    rows().push(follow(1));
    send.mockRejectedValueOnce(new Error("p1@example.test was refused"));
    expect(JSON.stringify((await run()).errors)).not.toContain("p1@example.test");
    load.mockResolvedValueOnce({ ok: false, error: "down" });
    expect((await run()).errors[0]).toContain("threat list");
    db.fail({ table: "threat_follows", op: "select", message: "down" });
    expect((await run()).errors.join()).toContain("who follows");
  });
});
