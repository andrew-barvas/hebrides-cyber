// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { clearAdvisoryCache } from "./publicAdvisories";
import { memoryDb, type MemoryDb } from "./testDb";
import { addSearch, listSearches, MAX_SEARCHES, runThreatSearches } from "./threatSearches";
import { describeSearch, savedQuery } from "./threatSearchText";
import type { ListItem } from "./vulnFilter";

const NOW = new Date("2026-12-25T10:00:00Z");
const later = (hours: number) => new Date(NOW.getTime() + hours * 3_600_000);
const item = (n: number, over: Partial<ListItem> = {}): ListItem => ({
  key: `CVE-2026-${n}`, href: `/threats/cve-2026-${n}`, cves: [`CVE-2026-${n}`], vendor: "Microsoft", product: "Microsoft Exchange Server", name: "Exchange flaw", kind: "code-execution", date: "2026-12-24", exploited: false, ransomware: false, critical: true, score: 9.8, cwes: [], epss: null, sources: ["msrc"], ...over,
});

let db: MemoryDb;
let items: ListItem[];
const send = vi.fn();
const load = vi.fn();
beforeEach(() => {
  clearAdvisoryCache();
  db = memoryDb({ threat_searches: [], users: [{ id: "u1", email: "one@example.test" }, { id: "u2", email: "two@example.test" }] });
  items = [item(1)];
  send.mockReset().mockResolvedValue({ ok: true });
  load.mockReset().mockImplementation(async () => ({ ok: true, value: items }));
});
const add = (query = "?q=exchange", owner = "u1") => addSearch(db.client, owner, query, { load, now: NOW });
const run = (at = NOW, dryRun = false) => runThreatSearches(db.client, { now: at, dryRun, load, sendEmail: send, siteUrl: "https://www.example.test" });

describe("savedQuery", () => {
  it("keeps what narrows the list, and drops the date range and the order", () => {
    expect(savedQuery("?q=exchange&days=7&sort=name&status=exploited&junk=1")).toBe("?q=exchange&status=exploited");
  });
  it("is null when nothing narrows it, so nobody is emailed about everything", () => {
    for (const q of ["", "?status=bogus", "?days=7", "?sort=name", "?q=%20", "?q=!!"]) expect(savedQuery(q), q).toBeNull();
  });
  it("says a search in words", () => {
    expect(describeSearch("?q=exchange&status=exploited&vendor=Microsoft&likelihood=10")).toBe('"exchange", being exploited, Microsoft, 10% or more likely to be attacked');
  });
});

describe("saving a search", () => {
  it("starts from what is listed now, so the first email is only what's new", async () => {
    expect(await add()).toMatchObject({ status: "ok", search: { query: "?q=exchange" } });
    expect((await run()).emailsSent).toBe(0);
    items = [item(2), item(1)];
    expect((await run()).emailsSent).toBe(1);
    const mail = send.mock.calls[0][0];
    expect(mail).toMatchObject({ to: "one@example.test", subject: "1 new threat matches your saved searches" });
    expect(mail.html).toContain("https://www.example.test/threats/cve-2026-2");
    expect(mail.html).not.toContain("cve-2026-1\"");
    expect(mail.html).toContain("haven&#39;t checked whether you use");
    expect(mail.html).toContain("https://www.example.test/threats#saved-searches");
  });

  it("refuses one that narrows nothing, a repeat, and too many", async () => {
    expect((await add("?days=7")).status).toBe("empty");
    await add();
    expect((await add("?q=exchange&days=1")).status).toBe("exists");
    for (let i = 1; i < MAX_SEARCHES; i++) await add(`?q=thing${i}`);
    expect((await add("?q=onemore")).status).toBe("full");
    expect(await listSearches(db.client, "u2")).toEqual([]);
  });

  it("says when only near spellings match, as those are never sent", async () => {
    expect(await add("?q=exchnage")).toMatchObject({ status: "ok", onlyClose: true });
    expect(await add("?q=exchange")).toMatchObject({ status: "ok", onlyClose: false });
    expect(await add("?q=notlisted")).toMatchObject({ status: "ok", onlyClose: false });
  });

  it("does nothing before its table exists", async () => {
    db.fail({ table: "threat_searches", op: "*", message: "no table", code: "42P01" });
    expect(await run()).toMatchObject({ skipped: "migration 142 is not applied", errors: [] });
  });

  it("saves nothing when the list can't be read, or the first email would hold all of it", async () => {
    load.mockResolvedValue({ ok: false, error: "down" });
    await expect(add()).rejects.toThrow(/down/);
    expect(db.rows("threat_searches")).toEqual([]);
  });
});

describe("the emails", () => {
  it("send each threat once, however many searches or runs it matches", async () => {
    await add();
    await add("?vendor=Microsoft");
    items = [item(2), item(1)];
    await run();
    await run(later(48));
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0][0].subject).toBe("1 new threat matches your saved searches");
    expect(send.mock.calls[0][0].html.match(/cve-2026-2"/g)).toHaveLength(1);
  });

  it("go out at most once a day, and hold what came since for the next one", async () => {
    await add();
    items = [item(2), item(1)];
    await run();
    items = [item(3), ...items];
    expect((await run(later(6))).emailsSent).toBe(0);
    expect((await run(later(24))).emailsSent).toBe(1);
    expect(send.mock.calls[1][0].html).toContain("cve-2026-3");
  });

  it("include one that starts to match later, such as when attackers begin to use it", async () => {
    await add("?status=exploited");
    items = [item(1, { exploited: true })];
    expect((await run()).emailsSent).toBe(1);
  });

  it("leave out near spellings, and our own page about a flaw they've had", async () => {
    await add("?q=exchnage");
    await add("?q=exchange");
    items = [item(2), item(1), item(9, { key: "exchange-flaw", href: "/threats/exchange-flaw", cves: ["CVE-2026-1"], sources: ["ours"] })];
    await run();
    expect(send.mock.calls[0][0].html).not.toContain("exchange-flaw");
    expect(send.mock.calls[0][0].html).not.toContain("exchnage");
  });

  it("are tried again after a failed send, and one person's failure doesn't stop the next", async () => {
    await add();
    await add("?q=exchange", "u2");
    items = [item(2), item(1)];
    send.mockResolvedValueOnce({ ok: false, error: "refused one@example.test" });
    const first = await run();
    expect(first.emailsSent).toBe(1);
    expect(first.errors).toHaveLength(1);
    expect(first.errors[0]).not.toContain("@");
    expect((await run(later(1))).emailsSent).toBe(1);
    expect(send.mock.calls.map((c) => c[0].to)).toEqual(["one@example.test", "two@example.test", "one@example.test"]);
  });

  it("aren't sent when that can't be recorded first, so nobody gets the same one every few hours", async () => {
    await add();
    items = [item(2), item(1)];
    db.fail({ table: "threat_searches", op: "update", message: "down" });
    const out = await run();
    expect(send).not.toHaveBeenCalled();
    expect(out.errors).toHaveLength(1);
  });

  it("send and record nothing on a dry run, when the list can't be read, or when it's switched off", async () => {
    await add();
    items = [item(2), item(1)];
    expect(await run(NOW, true)).toMatchObject({ emailsSent: 0, due: 1 });
    load.mockResolvedValue({ ok: false, error: "down" });
    expect((await run()).errors).toEqual(["Could not read the threat list: down"]);
    load.mockResolvedValue({ ok: true, value: null });
    expect((await run()).skipped).toMatch(/off/);
    expect(send).not.toHaveBeenCalled();
    expect(db.rows("threat_searches")[0].emailed_at ?? null).toBeNull();
  });

  it("count and say what a long list leaves out, and keep other people's text harmless", async () => {
    await add('?q=exchange');
    items = [...Array.from({ length: 14 }, (_, i) => item(i + 20, { name: "<b>x</b>" })), item(1)];
    await run();
    const { html, subject } = send.mock.calls[0][0];
    expect(subject).toBe("14 new threats match your saved searches");
    expect(html).toContain("and 4 more");
    expect(html).not.toContain("<b>x</b>");
  });
});
