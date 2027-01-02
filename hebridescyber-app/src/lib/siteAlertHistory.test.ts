import { beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ email: vi.fn(), slack: vi.fn(), teams: vi.fn(), keep: vi.fn() }));
vi.mock("./chatWaiting", async (orig) => ({ ...(await orig<typeof import("./chatWaiting")>()), keepChatAlert: m.keep }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: m.email }));
vi.mock("./slack", async (orig) => ({ ...(await orig<typeof import("./slack")>()), sendSlackNotice: m.slack }));
vi.mock("./msTeams", async (orig) => ({ ...(await orig<typeof import("./msTeams")>()), sendTeamsNotice: m.teams }));

import type { SupabaseClient } from "@supabase/supabase-js";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";
import { deliverNotice } from "./attackSurfaceMonitor";
import { loadSiteAlertHistory } from "./siteAlertHistory";
import { slackNoticeMessage } from "./slack";

const client = (db: FakeDb) => db as unknown as SupabaseClient;
const NOW = new Date("2026-12-25T12:00:00Z");
const HOOK = "https://hooks.slack.com/services/T0/B0/secret";
const owner = { ownerId: "me", plan: "agency", status: "active", isAdmin: false, slackWebhookUrl: HOOK, teamsWebhookUrl: null };
const notice = { kind: "dns_changes" as const, subject: "s", html: "h", title: "DNS records changed for shop.test", lines: ["x"], dashboardUrl: "https://x.test" };
const row = (o: Record<string, unknown>) => ({ owner: "me", action: "site_alert.sent", created_at: "2026-12-20T00:00:00Z", metadata: { kind: "dns_changes", title: "DNS records changed for shop.test", channels: ["email"], failed: [] }, ...o });

beforeEach(() => {
  m.email.mockReset().mockResolvedValue({ ok: true });
  m.slack.mockReset().mockResolvedValue(undefined);
  m.keep.mockReset().mockResolvedValue(undefined);
});

describe("a channel that doesn't take it", () => {
  const db = () => client(fakeDb({ audit_logs: [], subscriptions: [{ owner: "me" }] }));
  beforeEach(() => {
    m.slack.mockRejectedValue(new Error("Slack responded 503"));
  });

  it("keeps the alert to send again once another channel has it", async () => {
    await deliverNotice(db(), owner, "a@shop.test", notice);
    expect(m.keep).toHaveBeenCalledExactlyOnceWith(expect.anything(), "me", "slack", slackNoticeMessage(notice.title, notice.lines, notice.dashboardUrl));
  });

  it("doesn't keep one nobody got, as the next run sends it again", async () => {
    await deliverNotice(db(), owner, null, notice);
    expect(m.keep).not.toHaveBeenCalled();
  });

  it("keeps one nobody got when there is no next run", async () => {
    await deliverNotice(db(), owner, null, { ...notice, retried: false });
    expect(m.keep).toHaveBeenCalledTimes(1);
  });
});

describe("recording what was sent", () => {
  it("records the alert, where it went and where it didn't, without the error's words", async () => {
    const db = fakeDb({ audit_logs: [], subscriptions: [{ owner: "me" }] });
    m.slack.mockRejectedValue(new Error(`post to ${HOOK} failed`));
    expect((await deliverNotice(client(db), owner, "a@shop.test", notice)).delivered).toBe(true);
    expect(db.tables.audit_logs).toEqual([
      expect.objectContaining({ owner: "me", actor: null, action: "site_alert.sent", metadata: { kind: "dns_changes", title: notice.title, channels: ["email"], failed: ["slack"] } }),
    ]);
    expect(JSON.stringify(db.tables.audit_logs)).not.toContain("secret");
  });

  it("records one nobody got as failed", async () => {
    const db = fakeDb({ audit_logs: [] });
    expect((await deliverNotice(client(db), { ...owner, slackWebhookUrl: null }, null, notice)).delivered).toBe(false);
    expect(db.tables.audit_logs).toEqual([expect.objectContaining({ action: "site_alert.failed", metadata: { kind: "dns_changes", title: notice.title, channels: [], failed: ["email"] } })]);
  });
});

describe("loadSiteAlertHistory", () => {
  it("lists the account's own alerts from the last 90 days, newest first", async () => {
    const db = fakeDb({
      audit_logs: [
        row({ created_at: "2026-12-01T00:00:00Z" }),
        row({ created_at: "2026-12-24T00:00:00Z", metadata: { kind: "certificates", title: "Cert", channels: ["email", "carrier pigeon"], failed: ["slack"] } }),
        row({ owner: "them" }),
        row({ created_at: "2026-08-01T00:00:00Z" }),
        row({ action: "scan.completed" }),
      ],
    });
    expect(await loadSiteAlertHistory(client(db), "me", NOW)).toEqual({
      ok: true,
      entries: [
        { at: "2026-12-24T00:00:00Z", kind: "certificates", title: "Cert", sent: true, channels: ["email"], failed: ["slack"] },
        { at: "2026-12-01T00:00:00Z", kind: "dns_changes", title: "DNS records changed for shop.test", sent: true, channels: ["email"], failed: [] },
      ],
    });
  });

  it("shows an alert we keep failing to send once, with its latest try", async () => {
    const failed = (at: string) => row({ action: "site_alert.failed", created_at: at, metadata: { kind: "dns_changes", title: "T", channels: [], failed: ["email"] } });
    const got = await loadSiteAlertHistory(client(fakeDb({ audit_logs: [failed("2026-12-10T00:00:00Z"), failed("2026-12-11T00:00:00Z")] })), "me", NOW);
    expect(got.ok && got.entries.map((e) => [e.at, e.sent])).toEqual([["2026-12-11T00:00:00Z", false]]);
  });

  it("keeps apart failures that were different alerts", async () => {
    const at = (action: string, day: string, over = {}) => row({ action, created_at: `2026-12-${day}T00:00:00Z`, metadata: { kind: "dns_changes", title: "T", channels: [], failed: ["email"], ...over } });
    const days = async (...rows: ReturnType<typeof row>[]) => {
      const got = await loadSiteAlertHistory(client(fakeDb({ audit_logs: rows })), "me", NOW);
      return got.ok && got.entries.map((e) => e.at.slice(8, 10));
    };
    expect(await days(at("site_alert.failed", "03"), at("site_alert.sent", "05"), at("site_alert.failed", "09"))).toEqual(["09", "05", "03"]); // one got through in between
    expect(await days(at("site_alert.failed", "03", { retried: false }), at("site_alert.failed", "09", { retried: false }))).toEqual(["09", "03"]); // never tried again
  });

  it("survives an entry it doesn't recognise, and never calls a failed read an empty history", async () => {
    const db = fakeDb({ audit_logs: [row({ metadata: null })] });
    expect(await loadSiteAlertHistory(client(db), "me", NOW)).toMatchObject({ ok: true, entries: [{ kind: null, title: "An alert about your sites", channels: [], failed: [] }] });
    db.failing.audit_logs = { message: "down" };
    expect(await loadSiteAlertHistory(client(db), "me", NOW)).toEqual({ ok: false, error: "down" });
  });
});
