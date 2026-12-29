// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const m = vi.hoisted(() => ({ email: vi.fn(), slack: vi.fn(), teams: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail: m.email }));
vi.mock("./slack", () => ({ sendSlackNotice: m.slack }));
vi.mock("./msTeams", () => ({ sendTeamsNotice: m.teams }));
import { EVENT_TEXT, alertCustomer, listAlerts } from "./engagementAlerts";
import { STOP_EFFECT } from "./engagementStatus";

const ENG = { id: "e1", owner: "o1", reference: "ENG-1" };
let db: ReturnType<typeof fakeDb>;
const client = () => db as unknown as SupabaseClient;

beforeEach(() => {
  m.email.mockReset().mockResolvedValue({ ok: true });
  m.slack.mockReset().mockResolvedValue(undefined);
  m.teams.mockReset().mockResolvedValue(undefined);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  db = fakeDb({
    engagements: [{ id: "e1", chat_alerts: true }],
    users: [{ id: "o1", email: "owner@example.test", is_admin: false }],
    subscriptions: [{ owner: "o1", plan: "pro", status: "active", slack_webhook_url: "https://hooks.slack.example/x", ms_teams_webhook_url: "https://teams.example/x" }],
  });
});

describe("what we say a stop does", () => {
  it("ends the tests, while routine scans that only look carry on", async () => {
    expect(STOP_EFFECT).toMatch(/test still running on these systems ends within about half a minute/i);
    expect(STOP_EFFECT).toMatch(/routine scans.*only look.*carry on/i);
    expect(STOP_EFFECT).toMatch(/scan type is authorised testing/i);
    expect(EVENT_TEXT.stopped.detail).toContain(STOP_EFFECT);
    expect(EVENT_TEXT.stopped.detail).not.toMatch(/nothing new|anything still running/i);
  });
});

describe("telling the customer", () => {
  it("emails, posts to the channels they turned on, and records where it went", async () => {
    await alertCustomer(client(), ENG, "critical_finding", "f1");
    expect(m.email.mock.calls[0][0]).toMatchObject({ to: "owner@example.test", subject: "Engagement ENG-1: a critical finding needs you now" });
    expect(m.slack).toHaveBeenCalledOnce();
    expect(m.teams).toHaveBeenCalledOnce();
    expect(await listAlerts(client(), "e1")).toMatchObject({ ok: true, data: [{ event: "critical_finding", sent_to: ["email", "slack", "teams"] }] });
  });

  it("keeps chat quiet unless they turned it on, so a defence check isn't given away", async () => {
    db.tables.engagements[0].chat_alerts = false;
    await alertCustomer(client(), ENG, "testing_started");
    expect(m.email).toHaveBeenCalledOnce();
    expect(m.slack).not.toHaveBeenCalled();
    expect(m.teams).not.toHaveBeenCalled();
  });

  it("sends nothing for an event already told", async () => {
    db.failing.engagement_alerts = { code: "23505", message: "duplicate" };
    await alertCustomer(client(), ENG, "stopped");
    expect(m.email).not.toHaveBeenCalled();
    expect(m.slack).not.toHaveBeenCalled();
  });

  it("still emails when the record, the settings or one channel fails", async () => {
    db.failing.engagement_alerts = { message: "down" };
    await alertCustomer(client(), ENG, "stopped");
    expect(m.email).toHaveBeenCalledOnce();
    db.failing = { subscriptions: { message: "down" } };
    await alertCustomer(client(), ENG, "report_published", "1");
    expect(m.email).toHaveBeenCalledTimes(2);
    db.failing = {};
    m.slack.mockRejectedValue(new Error("gone"));
    await alertCustomer(client(), ENG, "report_published", "2");
    expect(db.tables.engagement_alerts.at(-1)?.sent_to).toEqual(["email", "teams"]);
  });

  it("records an alert that reached nobody, and never throws", async () => {
    m.email.mockResolvedValue({ ok: false, error: "no" });
    db.tables.subscriptions = [];
    await alertCustomer(client(), ENG, "stopped");
    expect(db.tables.engagement_alerts[0].sent_to).toEqual([]);
    await expect(alertCustomer({} as SupabaseClient, ENG, "stopped")).resolves.toBeUndefined();
    db.failing.engagement_alerts = { message: "down" };
    expect(await listAlerts(client(), "e1")).toMatchObject({ ok: false });
  });

  it("never names a system or a finding", () => {
    for (const { what, detail } of Object.values(EVENT_TEXT)) expect(`${what} ${detail}`).not.toMatch(/\$\{|CVE-|https?:/);
  });
});
