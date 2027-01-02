import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const { emailMock } = vi.hoisted(() => ({ emailMock: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: emailMock }));

import { sendTracked } from "./chatAlertHealth";
import { KEEP_DAYS, MAX_A_RUN, deleteExpiredChatAlerts, dropChatAlert, dropChatAlerts, keepChatAlert, sendWaitingChatAlerts, sentLate } from "./chatWaiting";
import { teamsNoticeMessage } from "./msTeams";
import { slackNoticeMessage } from "./slack";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const SLACK = "https://hooks.slack.com/services/T00/B00/xyz";
const TEAMS = "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x";
const NOW = new Date("2027-01-02T15:00:00Z");
const note = (title: string) => slackNoticeMessage(title, ["a line"], "https://x.test/dashboard");

let db: MemoryDb;
let client: SupabaseClient;
const fetchMock = vi.fn();
const waiting = () => db.tables.chat_waiting ?? [];
const failures = () => db.tables.chat_alert_failures ?? [];
const posted = () => fetchMock.mock.calls.map(([url, init]) => ({ url: url as string, text: (init as { body: string }).body }));
const answer = (status: number) => fetchMock.mockImplementation(async () => new Response(null, { status }));
const keep = (title: string, topic?: string) => keepChatAlert(client, "o1", "slack", note(title), topic);

beforeEach(() => {
  vi.useFakeTimers({ now: NOW, toFake: ["Date"] });
  db = memoryDb({
    users: [{ id: "o1", email: "owner@example.com" }, { id: "o2", email: "two@example.com" }],
    subscriptions: [{ owner: "o1", slack_webhook_url: SLACK, ms_teams_webhook_url: TEAMS }, { owner: "o2", slack_webhook_url: SLACK, ms_teams_webhook_url: null }],
  });
  client = db.client as unknown as SupabaseClient;
  emailMock.mockReset().mockResolvedValue({ ok: true });
  fetchMock.mockReset();
  answer(200);
  vi.stubGlobal("fetch", fetchMock);
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("keeping an alert", () => {
  it("keeps the message itself for a few days", async () => {
    await keep("New hostnames");
    expect(waiting()).toMatchObject([{ owner: "o1", channel: "slack", message: note("New hostnames"), attempts: 1, expires_at: new Date(NOW.getTime() + KEEP_DAYS * 86_400_000).toISOString() }]);
  });

  it("keeps the same message once, and different ones apart", async () => {
    await keep("One");
    await keep("One");
    await keep("Two");
    expect(waiting()).toHaveLength(2);
  });

  it("keeps only the latest word on a topic", async () => {
    await keep("a.test is down", "uptime:a.test");
    await keep("a.test is back up", "uptime:a.test");
    await keep("b.test is down", "uptime:b.test");
    expect(waiting().map((r) => (r.message as { text: string }).text.split("\n")[0])).toEqual(["*a.test is back up*", "*b.test is down*"]);
  });

  it("forgets a topic once something newer was posted about it, and a channel once it's removed", async () => {
    await keep("a.test is down", "uptime:a.test");
    await keep("Other");
    await dropChatAlert(client, "o1", "slack", "uptime:a.test");
    expect(waiting()).toHaveLength(1);
    await keepChatAlert(client, "o1", "teams", teamsNoticeMessage("T", [], "https://x.test"));
    expect(await dropChatAlerts(client, "o1", "slack")).toBeNull();
    expect(waiting()).toMatchObject([{ channel: "teams" }]);
  });

  it("never throws: the alert it follows has already been dealt with", async () => {
    const broken = { from: () => { throw new Error("database down"); } } as unknown as SupabaseClient;
    await expect(keepChatAlert(broken, "o1", "slack", note("x"))).resolves.toBeUndefined();
    await expect(dropChatAlert(broken, "o1", "slack", "t")).resolves.toBeUndefined();
    expect(console.error).toHaveBeenCalledTimes(2);
  });
});

describe("sending what is waiting", () => {
  it("posts each to the link saved now, says it's late, and clears the failure", async () => {
    await expect(sendTracked(client, "o1", "slack", async () => { throw new Error("Slack responded 404"); }, { triedAgain: true })).rejects.toThrow();
    await keep("New hostnames");
    db.tables.subscriptions[0].slack_webhook_url = `${SLACK}2`;
    expect(await sendWaitingChatAlerts(client, NOW)).toEqual({ sent: 1, failing: 0, errors: [] });
    expect(posted()).toHaveLength(1);
    expect(posted()[0].url).toBe(`${SLACK}2`);
    expect(posted()[0].text).toContain("New hostnames");
    expect(posted()[0].text).toContain("Sent late");
    expect(waiting()).toHaveLength(0);
    expect(failures()).toHaveLength(0);
    expect(emailMock).not.toHaveBeenCalled();
  });

  it("posts a Teams card to Teams", async () => {
    await keepChatAlert(client, "o1", "teams", teamsNoticeMessage("New hostnames", ["a line"], "https://x.test"));
    await sendWaitingChatAlerts(client, NOW);
    expect(posted()[0].url).toBe(TEAMS);
    expect(JSON.parse(posted()[0].text).attachments[0].content.body[0].inlines[0].text).toMatch(/^Sent late/);
  });

  it("keeps one that is refused again, and then emails the owner once", async () => {
    answer(404);
    await expect(sendTracked(client, "o1", "slack", async () => { throw new Error("Slack responded 404"); }, { triedAgain: true })).rejects.toThrow();
    await keep("New hostnames");
    expect(emailMock).not.toHaveBeenCalled();
    expect(await sendWaitingChatAlerts(client, NOW)).toEqual({ sent: 0, failing: 1, errors: [] });
    expect(waiting()).toMatchObject([{ attempts: 2 }]);
    await sendWaitingChatAlerts(client, NOW);
    expect(emailMock).toHaveBeenCalledTimes(1);
    expect(emailMock.mock.calls[0][0].html).toContain("3 days");
  });

  it("isn't held up by one message the channel won't take", async () => {
    await keep("Bad");
    await keep("Good");
    fetchMock.mockImplementation(async (_url, init) => new Response(null, { status: (init as { body: string }).body.includes("Bad") ? 400 : 200 }));
    expect(await sendWaitingChatAlerts(client, NOW)).toMatchObject({ sent: 1, failing: 0 });
    expect(waiting()).toHaveLength(1);
    expect(failures()).toHaveLength(0);
  });

  it("stops after a few refusals, so a broken link can't hold up everyone", async () => {
    answer(500);
    for (let i = 0; i < 6; i++) await keep(`m${i}`);
    await keepChatAlert(client, "o2", "slack", note("theirs"));
    await sendWaitingChatAlerts(client, NOW);
    expect(fetchMock).toHaveBeenCalledTimes(3 + 1);
  });

  it("sends at most so many to one channel in a run", async () => {
    for (let i = 0; i < MAX_A_RUN + 3; i++) await keep(`m${i}`);
    expect((await sendWaitingChatAlerts(client, NOW)).sent).toBe(MAX_A_RUN);
    expect(waiting()).toHaveLength(3);
  });

  it("drops what waits for a channel that has been removed, without posting it", async () => {
    await keep("New hostnames");
    db.tables.subscriptions[0].slack_webhook_url = null;
    expect(await sendWaitingChatAlerts(client, NOW)).toEqual({ sent: 0, failing: 0, errors: [] });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(waiting()).toHaveLength(0);
  });

  it("keeps everything when the links can't be read", async () => {
    await keep("New hostnames");
    db.fail({ table: "subscriptions", op: "select", message: "down" });
    const out = await sendWaitingChatAlerts(client, NOW);
    expect(out.errors).toHaveLength(1);
    expect(waiting()).toHaveLength(1);
  });

  it("doesn't post one that has expired, and the clean-up removes it", async () => {
    await keep("Old");
    const later = new Date(NOW.getTime() + (KEEP_DAYS * 24 + 1) * 3_600_000);
    expect(await sendWaitingChatAlerts(client, later)).toEqual({ sent: 0, failing: 0, errors: [] });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(await deleteExpiredChatAlerts(client, later)).toMatchObject({ error: null });
    expect(waiting()).toHaveLength(0);
  });
});

it("says when a late alert was first tried, in UK time, and leaves the rest as it was", () => {
  const before = note("New hostnames");
  const after = sentLate("slack", before, "2027-07-02T13:05:00Z") as typeof before;
  expect(after.text).toBe(`Sent late: first tried on 2 July at 14:05 (UK time).\n${before.text}`);
  expect(after.blocks.slice(1)).toEqual(before.blocks);
});
