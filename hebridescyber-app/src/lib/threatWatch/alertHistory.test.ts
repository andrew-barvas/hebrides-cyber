// @vitest-environment node
import { expect, it } from "vitest";
import { ALERT_HISTORY_DAYS, loadAlertHistory } from "./alertHistory";
import { memoryDb } from "./testDb";

const now = new Date("2026-12-25T12:00:00Z");
const at = (daysAgo: number) => new Date(now.getTime() - daysAgo * 86_400_000).toISOString();
const log = (action: string, daysAgo: number, metadata: object, owner = "me") => ({ owner, action: `threat_alert.${action}`, created_at: at(daysAgo), metadata });
const waiting = (over: object) => ({ owner: "me", threat_id: "t1", asset_id: `a-${Math.random()}`, verdict_rank: 2, route: "exposed", channels_sent: [], attempts: 0, last_error: null, notified_at: null, gave_up_at: null, created_at: at(0), ...over });
const db = (audit_logs: object[], threat_alerts: object[] = []) =>
  memoryDb({ audit_logs, threat_alerts, threats: [{ id: "t1", slug: "big-flaw", name: "Big flaw" }] } as never);

const load = async (d: ReturnType<typeof db>) => {
  const r = await loadAlertHistory(d.client, "me", now);
  if (!r.ok) throw new Error(r.error);
  return r.entries;
};

it("lists what was sent, newest first, with the channels that got it", async () => {
  const entries = await load(
    db([
      log("sent", 5, { threat: "big-flaw", route: "urgent", exposure_ids: ["e1", "e2"], channels: ["email", "slack"] }),
      log("escalated", 4, { threat: "big-flaw", level: 1, exposure_ids: ["e1"] }),
    ]),
  );
  expect(entries).toEqual([
    { at: at(4), threat: { slug: "big-flaw", name: "Big flaw" }, state: "reminder", route: "urgent", channels: [], assets: 1 },
    { at: at(5), threat: { slug: "big-flaw", name: "Big flaw" }, state: "sent", route: "urgent", channels: ["email", "slack"], assets: 2 },
  ]);
});

it("shows an alert we gave up on once, however many assets it was about, and never the raw error", async () => {
  const entries = await load(db([1, 2, 3].map((n) => log("failed", 2, { threat: "big-flaw", route: "exposed", exposure_id: `e${n}`, channels_sent: ["email"], error: "slack: https://hooks.example/secret-token 403" }))));
  expect(entries).toEqual([{ at: at(2), threat: { slug: "big-flaw", name: "Big flaw" }, state: "failed", route: "exposed", channels: ["email"], assets: 3 }]);
  expect(JSON.stringify(entries)).not.toContain("secret-token");
});

it("puts what hasn't gone out yet first, and says when every channel is off", async () => {
  const entries = await load(db([log("sent", 0, { threat: "big-flaw", route: "exposed", exposure_ids: ["e1"], channels: ["email"] })], [waiting({}), waiting({}), waiting({ attempts: 2 }), waiting({ notified_at: at(1), route: "possibly", last_error: "No channel is switched on for this route." })]));
  expect(entries.map((e) => [e.state, e.assets])).toEqual([["waiting", 2], ["retrying", 1], ["sent", 1], ["no_channel", 1]]);
});

it("includes alerts that were never delivered, and updates about a threat", async () => {
  const update = (kind: string, daysAgo: number) => ({ ...log("sent", daysAgo, { threat: "big-flaw", kinds: ["kev"], channels: ["email"] }), action: `threat_change_alert.${kind}` });
  const entries = await load(db([update("sent", 3), update("failed", 4)], [waiting({ created_at: at(20), gave_up_at: at(6), last_error: "Not delivered within 14 days." })]));
  expect(entries.map((e) => [e.state, e.route, e.channels, e.at])).toEqual([
    ["update_sent", null, ["email"], at(3)],
    ["update_failed", null, [], at(4)],
    ["failed", "exposed", [], at(6)],
  ]);
});

it("leaves out other accounts, old entries and other kinds of event", async () => {
  const mine = { threat: "big-flaw", route: "exposed", exposure_ids: ["e1"], channels: ["email"] };
  expect(await load(db([log("sent", 1, mine, "someone-else"), log("sent", ALERT_HISTORY_DAYS + 1, mine), { ...log("sent", 1, mine), action: "threat_exposure.updated" }], [waiting({ owner: "someone-else" })]))).toEqual([]);
});

it("still lists an alert whose threat has been taken down", async () => {
  expect(await load(db([log("sent", 1, { threat: "gone", route: "exposed", exposure_ids: ["e1"], channels: ["email"] })]))).toMatchObject([{ threat: null }]);
});

it.each(["audit_logs", "threat_alerts", "threats"])("fails when %s can't be read, never an empty history", async (table) => {
  const d = db([log("sent", 1, { threat: "big-flaw", route: "exposed", exposure_ids: ["e1"], channels: ["email"] })]);
  d.fail({ table, op: "select", message: "down" });
  expect(await loadAlertHistory(d.client, "me", now)).toMatchObject({ ok: false });
});
