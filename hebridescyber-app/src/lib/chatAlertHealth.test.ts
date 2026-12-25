import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const { emailMock } = vi.hoisted(() => ({ emailMock: vi.fn() }));
vi.mock("./email", () => ({ sendEmail: emailMock }));

import { clearChatFailure, sendTracked } from "./chatAlertHealth";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

let db: MemoryDb;
let client: SupabaseClient;
const ok = async () => {};
const refuse = async () => {
  throw new Error("Slack responded 404");
};
const rows = () => db.tables.chat_alert_failures ?? [];

beforeEach(() => {
  db = memoryDb({ users: [{ id: "o1", email: "owner@example.com" }, { id: "o2", email: "other@example.com" }] });
  client = db.client as unknown as SupabaseClient;
  emailMock.mockReset().mockResolvedValue({ ok: true });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

describe("sendTracked", () => {
  it("records nothing and emails nobody when the alert is accepted", async () => {
    await sendTracked(client, "o1", "slack", ok);
    expect(rows()).toHaveLength(0);
    expect(emailMock).not.toHaveBeenCalled();
  });

  it("passes the failure on, and emails the owner once however many alerts fail", async () => {
    await expect(sendTracked(client, "o1", "slack", refuse)).rejects.toThrow("Slack responded 404");
    await expect(sendTracked(client, "o1", "slack", refuse)).rejects.toThrow("Slack responded 404");
    expect(rows()).toMatchObject([{ owner: "o1", channel: "slack" }]);
    expect(emailMock).toHaveBeenCalledTimes(1);
    expect(emailMock.mock.calls[0][0]).toMatchObject({ to: "owner@example.com", subject: "An alert didn't reach your Slack channel" });
  });

  it("keeps channels and accounts apart", async () => {
    await expect(sendTracked(client, "o1", "slack", refuse)).rejects.toThrow();
    await expect(sendTracked(client, "o1", "teams", refuse)).rejects.toThrow();
    await expect(sendTracked(client, "o2", "slack", refuse)).rejects.toThrow();
    expect(emailMock).toHaveBeenCalledTimes(3);
    await sendTracked(client, "o1", "slack", ok);
    expect(rows().map((r) => `${r.owner} ${r.channel}`)).toEqual(["o1 teams", "o2 slack"]);
  });

  it("emails again when a channel that recovered breaks again", async () => {
    await expect(sendTracked(client, "o1", "slack", refuse)).rejects.toThrow();
    await sendTracked(client, "o1", "slack", ok);
    await expect(sendTracked(client, "o1", "slack", refuse)).rejects.toThrow();
    expect(emailMock).toHaveBeenCalledTimes(2);
  });

  it("tries the email again next time if it couldn't be sent", async () => {
    emailMock.mockResolvedValueOnce({ ok: false, error: "Resend responded 500" });
    await expect(sendTracked(client, "o1", "slack", refuse)).rejects.toThrow();
    await expect(sendTracked(client, "o1", "slack", refuse)).rejects.toThrow();
    expect(emailMock).toHaveBeenCalledTimes(2);
  });

  it("never turns a database problem into a failed alert", async () => {
    const broken = { from: () => { throw new Error("database down"); } } as unknown as SupabaseClient;
    await expect(sendTracked(broken, "o1", "slack", ok)).resolves.toBeUndefined();
    await expect(sendTracked(broken, "o1", "slack", refuse)).rejects.toThrow("Slack responded 404");
    await expect(clearChatFailure(broken, "o1", "slack")).resolves.toBeUndefined();
  });
});
