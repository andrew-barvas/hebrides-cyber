import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb } from "./threatWatch/testDb";

const { sendMock } = vi.hoisted(() => ({ sendMock: vi.fn() }));
vi.mock("./plainEmail", () => ({ sendPlainEmail: sendMock }));

import { CONTACT_NOTICE, sendReportNotices } from "./lookoutReportNotice";
import { noticeMessage } from "./lookoutReportNoticeText";

const ME = "me";
const listed = (email: string | null, over: Record<string, unknown> = {}) => ({ owner: ME, name: "N", email, gets_reports: true, ...over });
const db = (contacts: Array<Record<string, unknown>>) => memoryDb({ users: [{ id: ME, email: "Owner@firm.test" }], lookout_contacts: contacts });
const run = (d: ReturnType<typeof memoryDb>, now?: () => number) => sendReportNotices(d.client, { id: "r1", customer: ME }, now);
const sentTo = () => sendMock.mock.calls.map(([to]) => to as string);

beforeEach(() => {
  sendMock.mockReset().mockResolvedValue(true);
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("sendReportNotices", () => {
  it("emails the owner and the contacts who asked for reports, and nobody else", async () => {
    const d = db([listed("it@firm.test"), listed("quiet@firm.test", { gets_reports: false }), listed("other@else.test", { owner: "someone" })]);
    expect(await run(d)).toEqual({ owner: true, contacts: { sent: 1, failed: 0 } });
    expect(sentTo()).toEqual(["Owner@firm.test", "it@firm.test"]);
  });

  it("emails nobody twice, the owner included", async () => {
    await run(db([listed("owner@FIRM.test"), listed("it@firm.test"), listed("IT@firm.test")]));
    expect(sentTo()).toEqual(["Owner@firm.test", "it@firm.test"]);
  });

  it("gives a contact no link, and nothing about the report or the account", async () => {
    await run(db([listed("it@firm.test")]));
    const [, subject, text] = sendMock.mock.calls[1] as string[];
    expect(text).toBe(CONTACT_NOTICE);
    expect(`${subject} ${text}`).not.toMatch(/https?:|r1|Owner@firm/);
    expect(sendMock.mock.calls[0][2]).toContain("/dashboard/lookout/r1");
  });

  it("carries on when one address fails, whichever way it fails", async () => {
    sendMock.mockImplementation(async (to: string) => {
      if (to === "throws@firm.test") throw new Error("boom");
      return to !== "bounces@firm.test";
    });
    expect(await run(db([listed("throws@firm.test"), listed("bounces@firm.test"), listed("it@firm.test")]))).toEqual({ owner: true, contacts: { sent: 1, failed: 2 } });
  });

  it("still tells the owner when the contacts can't be read, and the contacts when the owner can't", async () => {
    const noList = db([listed("it@firm.test")]);
    noList.fail({ table: "lookout_contacts", op: "select", message: "down" });
    expect(await run(noList)).toEqual({ owner: true, contacts: null });
    sendMock.mockClear();
    const noOwner = db([listed("it@firm.test")]);
    noOwner.fail({ table: "users", op: "select", message: "down" });
    expect(await run(noOwner)).toEqual({ owner: false, contacts: { sent: 1, failed: 0 } });
  });

  it("stops after its time limit, and never throws", async () => {
    let clock = 0;
    sendMock.mockImplementation(async () => {
      clock += 15_000;
      return true;
    });
    expect(await run(db([listed("a@firm.test"), listed("b@firm.test")]), () => clock)).toEqual({ owner: true, contacts: { sent: 1, failed: 1 } });
    const broken = { from: () => { throw new Error("no database"); } } as unknown as Parameters<typeof sendReportNotices>[0];
    expect(await sendReportNotices(broken, { id: "r1", customer: ME })).toEqual({ owner: false, contacts: null });
  });
});

it("tells the analyst who was and wasn't emailed", () => {
  expect(noticeMessage(undefined)).toBe("");
  expect(noticeMessage({ owner: true, contacts: { sent: 0, failed: 0 } })).toBe("We emailed the account owner.");
  expect(noticeMessage({ owner: true, contacts: { sent: 1, failed: 2 } })).toBe("We emailed the account owner. We emailed 1 contact. 2 contacts couldn't be emailed.");
  expect(noticeMessage({ owner: false, contacts: null })).toMatch(/couldn't be emailed.*couldn't check/);
});
