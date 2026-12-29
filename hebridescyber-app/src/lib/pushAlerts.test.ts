import { beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";
import type { ScanReport } from "./scanReport";

const m = vi.hoisted(() => ({ send: vi.fn(), keys: vi.fn() }));
vi.mock("./webPush", () => ({ sendPush: m.send, pushKeys: m.keys }));
vi.mock("./saveForSure", async (orig) => {
  const real = await orig<typeof import("./saveForSure")>();
  const now = async () => {};
  return { saveForSure: (w: string, f: never) => real.saveForSure(w, f, now), readForSure: (w: string, f: never) => real.readForSure(w, f, now) };
});
import { pushNewCriticals, sendPushAlert } from "./pushAlerts";

const ME = "aaaaaaaa-0000-4000-8000-000000000001";
const OTHER = "aaaaaaaa-0000-4000-8000-000000000002";
let db: MemoryDb;
let sessions: { data: unknown; error: { message: string } | null };
const client = () => Object.assign(Object.create(db.client), { rpc: async () => sessions }) as typeof db.client;
const device = (id: string, owner = ME, session_id = "s1") => ({ id, owner, session_id, endpoint: `https://push.test/${id}`, p256dh: "k", auth: "a" });
const left = () => db.rows("push_devices").map((d) => d.id);

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  m.send.mockReset().mockResolvedValue("sent");
  m.keys.mockReset().mockReturnValue({});
  sessions = { data: [{ id: "s1" }, { id: "s2" }], error: null };
  db = memoryDb({
    push_devices: [device("phone"), device("laptop", ME, "s2"), device("theirs", OTHER)],
    subscriptions: [{ id: "x", owner: ME, plan: "basic", status: "active" }],
  });
});

describe("sendPushAlert", () => {
  it("reaches each of the person's own devices, saying only where to look", async () => {
    await sendPushAlert(client(), ME, "/dashboard/scans/1");
    expect(m.send.mock.calls.map(([d]) => d.id)).toEqual(["phone", "laptop"]);
    expect(m.send.mock.calls[0][1]).toEqual({ url: "/dashboard/scans/1" });
  });

  it("forgets a device its browser has dropped, and keeps one that only failed", async () => {
    m.send.mockImplementation(async (d: { id: string }) => (d.id === "phone" ? "gone" : "failed"));
    await sendPushAlert(client(), ME, "/dashboard");
    expect(left()).toEqual(["laptop", "theirs"]);
  });

  it("sends nothing to a device that has been signed out, and forgets it", async () => {
    sessions = { data: [{ id: "s2" }], error: null };
    await sendPushAlert(client(), ME, "/dashboard");
    expect(m.send.mock.calls.map(([d]) => d.id)).toEqual(["laptop"]);
    expect(left()).toEqual(["laptop", "theirs"]);
  });

  it("sends nothing, and forgets nothing, when it can't tell who is signed in", async () => {
    sessions = { data: null, error: { message: "timeout" } };
    await sendPushAlert(client(), ME, "/dashboard");
    expect(m.send).not.toHaveBeenCalled();
    expect(left()).toHaveLength(3);
  });

  it("sends nothing without a paid plan or without our keys", async () => {
    db.rows("subscriptions")[0].status = "canceled";
    await sendPushAlert(client(), ME, "/dashboard");
    db.rows("subscriptions")[0].status = "active";
    m.keys.mockReturnValue(null);
    await sendPushAlert(client(), ME, "/dashboard");
    expect(m.send).not.toHaveBeenCalled();
  });
});

describe("pushNewCriticals", () => {
  const report = (...findings: object[]) => ({ scan_id: "9", findings }) as unknown as ScanReport;
  it("sends one push however many new critical findings there are", async () => {
    await pushNewCriticals(client(), ME, report({ status: "new", severity: "critical" }, { status: "new", severity: "critical" }));
    expect(m.send).toHaveBeenCalledTimes(2); // one for each device
    expect(m.send.mock.calls[0][1]).toEqual({ url: "/dashboard/scans/9" });
  });
  it.each([
    ["not new", { status: "existing", severity: "critical" }],
    ["not critical", { status: "new", severity: "high" }],
    ["already dealt with", { status: "new", severity: "critical", triage: { status: "accepted" } }],
  ])("stays quiet for one that's %s", async (_why, finding) => {
    await pushNewCriticals(client(), ME, report(finding));
    expect(m.send).not.toHaveBeenCalled();
  });
});
