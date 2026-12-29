import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import PushDevices from "./PushDevices";

const PHONE = { id: "p", device: "Chrome on Android", added: "2026-12-01", current: false };
const HERE = { id: "h", device: "Chrome on Windows", added: "2026-12-02", current: true };
let devices: object[];
let available: boolean;
let refuse: string | null;
const sent: Array<[string, unknown]> = [];
const subscribe = vi.fn();
const unsubscribe = vi.fn();
const permission = vi.fn();

function browser() {
  const pushManager = { subscribe, getSubscription: async () => ({ unsubscribe }) };
  Object.defineProperty(navigator, "serviceWorker", { configurable: true, value: { register: async () => ({}), ready: Promise.resolve({ pushManager }), getRegistration: async () => ({ pushManager }) } });
  vi.stubGlobal("PushManager", class {});
  vi.stubGlobal("Notification", { requestPermission: permission });
}

beforeEach(() => {
  devices = [PHONE];
  available = true;
  refuse = null;
  sent.length = 0;
  permission.mockReset().mockResolvedValue("granted");
  unsubscribe.mockReset().mockResolvedValue(true);
  subscribe.mockReset().mockResolvedValue({ toJSON: () => ({ endpoint: "https://push.test/1", keys: { p256dh: "K", auth: "A" } }) });
  vi.stubGlobal("fetch", async (_url: string, init: RequestInit) => {
    if (init.method === "GET") return Response.json({ available, public_key: "PUB", devices });
    sent.push([init.method!, JSON.parse(init.body as string)]);
    if (refuse) return Response.json({ error: refuse }, { status: 502 });
    if (init.method === "PUT") devices = [PHONE, HERE];
    if (init.method === "DELETE") devices = [];
    return Response.json({ ok: true });
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  Reflect.deleteProperty(navigator, "serviceWorker");
});

describe("PushDevices", () => {
  it("shows nothing while the feature is switched off", async () => {
    available = false;
    const { container } = render(<PushDevices token="t" />);
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });

  it("turns this device on, once the person has allowed it", async () => {
    browser();
    render(<PushDevices token="t" />);
    await userEvent.click(await screen.findByRole("button", { name: "Turn on for this device" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Alerts are on for this device");
    expect(subscribe).toHaveBeenCalledWith({ userVisibleOnly: true, applicationServerKey: "PUB" });
    expect(sent).toEqual([["PUT", { endpoint: "https://push.test/1", p256dh: "K", auth: "A" }]]);
    expect(screen.getByText("This device")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Turn on for this device" })).toBeNull();
  });

  it("says how to allow it when the browser refuses, and saves nothing", async () => {
    browser();
    permission.mockResolvedValue("denied");
    render(<PushDevices token="t" />);
    await userEvent.click(await screen.findByRole("button", { name: "Turn on for this device" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Allow notifications for this site");
    expect(sent).toEqual([]);
  });

  it("tells iPhone users to add it to the Home Screen first", async () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)");
    render(<PushDevices token="t" />);
    expect(await screen.findByText(/add Hebrides Cyber to your Home Screen/)).toBeInTheDocument();
  });

  it("sends a test, and says so when it didn't get there", async () => {
    render(<PushDevices token="t" />);
    await userEvent.click(await screen.findByRole("button", { name: "Send a test to Chrome on Android" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Test sent");
    refuse = "The test didn't get through.";
    await userEvent.click(screen.getByRole("button", { name: "Send a test to Chrome on Android" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The test didn't get through.");
  });

  it("turns this device off here and in the browser", async () => {
    browser();
    devices = [HERE];
    render(<PushDevices token="t" />);
    await userEvent.click(await screen.findByRole("button", { name: "Turn off alerts on Chrome on Windows" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Alerts are off");
    expect(sent).toEqual([["DELETE", { id: "h" }]]);
    expect(unsubscribe).toHaveBeenCalled();
  });

  it("says when the list can't be read", async () => {
    vi.stubGlobal("fetch", async () => Response.json({ error: "x" }, { status: 500 }));
    render(<PushDevices token="t" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load");
  });
});
