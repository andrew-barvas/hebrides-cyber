import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { triggerOnDemandWorkflow, triggerPortToolsWorkflow } from "./onDemandScanTrigger";

const fetchMock = vi.fn();
beforeEach(() => {
  vi.stubEnv("GITHUB_PAT", "pat");
  vi.stubGlobal("fetch", fetchMock);
  vi.spyOn(console, "warn").mockImplementation(() => {});
  fetchMock.mockReset().mockResolvedValue({ ok: true, status: 204 });
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const sent = () => [String(fetchMock.mock.calls[0][0]).split("/workflows/")[1], JSON.parse(fetchMock.mock.calls[0][1].body)];

describe("scan workflow dispatch", () => {
  it("starts the on-demand worker with no inputs", async () => {
    expect(await triggerOnDemandWorkflow()).toBe(true);
    expect(sent()).toEqual(["on-demand-scan.yml/dispatches", { ref: "master" }]);
  });

  it("starts the port-tools worker without enqueuing the day's scans", async () => {
    expect(await triggerPortToolsWorkflow()).toBe(true);
    expect(sent()).toEqual(["scheduled-scans.yml/dispatches", { ref: "master", inputs: { skip_enqueue: "true" } }]);
  });

  it("answers false, and never throws, without a token or when GitHub fails", async () => {
    fetchMock.mockResolvedValueOnce({ ok: false, status: 500 }).mockRejectedValueOnce(new Error("down"));
    expect(await triggerOnDemandWorkflow()).toBe(false);
    expect(await triggerOnDemandWorkflow()).toBe(false);
    vi.stubEnv("GITHUB_PAT", "");
    expect(await triggerPortToolsWorkflow()).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});
