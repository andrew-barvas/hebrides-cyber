// @vitest-environment node
// A program in a run with a speed limit (execTool.ts): only in the version that
// was measured, and stopped and called unfinished if it takes too long.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { runContentDiscovery } from "@/worker/tools/contentDiscovery";
import { execTool } from "./execTool";
import { HaltController, runWithHalt } from "./toolHalt";
import { speedPlan, type SpeedPlan } from "./toolSpeed";

const { plan, toolchain } = vi.hoisted(() => ({ plan: vi.fn(), toolchain: vi.fn() }));
vi.mock("./toolSpeed", async (original) => ({ ...(await original<typeof import("./toolSpeed")>()), speedPlan: plan }));
vi.mock("./toolchain", async (original) => ({ ...(await original<typeof import("./toolchain")>()), readToolchain: toolchain }));

const alone = (limitMs: number, code: string): SpeedPlan => ({ run: "alone", args: ["-e", code], checks: ["contentDiscovery"], limitMs });
const limited = () => new HaltController({ speed: { perSecond: 50, engagementId: "e1", hosts: ["127.0.0.1"] } });
const WAITS = "setInterval(() => {}, 1000)";

beforeEach(() => {
  plan.mockReset();
  toolchain.mockReset().mockResolvedValue({ sqlmap: "1.0" });
});

describe("a program in a run with a speed limit", () => {
  it("is chosen by the version that is installed, read once for the run", async () => {
    plan.mockReturnValue(alone(20_000, "0"));
    const controller = limited();
    await runWithHalt(controller, async () => {
      await execTool(process.execPath, []);
      await execTool(process.execPath, []);
    });
    expect(plan.mock.calls.map((c) => c[3])).toEqual([{ sqlmap: "1.0" }, { sqlmap: "1.0" }]);
    expect(toolchain).toHaveBeenCalledTimes(1);
    expect([[...controller.pace!.ran], [...controller.pace!.unfinished]]).toEqual([["contentDiscovery"], []]);
  });

  it("gets its own, longer time limit, and is unfinished once that is up", async () => {
    plan.mockReturnValue(alone(1_500, WAITS));
    const controller = limited();
    const began = performance.now();
    await expect(runWithHalt(controller, () => execTool(process.execPath, [], { timeout: 100 }))).rejects.toThrow("Stopped before it finished: the agreed speed limit made it take too long");
    expect(performance.now() - began).toBeGreaterThan(1_400);
    expect([...controller.pace!.unfinished]).toEqual(["contentDiscovery"]);
  });

  it("isn't called unfinished for failing by itself, nor for being stopped with the run", async () => {
    plan.mockReturnValue(alone(20_000, "process.exit(3)"));
    const failed = limited();
    await expect(runWithHalt(failed, () => execTool(process.execPath, []))).rejects.toMatchObject({ code: 3 });
    expect([...failed.pace!.unfinished]).toEqual([]);
  });

  it("doesn't run when the version installed isn't known", async () => {
    plan.mockImplementation((await vi.importActual<typeof import("./toolSpeed")>("./toolSpeed")).speedPlan as typeof speedPlan);
    toolchain.mockResolvedValue(null);
    const controller = limited();
    await expect(runWithHalt(controller, () => execTool("sqlmap", ["-u", "http://127.0.0.1:1/"]))).rejects.toThrow(/speed limit/);
    expect([...controller.pace!.notRun]).toEqual(["sqlmap"]);
  });

  it("is an error to its check when it was cut short with nothing found", async () => {
    vi.stubEnv("CONTENT_DISCOVERY_WORDLIST", "words.txt");
    plan.mockReturnValue({ run: "no", checks: ["contentDiscovery"] });
    expect((await runWithHalt(limited(), () => runContentDiscovery("http://127.0.0.1:1"))).status).toBe("error");
    vi.unstubAllEnvs();
  });
});
