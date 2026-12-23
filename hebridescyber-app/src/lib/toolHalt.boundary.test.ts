// @vitest-environment node
// X1, "prove the boundary": a stop ends every process a tool started, and any
// service scanning for it, inside STOP_LIMIT_MS; and a run knows which hosts it may touch.
import { describe, it, expect, vi, afterEach } from "vitest";
import { EventEmitter } from "node:events";
import { existsSync, readFileSync } from "node:fs";
import { execTool } from "./execTool";
import type { ProcessInfo } from "./processTree";
import { HaltController, KILL_GRACE_MS, STOP_LIMIT_MS, hostAllowedInRun, runWithHalt } from "./toolHalt";

type FakeChild = EventEmitter & { pid: number; kill: ReturnType<typeof vi.fn>; exitCode: number | null; signalCode: string | null };
const fake = (pid: number) => Object.assign(new EventEmitter(), { pid, kill: vi.fn(), exitCode: null, signalCode: null }) as FakeChild;

afterEach(() => {
  vi.useRealTimers();
});

describe("stopping a tool's whole process tree", () => {
  it("leaves time to force a stop inside the limit", () => {
    expect(STOP_LIMIT_MS).toBe(5_000);
    expect(KILL_GRACE_MS).toBeLessThan(STOP_LIMIT_MS);
  });

  it("asks the tool and everything it started to stop, then forces whatever is left, even after the tool itself has gone", async () => {
    vi.useFakeTimers();
    let table: ProcessInfo[] = [
      { pid: 100, ppid: 1, started: "a" },
      { pid: 101, ppid: 100, started: "b" },
      { pid: 102, ppid: 101, started: "c" },
      { pid: 500, ppid: 1, started: "z" },
    ];
    const sent: [number, string][] = [];
    const controller = new HaltController({ processes: { list: () => table, kill: (pid, signal) => void sent.push([pid, signal]) } });
    const tool = fake(100);
    controller.register(tool as never);
    controller.halt("stop");
    expect(tool.kill).toHaveBeenCalledWith("SIGTERM");
    expect(sent.sort()).toEqual([[101, "SIGTERM"], [102, "SIGTERM"]]);

    // The tool exits; one child ignored the request, was handed to init, and has started another.
    tool.exitCode = 0;
    sent.length = 0;
    table = [
      { pid: 102, ppid: 1, started: "c" },
      { pid: 103, ppid: 102, started: "d" },
      { pid: 101, ppid: 1, started: "reused" },
      { pid: 500, ppid: 1, started: "z" },
    ];
    let settled = false;
    void controller.settled().then(() => (settled = true));
    await vi.advanceTimersByTimeAsync(KILL_GRACE_MS);
    expect(sent.sort()).toEqual([[102, "SIGKILL"], [103, "SIGKILL"]]);
    expect(tool.kill).not.toHaveBeenCalledWith("SIGKILL");
    expect(settled).toBe(true);
  });

  it("settles at once when nothing was ever stopped", async () => {
    await expect(new HaltController().settled()).resolves.toBeUndefined();
  });

  // Production is Linux; Windows has no /proc to read the tree from.
  it.skipIf(!existsSync("/proc/self/stat"))("really ends a grandchild that ignores the request, inside the limit", async () => {
    const grandchild = `process.on("SIGTERM", () => {}); setInterval(() => {}, 1000); process.stdout.write("ready")`;
    const parent = `
      const { spawn } = require("node:child_process");
      const c = spawn(process.execPath, ["-e", ${JSON.stringify(grandchild)}], { stdio: ["ignore", "pipe", "ignore"] });
      c.stdout.once("data", () => require("node:fs").writeFileSync(process.argv[1], String(c.pid)));
      setInterval(() => {}, 1000);`;
    const file = `/tmp/halt-tree-${process.pid}-${Date.now()}`;
    const controller = new HaltController();
    await runWithHalt(controller, async () => {
      const running = execTool(process.execPath, ["-e", parent, file]).catch(() => undefined);
      await vi.waitFor(() => expect(readFileSync(file, "utf8")).toMatch(/^\d+$/), { timeout: 10_000 });
      const pid = Number(readFileSync(file, "utf8"));
      expect(() => process.kill(pid, 0)).not.toThrow();
      const asked = Date.now();
      controller.halt("customer pressed stop");
      await controller.settled();
      await vi.waitFor(() => {
        const stat = existsSync(`/proc/${pid}/stat`) ? readFileSync(`/proc/${pid}/stat`, "utf8") : "";
        expect(stat === "" || /\) Z /.test(stat)).toBe(true);
      }, { timeout: 1_000 });
      expect(Date.now() - asked).toBeLessThan(STOP_LIMIT_MS);
      await running;
    });
  }, 20_000);
});

describe("services that scan for a run (onHalt)", () => {
  it("tells each one to stop, waits for the answers, and survives one that fails", async () => {
    const controller = new HaltController();
    const stopped: string[] = [];
    controller.onHalt(async () => {
      await new Promise((r) => setTimeout(r, 20));
      stopped.push("zap");
    });
    controller.onHalt(() => Promise.reject(new Error("unreachable")));
    controller.onHalt(() => {
      throw new Error("threw");
    });
    const finished = controller.onHalt(() => void stopped.push("already finished"));
    finished();
    controller.halt("stop");
    await controller.settled();
    expect(stopped).toEqual(["zap"]);
  });

  it("stops one that starts after the halt straight away", async () => {
    const controller = new HaltController();
    controller.halt("stop");
    const stop = vi.fn();
    controller.onHalt(stop);
    expect(stop).toHaveBeenCalledTimes(1);
  });
});

describe("hostAllowedInRun", () => {
  it("allows only the listed hosts, exactly, whatever the case", async () => {
    await runWithHalt(new HaltController({ allowedHosts: ["Shop.example.com"] }), async () => {
      expect(hostAllowedInRun("shop.example.com")).toBe(true);
      expect(hostAllowedInRun("SHOP.example.com")).toBe(true);
      expect(hostAllowedInRun("example.com")).toBe(false);
      expect(hostAllowedInRun("a.shop.example.com")).toBe(false);
      expect(hostAllowedInRun("")).toBe(false);
    });
  });

  it("doesn't limit an ordinary scan, or a run without a host list", async () => {
    expect(hostAllowedInRun("anything.example")).toBe(true);
    await runWithHalt(new HaltController(), async () => expect(hostAllowedInRun("anything.example")).toBe(true));
  });
});
