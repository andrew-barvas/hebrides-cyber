// @vitest-environment node
import { describe, it, expect } from "vitest";
import { descendantsOf, parseProcStat, stillRunning, type ProcessInfo } from "./processTree";

const p = (pid: number, ppid: number, started = "1"): ProcessInfo => ({ pid, ppid, started });

describe("parseProcStat", () => {
  const rest = "S 41 42 42 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 987654 1000 10";

  it("reads the parent and start time, even when the program's name has spaces and brackets", () => {
    expect(parseProcStat(`42 (node) ${rest}`)).toEqual({ pid: 42, ppid: 41, started: "987654" });
    expect(parseProcStat(`42 (a) b (c) ${rest}`)).toEqual({ pid: 42, ppid: 41, started: "987654" });
  });

  it("is null for a zombie, which has already stopped, and for anything it can't read", () => {
    expect(parseProcStat(`42 (node) ${rest.replace("S", "Z")}`)).toBeNull();
    expect(parseProcStat("")).toBeNull();
    expect(parseProcStat("42 (node")).toBeNull();
  });
});

describe("descendantsOf", () => {
  it("finds children, grandchildren and deeper, and nobody else's", () => {
    const table = [p(10, 1), p(11, 10), p(12, 11), p(13, 12), p(20, 1), p(21, 20)];
    expect(descendantsOf(10, table).map((d) => d.pid).sort()).toEqual([11, 12, 13]);
    expect(descendantsOf(99, table)).toEqual([]);
  });

  it("ends on a loop in the table", () => {
    expect(descendantsOf(10, [p(10, 11), p(11, 10)]).map((d) => d.pid)).toEqual([11]);
  });
});

describe("stillRunning", () => {
  it("doesn't mistake a new process that reused the number for the old one", () => {
    expect(stillRunning([p(11, 10, "5"), p(12, 11, "6")], [p(11, 1, "5"), p(12, 1, "99")]).map((d) => d.pid)).toEqual([11]);
  });
});
