import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseInstalled, readToolchain } from "./toolchain";

const script = readFileSync(resolve(__dirname, "../../docker/scan-tools.sh"), "utf8").replace(/\r\n/g, "\n");

describe("parseInstalled", () => {
  it("reads the name and version of each install that worked", () => {
    expect(parseInstalled("nuclei v3.11.1\nnuclei templates v10.5.4\nprowler 5.54.0\ncmsmap 59dd0e2\n")).toEqual({
      nuclei: "v3.11.1",
      "nuclei templates": "v10.5.4",
      prowler: "5.54.0",
      cmsmap: "59dd0e2",
    });
  });

  it("leaves out installs with no version of their own, and anything unexpected", () => {
    expect(parseInstalled("apt packages (nmap, hydra, python3)\nkiterunner wordlist\ntrivy vulnerability DB\n\n<script> 1.0\n__proto__ 1.0\n")).toEqual({});
  });

  // The names come from scan-tools.sh, so a step renamed out of shape would
  // drop out of the record without anyone noticing.
  it("understands every step in scan-tools.sh that names a pin", () => {
    const pins = new Map([...script.matchAll(/^([A-Z0-9_]+)=(\S+)/gm)].map((m) => [m[1], m[2]]));
    const steps = [...script.matchAll(/^\s+step (?:hard|soft) "([^"]*\$\{[^"]*)"/gm)].map((m) =>
      m[1].replace(/\$\{([A-Z0-9_]+)(?::0:(\d+))?\}/g, (_, name: string, length?: string) => pins.get(name)!.slice(0, length ? Number(length) : undefined)),
    );
    expect(steps.length).toBeGreaterThan(25);
    expect(Object.keys(parseInstalled(steps.join("\n")))).toHaveLength(steps.length);
  });
});

describe("readToolchain", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "toolchain-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("joins the system and per-user records", async () => {
    writeFileSync(join(dir, "system"), "nuclei v3.11.1\n");
    writeFileSync(join(dir, "user"), "sqlmap 1.10.12\n");
    expect(await readToolchain({ files: [join(dir, "system"), join(dir, "user")] })).toEqual({ nuclei: "v3.11.1", sqlmap: "1.10.12" });
  });

  it("says nothing when nothing was recorded, rather than guessing from the pins", async () => {
    expect(await readToolchain({ files: [join(dir, "missing")] })).toBeNull();
  });

  it("asks a running ZAP for its version, only when ZAP ran", async () => {
    vi.stubEnv("ZAP_API_URL", "http://localhost:8090");
    vi.stubEnv("ZAP_API_KEY", "k");
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ version: "2.17.1" })));
    vi.stubGlobal("fetch", fetchMock);
    expect(await readToolchain({ files: [], zapRan: true })).toEqual({ ZAP: "2.17.1" });
    expect(await readToolchain({ files: [], zapRan: false })).toBeNull();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("leaves ZAP out when it can't be asked or answers something else", async () => {
    vi.stubEnv("ZAP_API_URL", "http://localhost:8090");
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("down"); }));
    expect(await readToolchain({ files: [], zapRan: true })).toBeNull();
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ version: "<b>x</b>" }))));
    expect(await readToolchain({ files: [], zapRan: true })).toBeNull();
  });
});

describe("docker/scan-tools.sh", () => {
  it("records an install only after it worked, where readToolchain looks", () => {
    const step = script.slice(script.indexOf("\nstep() {"), script.indexOf("\n}\n", script.indexOf("\nstep() {")));
    expect(step).toMatch(/if \[ "\$rc" = "0" \]; then\s+record "\$name"\s+return 0/);
    expect(script).toContain("RECORD=/opt/scan-tools-installed.txt");
    expect(script).toContain('RECORD="$HOME/.scan-tools-installed.txt"');
  });
});
