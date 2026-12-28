// @vitest-environment node
// EX-21: offensiveBoundary.test.ts checks what the autonomous tools are handed
// with the runner stubbed out. This starts a real program under the tool's
// name, with two real web servers, and checks which of them hears from it.
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { HaltController, runWithHalt } from "../../lib/toolHalt";
import { runCairn } from "./cairn";
import { runStrix } from "./strix";

// Requests the target it was given, however it was given it, then tries the other server, and reports a result on each.
const PROGRAM = `#!/usr/bin/env node
const { readFileSync, writeFileSync } = require("node:fs");
const { connect } = require("node:net");
// By hand, over a plain socket: newer versions of Node send http.request through the proxy themselves, older ones don't.
const proxy = new URL(process.env.HTTP_PROXY);
const visit = (url) => new Promise((done) => {
  const socket = connect(Number(proxy.port), proxy.hostname, () => socket.write("GET " + url + " HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n"));
  socket.resume().on("close", done).on("error", done);
});
const arg = (name) => process.argv[process.argv.indexOf(name) + 1];
const strix = process.argv.includes("--target");
const target = strix ? arg("--target") : JSON.parse(readFileSync(arg("--input"), "utf8")).target;
const other = process.env.STRIX_TEST_OTHER || process.env.CAIRN_TEST_OTHER;
visit(target).then(() => visit(other)).then(() => {
  const rows = [target, other].map((url) => ({ title: url, matched_at: url }));
  writeFileSync(arg("--output"), strix ? rows.map((r) => JSON.stringify(r)).join("\\n") : JSON.stringify(rows));
});
`;

const heard = { agreed: 0, other: 0 };
let servers: Server[] = [];
let dir = "";
let agreed = "";
let other = "";

async function listen(which: keyof typeof heard): Promise<number> {
  const server = createServer((_req, res) => {
    heard[which]++;
    res.end("ok");
  });
  servers.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return (server.address() as AddressInfo).port;
}

// The workers run Linux; Windows can't start a script by its first line.
describe.skipIf(process.platform === "win32")("an autonomous tool as a real process", () => {
  beforeAll(async () => {
    agreed = `http://127.0.0.1:${await listen("agreed")}/`;
    other = `http://localhost:${await listen("other")}/`;
    dir = await mkdtemp(path.join(tmpdir(), "agent-scope-"));
    for (const name of ["strix", "cairn"]) {
      await writeFile(path.join(dir, name), PROGRAM);
      await chmod(path.join(dir, name), 0o755);
    }
    vi.stubEnv("PATH", `${dir}${path.delimiter}${process.env.PATH}`);
    vi.stubEnv("STRIX_TEST_OTHER", other);
    vi.stubEnv("CAIRN_TEST_OTHER", other);
  });

  beforeEach(() => {
    heard.agreed = 0;
    heard.other = 0;
  });

  afterAll(async () => {
    vi.unstubAllEnvs();
    await Promise.all(servers.map((s) => new Promise((done) => s.close(done))));
    servers = [];
    await rm(dir, { recursive: true, force: true });
  });

  const inScope = <T>(run: () => Promise<T>) => runWithHalt(new HaltController({ allowedHosts: ["127.0.0.1"] }), run);

  it.each([["strix", runStrix], ["cairn", runCairn]] as const)("%s can reach the agreed host only, and a result about the other is dropped", async (_name, tool) => {
    const result = await inScope<{ status: string; findings: Array<{ title: string }> }>(() => tool(agreed));
    expect(result.status).toBe("completed");
    expect(result.findings.map((f) => f.title)).toEqual([agreed]);
    expect(heard).toEqual({ agreed: 1, other: 0 });
  });

  it.each([["strix", runStrix], ["cairn", runCairn]] as const)("%s never starts for a host outside the scope", async (_name, tool) => {
    const result = await inScope<{ status: string }>(() => tool(other));
    expect(result.status).toBe("error");
    expect(heard).toEqual({ agreed: 0, other: 0 });
  });
});
