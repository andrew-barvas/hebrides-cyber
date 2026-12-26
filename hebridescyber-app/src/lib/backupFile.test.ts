// @vitest-environment node
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { buffer } from "node:stream/consumers";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { openBackup, writeBackup, type BackupManifest } from "./backupFile";

const PASS = "correct horse battery staple";
const MANIFEST: BackupManifest = { takenAt: "2026-12-26T09:00:00.000Z", serverMajor: 17, roles: ["anon"], rows: { "public.scans": 3 } };

describe("backup file", () => {
  let dir: string;
  let file: string;
  beforeEach(() => {
    dir = mkdtempSync(path.join(os.tmpdir(), "hc-backup-"));
    file = path.join(dir, "one.hcbackup");
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });
  const write = (dump: Buffer) => writeBackup(file, PASS, MANIFEST, Readable.from([dump.subarray(0, 5), dump.subarray(5)]));

  it("gives back exactly what went in", async () => {
    const dump = Buffer.from("customer@example.com ".repeat(20_000));
    await write(dump);
    const opened = await openBackup(file, PASS);
    expect(opened.manifest).toEqual(MANIFEST);
    expect((await buffer(opened.dump())).equals(dump)).toBe(true);
  });

  it("keeps customer data and table names out of the file", async () => {
    await write(Buffer.from("customer@example.com"));
    const raw = readFileSync(file).toString("latin1");
    expect(raw).not.toContain("customer@example.com");
    expect(raw).not.toContain("public.scans");
  });

  it("never writes the same data the same way twice", async () => {
    await write(Buffer.from("same data"));
    const first = readFileSync(file);
    rmSync(file);
    await write(Buffer.from("same data"));
    expect(readFileSync(file).equals(first)).toBe(false);
  });

  it("refuses the wrong passphrase", async () => {
    await write(Buffer.from("data"));
    await expect(openBackup(file, "some other passphrase")).rejects.toThrow(/wrong passphrase, or the file is damaged/i);
  });

  it.each([
    ["changed", (b: Buffer) => { b[b.length - 30] ^= 1; return b; }],
    ["cut short", (b: Buffer) => b.subarray(0, b.length - 1)],
    ["almost empty", (b: Buffer) => b.subarray(0, 12)],
  ])("refuses a file that was %s", async (_what, damage) => {
    await write(Buffer.from("x".repeat(500)));
    writeFileSync(file, damage(readFileSync(file)));
    await expect(openBackup(file, PASS)).rejects.toThrow(/damaged/i);
  });

  it("refuses a file that isn't a backup", async () => {
    writeFileSync(file, "x".repeat(200));
    await expect(openBackup(file, PASS)).rejects.toThrow(/not a Hebrides Cyber backup/i);
  });

  it("leaves nothing behind when the export fails, and never replaces a backup", async () => {
    await expect(writeBackup(file, PASS, MANIFEST, Readable.from((async function* () { yield Buffer.from("half"); throw new Error("export failed"); })()))).rejects.toThrow("export failed");
    expect(readdirSync(dir)).toEqual([]);
    await write(Buffer.from("first"));
    await expect(write(Buffer.from("second"))).rejects.toThrow(/already exists/i);
    expect((await buffer((await openBackup(file, PASS)).dump())).toString()).toBe("first");
  });

  it("asks for a passphrase worth having", async () => {
    await expect(writeBackup(file, "short", MANIFEST, Readable.from([Buffer.from("x")]))).rejects.toThrow(/at least 16 characters/i);
  });
});
