// @vitest-environment node
import { createHash } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { fakeBucket, jpeg } from "@/__tests__/helpers/screenshots";
import { addScreenshot, deleteOwnerScreenshotFiles, deleteScreenshots, loadScreenshots, openScreenshot, readJpeg, reportScreenshots, SCREENSHOT_BUCKET } from "./engagementScreenshots";

const E = "e1";
const F = "f1";
let db: ReturnType<typeof fakeDb>;
let files: ReturnType<typeof fakeBucket>;
let admin: SupabaseClient;

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  db = fakeDb({ engagement_screenshots: [], engagement_findings: [{ id: F, engagement_id: E, host: "a.example", check_id: "manual:1", status: "confirmed" }] }, { engagement_screenshots: { deleted_at: null } });
  files = fakeBucket();
  admin = { from: db.from, storage: files.storage } as unknown as SupabaseClient;
});

const add = (bytes = jpeg(), over: object = {}) => {
  const read = readJpeg(bytes);
  if (!read.ok) throw new Error(read.error);
  return addScreenshot(admin, { engagementId: E, findingId: F, owner: "o1", callerId: "a1", caption: "The order page", picture: read.picture, ...over });
};
const rows = () => db.tables.engagement_screenshots;

describe("readJpeg", () => {
  it("reads a plain JPEG's size and fingerprint", () => {
    const bytes = jpeg({ width: 640, height: 480 });
    expect(readJpeg(bytes)).toEqual({ ok: true, picture: { bytes, width: 640, height: 480, sha256: createHash("sha256").update(bytes).digest("hex") } });
  });
  it.each([
    ["a PNG", Buffer.from("89504e470d0a1a0a0000000d49484452", "hex")],
    ["a page pretending to be one", Buffer.from("<html><script>alert(1)</script></html>")],
    ["nothing", Buffer.alloc(0)],
    ["one cut short", jpeg().subarray(0, 12)],
    ["one with no end", jpeg().subarray(0, -2)],
    ["one whose first part claims no length", Buffer.from("ffd8ffe00000ffd9", "hex")],
  ])("refuses %s", (_what, bytes) => {
    expect(readJpeg(bytes)).toMatchObject({ ok: false });
  });
  it("refuses hidden data such as a location, and a comment", () => {
    expect(readJpeg(jpeg({ extra: 0xe1 }))).toMatchObject({ ok: false, error: expect.stringContaining("hidden data") });
    expect(readJpeg(jpeg({ extra: 0xfe }))).toMatchObject({ ok: false, error: expect.stringContaining("hidden data") });
    expect(readJpeg(jpeg({ extra: 0xe2, holding: "ICC_PROFILE\0\x01\x01sRGB" }))).toMatchObject({ ok: true });
    expect(readJpeg(jpeg({ extra: 0xee, holding: "Adobe\0d\0\0\0\0\x01" }))).toMatchObject({ ok: true });
  });
  it("goes by what a part holds, not only what it is called", () => {
    const hidden = { ok: false, error: expect.stringContaining("hidden data") };
    expect(readJpeg(jpeg({ extra: 0xe2, holding: "MPF\0 another picture" }))).toMatchObject(hidden);
    expect(readJpeg(jpeg({ extra: 0xe0, holding: "JFXX\0\x10 a thumbnail" }))).toMatchObject(hidden);
    expect(readJpeg(jpeg({ extra: 0xe0, holding: "JFIF\0\x01\x01\0\0\x01\0\x01\x01\x01rgb" }))).toMatchObject(hidden);
    expect(readJpeg(jpeg({ extra: 0xee, holding: "a note" }))).toMatchObject(hidden);
  });
  it("allows nothing after the picture starts but the picture", () => {
    const withTail = (tail: Buffer) => Buffer.concat([jpeg().subarray(0, -2), tail, Buffer.from([0xff, 0xd9])]);
    expect(readJpeg(withTail(Buffer.from("ff00ffd0ffd7", "hex")))).toMatchObject({ ok: true }); // part of any picture
    expect(readJpeg(withTail(Buffer.concat([Buffer.from("fffe000a", "hex"), Buffer.from("57.1, -7")])))).toMatchObject({ ok: false });
    expect(readJpeg(withTail(Buffer.concat([Buffer.from("ffd9", "hex"), Buffer.from("a second file")])))).toMatchObject({ ok: false });
    expect(readJpeg(jpeg({ frame: 0xc2 }))).toMatchObject({ ok: false }); // progressive: drawn in several passes, with room between them
  });
  it("refuses one that is too large, in bytes or on a side", () => {
    expect(readJpeg(jpeg({ width: 2001 }))).toMatchObject({ ok: false });
    expect(readJpeg(jpeg({ padding: 1024 * 1024 }))).toMatchObject({ ok: false, error: expect.stringContaining("1 MB") });
  });
});

describe("storing and opening", () => {
  it("keeps the file unreadable without its key, and the key unreadable without ours", async () => {
    const bytes = jpeg({ padding: 500 });
    const added = await add(bytes);
    expect(added).toMatchObject({ ok: true, data: { full: null } });
    const [row] = rows();
    expect(row.key_sealed).toMatch(/^enc:v1:/);
    const stored = files.objects.get(row.object_key as string)!;
    expect(stored.includes(bytes.subarray(20, 60))).toBe(false);
    expect(files.buckets).toEqual([[SCREENSHOT_BUCKET, { public: false }]]);
    const opened = await openScreenshot(admin, E, row.id as string, "analyst");
    expect(opened).toEqual({ ok: true, data: bytes });
  });

  it("opens nothing from another engagement, and shows the customer only a confirmed finding's", async () => {
    await add();
    const id = rows()[0].id as string;
    expect(await openScreenshot(admin, "e2", id, "analyst")).toEqual({ ok: true, data: null });
    expect((await openScreenshot(admin, E, id, "customer")).ok && (await openScreenshot(admin, E, id, "customer"))).toMatchObject({ data: expect.any(Buffer) });
    for (const status of ["draft", "withdrawn"]) {
      db.tables.engagement_findings[0].status = status;
      expect(await openScreenshot(admin, E, id, "customer")).toEqual({ ok: true, data: null });
    }
  });

  it("says so when the file has been changed or is gone, rather than showing something else", async () => {
    await add();
    const { id, object_key } = rows()[0] as { id: string; object_key: string };
    const file = files.objects.get(object_key)!;
    file[file.length - 1] ^= 1;
    expect(await openScreenshot(admin, E, id, "analyst")).toMatchObject({ ok: false, error: { message: expect.stringContaining("could not be opened") } });
    file[file.length - 1] ^= 1;
    rows()[0].sha256 = "0".repeat(64);
    expect(await openScreenshot(admin, E, id, "analyst")).toMatchObject({ ok: false, error: { message: expect.stringContaining("fingerprint") } });
    files.objects.delete(object_key);
    expect(await openScreenshot(admin, E, id, "analyst")).toMatchObject({ ok: false, error: { message: expect.stringContaining("missing") } });
  });

  it("stops at 5 on a finding, 40 on an engagement and 20 MB, and a deleted one makes room", async () => {
    for (let i = 0; i < 5; i++) await add();
    expect(await add()).toMatchObject({ ok: true, data: { full: expect.stringContaining("5 screenshots") } });
    Object.assign(rows()[0], { deleted_at: "2026-12-27T00:00:00Z" });
    expect(await add()).toMatchObject({ data: { full: null } });
    db.tables.engagement_screenshots = Array.from({ length: 40 }, (_, i) => ({ id: `s${i}`, engagement_id: E, finding_id: `x${i}`, size_bytes: 10, deleted_at: null }));
    expect(await add()).toMatchObject({ data: { full: expect.stringContaining("40 screenshots") } });
    db.tables.engagement_screenshots = [{ id: "s", engagement_id: E, finding_id: "x", size_bytes: 20 * 1024 * 1024, deleted_at: null }];
    expect(await add()).toMatchObject({ data: { full: expect.stringContaining("20 MB") } });
    expect(files.objects.size).toBe(6);
  });

  it("leaves no file behind when the record can't be saved", async () => {
    const from = (t: string) => {
      const q = db.from(t);
      return { ...q, insert: () => ({ select: () => ({ single: async () => ({ data: null, error: { message: "down" } }) }) }) };
    };
    admin = { from, storage: files.storage } as unknown as SupabaseClient;
    expect(await add()).toEqual({ ok: false, error: { message: "down" } });
    expect(files.objects.size).toBe(0);
  });
});

describe("listing", () => {
  it("groups them by finding without the key or the file's name, and is empty before the migration", async () => {
    await add();
    const listed = await loadScreenshots(admin, E);
    expect(listed.ok && listed.data.get(F)).toMatchObject([{ caption: "The order page", width: 800, height: 600, deleted_at: null }]);
    expect(JSON.stringify(listed.ok && [...listed.data])).not.toMatch(/enc:v1|object_key|key_sealed/);
    db.failing.engagement_screenshots = { code: "42P01", message: "no such table" };
    expect(await loadScreenshots(admin, E)).toEqual({ ok: true, data: new Map() });
    db.failing.engagement_screenshots = { message: "down" };
    expect(await loadScreenshots(admin, E)).toMatchObject({ ok: false });
  });

  it("matches the report's findings by system and check, confirmed ones only", async () => {
    await add();
    const on = await reportScreenshots(admin, E);
    expect(on.ok && on.data("a.example", "manual:1")).toHaveLength(1);
    expect(on.ok && on.data("b.example", "manual:1")).toEqual([]);
    db.tables.engagement_findings[0].status = "withdrawn";
    const off = await reportScreenshots(admin, E);
    expect(off.ok && off.data("a.example", "manual:1")).toEqual([]);
  });
});

describe("deleting", () => {
  it("erases the file, the key and the caption, and keeps the fingerprint", async () => {
    await add();
    const { sha256 } = rows()[0];
    expect(await deleteScreenshots(admin, E)).toEqual({ ok: true, data: 1 });
    expect(files.objects.size).toBe(0);
    expect(rows()[0]).toMatchObject({ key_sealed: null, caption: "", sha256, deleted_at: expect.any(String) });
    expect(await openScreenshot(admin, E, rows()[0].id as string, "analyst")).toEqual({ ok: true, data: null });
    expect(await deleteScreenshots(admin, E)).toEqual({ ok: true, data: 0 });
  });

  it("deletes one by id, and changes no record when the storage refuses", async () => {
    await add();
    await add();
    files.failing = "storage down";
    expect(await deleteScreenshots(admin, E)).toMatchObject({ ok: false, error: { message: expect.stringContaining("storage down") } });
    expect(rows().every((r) => r.deleted_at === null)).toBe(true);
    files.failing = null;
    expect(await deleteScreenshots(admin, E, { id: rows()[0].id as string })).toEqual({ ok: true, data: 1 });
    expect(rows().map((r) => r.deleted_at !== null)).toEqual([true, false]);
  });

  it("has nothing to do before the migration", async () => {
    db.failing.engagement_screenshots = { code: "42P01", message: "no such table" };
    expect(await deleteScreenshots(admin, E)).toEqual({ ok: true, data: 0 });
    expect(await deleteOwnerScreenshotFiles(admin, "o1")).toBe(0);
  });

  it("deletes every file of an account that is being erased, and stops if it can't", async () => {
    await add();
    await add(jpeg(), { owner: "o2" });
    files.failing = "storage down";
    await expect(deleteOwnerScreenshotFiles(admin, "o1")).rejects.toThrow("storage down");
    files.failing = null;
    expect(await deleteOwnerScreenshotFiles(admin, "o1")).toBe(1);
    expect(files.objects.size).toBe(1);
  });
});
