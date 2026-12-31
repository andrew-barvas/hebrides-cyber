// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { fakeBucket, jpeg } from "@/__tests__/helpers/screenshots";
import { addFindingFile, deleteFindingFile, deleteOwnerFindingFiles, listFindingFiles, openFindingFile, readFindingFile } from "./findingFiles";

const PDF = Buffer.from("%PDF-1.7\nhello\n%%EOF");
let db: ReturnType<typeof fakeDb>;
let files: ReturnType<typeof fakeBucket>;
let admin: SupabaseClient;
const at = { owner: "o1", host: "shop.example", checkId: "headers.csp" };

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  db = fakeDb({ finding_files: [] });
  files = fakeBucket();
  admin = { from: db.from, storage: files.storage } as unknown as SupabaseClient;
});

const add = (name = "change request.pdf", bytes = PDF, over: object = {}) => {
  const read = readFindingFile(name, bytes);
  if (!read.ok) throw new Error(read.error);
  return addFindingFile(admin, { ...at, addedBy: "u1", file: read.file, ...over });
};
const rows = () => db.tables.finding_files;

describe("what can be attached", () => {
  it.each([
    ["report.PDF", PDF, "report.pdf", "application/pdf"],
    ["server.log", Buffer.from("GET / 200\r\ncafé\t✓"), "server.log", "text/plain; charset=utf-8"],
    ["hosts.csv", Buffer.from("\ufeffa,b\n1,2"), "hosts.csv", "text/plain; charset=utf-8"],
    ["C:\\fakepath\\photo.png", jpeg(), "photo.jpg", "image/jpeg"],
  ])("takes %s by what is in it", (name, bytes, saved, type) => {
    expect(readFindingFile(name, bytes)).toMatchObject({ ok: true, file: { name: saved, type, bytes } });
  });

  it.each([
    ["a program", "setup.exe", Buffer.from("MZ\x90\0")],
    ["a page", "page.html", Buffer.from("<script>alert(1)</script>")],
    ["a drawing that can hold a script", "x.svg", Buffer.from("<svg onload=alert(1)>")],
    ["a page called a PDF", "x.pdf", Buffer.from("<script>alert(1)</script>")],
    ["a program called a log", "x.log", Buffer.from("MZ\x90\0\x01")],
    ["text that isn't UTF-8", "x.txt", Buffer.from([0x63, 0xe9, 0x21])],
    ["a picture nobody redrew", "x.png", Buffer.from("89504e470d0a1a0a", "hex")],
    ["a photo with its location in it", "x.jpg", jpeg({ extra: 0xe1 })],
    ["nothing", "x.txt", Buffer.alloc(0)],
    ["a file with no name", "", PDF],
  ])("refuses %s", (_what, name, bytes) => {
    expect(readFindingFile(name, bytes)).toMatchObject({ ok: false, error: expect.any(String) });
  });

  it("refuses one over 2 MB", () => {
    expect(readFindingFile("x.txt", Buffer.alloc(2 * 1024 * 1024 + 1, 97))).toMatchObject({ ok: false, error: expect.stringContaining("2 MB") });
  });

  it("keeps a name that can't mislead, and keeps its ending when it is long", () => {
    const name = (n: string) => { const r = readFindingFile(n, PDF); return r.ok ? r.file.name : r.error; };
    expect(name("../../etc/pass\0wd\u202efdp.pdf")).toBe("passwdfdp.pdf");
    const long = name(`${"é".repeat(300)}.pdf`);
    expect(Array.from(long)).toHaveLength(120);
    expect(long).toMatch(/é\.pdf$/);
  });
});

describe("storing, opening and deleting", () => {
  it("keeps a file unreadable without its key, and gives it back whole", async () => {
    expect(await add()).toMatchObject({ ok: true, data: { full: null } });
    const [row] = rows();
    expect(row).toMatchObject({ owner: "o1", target_host: "shop.example", check_id: "headers.csp", added_by: "u1", name: "change request.pdf", size_bytes: PDF.length });
    expect(row.key_sealed).toMatch(/^enc:v1:/);
    const stored = files.objects.get(row.object_key as string)!;
    expect(stored.includes(Buffer.from("hello"))).toBe(false);
    expect(files.buckets).toEqual([["finding-files", { public: false }]]);
    expect(await openFindingFile(admin, "o1", row.id as string)).toMatchObject({ ok: true, data: { name: "change request.pdf", bytes: PDF } });
    expect(await openFindingFile(admin, "o2", row.id as string)).toEqual({ ok: true, data: null });
  });

  it("is an error, not a missing file, when it was changed or can't be read", async () => {
    await add();
    const [row] = rows();
    const key = row.object_key as string;
    const good = files.objects.get(key)!;
    files.objects.set(key, Buffer.concat([good.subarray(0, -1), Buffer.from([good.at(-1)! ^ 1])]));
    expect(await openFindingFile(admin, "o1", row.id as string)).toMatchObject({ ok: false });
    files.objects.delete(key);
    expect(await openFindingFile(admin, "o1", row.id as string)).toMatchObject({ ok: false });
  });

  it("lists one finding's files only, without what opens them", async () => {
    await add("a.pdf");
    await add("b.pdf", PDF, { checkId: "other" });
    await add("c.pdf", PDF, { owner: "o2" });
    const list = await listFindingFiles(admin, at);
    expect(list).toMatchObject({ ok: true, data: [{ name: "a.pdf" }] });
    expect(JSON.stringify(list)).not.toMatch(/enc:v1|object_key/);
    db.failing.finding_files = { message: "down" };
    expect(await listFindingFiles(admin, at)).toMatchObject({ ok: false });
  });

  it("stops at ten on a finding and 50 MB on an account, storing nothing", async () => {
    db.tables.finding_files = Array.from({ length: 10 }, (_, i) => ({ id: `f${i}`, owner: "o1", target_host: at.host, check_id: at.checkId, size_bytes: 1 }));
    expect(await add()).toMatchObject({ ok: true, data: { full: expect.stringContaining("10 files") } });
    db.tables.finding_files = [{ id: "f", owner: "o1", target_host: "x", check_id: "x", size_bytes: 50 * 1024 * 1024 }];
    expect(await add()).toMatchObject({ ok: true, data: { full: expect.stringContaining("50 MB") } });
    expect(files.objects.size).toBe(0);
  });

  it("deletes the file before its record, so one that stays can be tried again", async () => {
    await add();
    const id = rows()[0].id as string;
    files.failing = "storage down";
    expect(await deleteFindingFile(admin, "o1", id)).toMatchObject({ ok: false });
    expect(rows()).toHaveLength(1);
    files.failing = null;
    expect(await deleteFindingFile(admin, "o2", id)).toEqual({ ok: true, data: false });
    expect(await deleteFindingFile(admin, "o1", id)).toEqual({ ok: true, data: true });
    expect(rows()).toHaveLength(0);
    expect(files.objects.size).toBe(0);
  });

  it("erases an account's files, and stops the erasure if it can't", async () => {
    await add();
    await add("b.pdf", PDF, { owner: "o2" });
    files.failing = "storage down";
    await expect(deleteOwnerFindingFiles(admin, "o1")).rejects.toThrow("storage down");
    files.failing = null;
    expect(await deleteOwnerFindingFiles(admin, "o1")).toBe(1);
    expect(files.objects.size).toBe(1);
    db.failing.finding_files = { code: "42P01", message: "no such table" };
    expect(await deleteOwnerFindingFiles(admin, "o1")).toBe(0);
  });
});
