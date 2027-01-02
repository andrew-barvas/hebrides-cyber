// @vitest-environment node
import { describe, expect, it } from "vitest";
import { assetsToCsv } from "./csv";
import { IMPORT_MAX_ROWS } from "./importLimits";
import { planImport, readList, type ImportContext, type ImportRow, type KnownAsset } from "./importList";
import { readSheets, toXlsx } from "../questionnaire/spreadsheet";
import type { ListedAsset } from "./service";

const OWNER = "aaaaaaaa-0000-4000-8000-000000000001";
const ADMIN = "bbbbbbbb-0000-4000-8000-000000000002";

const asset = (over: Partial<KnownAsset>): KnownAsset => ({
  id: "a1",
  kind: "web_host",
  asset_key: "shop.example",
  label: "shop.example",
  criticality: "normal",
  environment: null,
  internet_facing_manual: null,
  internet_facing_note: null,
  ownership_mark: null,
  status: "active",
  status_reason: "seen",
  responsible_user: null,
  responsible_name: null,
  display_name: null,
  notes: null,
  ...over,
});
const PC = asset({ id: "d1", kind: "device", asset_key: "device:d1", label: "Reception PC" });
const ctx = (over: Partial<ImportContext> = {}): ImportContext => ({
  role: "owner",
  actorId: OWNER,
  assets: [asset({}), PC],
  people: [{ id: OWNER, email: "owner@shop.example" }, { id: ADMIN, email: "Admin@shop.example" }],
  kit: { names: new Set(), room: 5 },
  now: new Date("2026-12-28T12:00:00Z"),
  ...over,
});
const row = (over: Partial<ImportRow>): ImportRow => ({ line: 2, name: "", kind: "", your_name: "", owner: "", criticality: "", environment: "", notes: "", model: "", version: "", quantity: "", ...over });
const plan = (over: Partial<ImportRow>, c = ctx()) => planImport([row(over)], c)[0];
const csv = async (text: string | Uint8Array) => {
  const read = await readSheets(typeof text === "string" ? new TextEncoder().encode(text) : text, "csv", IMPORT_MAX_ROWS + 16);
  if (!read.ok) throw new Error(read.error);
  return readList(read.sheets);
};

describe("readList", () => {
  it("finds the headings under a title, whatever their case, and numbers rows as the spreadsheet does", async () => {
    const list = await csv("Our equipment,\r\n\r\nASSET NAME,Your Name,Serial\r\nshop.example,Shop,1\r\n,,\r\nNAS,,2\r\n");
    expect(list).toMatchObject({ ok: true, ignored: ["Serial"], rows: [{ line: 4, name: "shop.example", your_name: "Shop", owner: "" }, { line: 6, name: "NAS" }] });
  });

  it("isn't fooled by an asset called Access control", async () => {
    const list = await csv("Name,Notes\nAccess control,Front door\n");
    expect(list).toMatchObject({ ok: true, rows: [{ line: 2, name: "Access control", notes: "Front door" }] });
  });

  it("says when there is no name column, no rows, or too many", async () => {
    expect(await csv("Thing,Owner\nx,y\n")).toMatchObject({ ok: false, error: expect.stringContaining("Name") });
    expect(await csv("Name,Owner\n")).toMatchObject({ ok: false });
    const rows = (n: number) => `Name\n${Array.from({ length: n }, (_, i) => `kit ${i}`).join("\n")}\n`;
    expect(await csv(rows(IMPORT_MAX_ROWS))).toMatchObject({ ok: true });
    expect(await csv(rows(IMPORT_MAX_ROWS + 1))).toMatchObject({ ok: false, error: expect.stringContaining("5,000") });
  });

  it("reads Excel's older CSV encoding and .xlsx", async () => {
    expect(await csv(new Uint8Array([...Buffer.from("Name\nCaf"), 0xe9, 0x0a]))).toMatchObject({ rows: [{ name: "Café" }] });
    const book = await readSheets(await toXlsx("Kit", [["Name", "Quantity", "Status"], ["NAS", "2", ""]]), "xlsx", 100);
    expect(book.ok && readList(book.sheets)).toMatchObject({ ok: true, rows: [{ line: 2, name: "NAS", quantity: "2" }] });
  });
});

describe("planImport", () => {
  it("shows each detail that would change, and leaves empty cells alone", () => {
    const p = plan({ name: "https://Shop.example/", criticality: "high", environment: "Production", owner: "admin@shop.example", your_name: "Shop" });
    expect(p).toMatchObject({ outcome: "update", assetId: "a1", edit: { criticality: "high", environment: "production", responsible_user: ADMIN, display_name: "Shop" } });
    expect(p.changes).toContainEqual({ field: "Criticality", from: "Normal", to: "High" });
    expect(p.edit).not.toHaveProperty("notes");
    expect(plan({ name: "shop.example" }, ctx({ assets: [asset({ notes: "Keep" })] })).outcome).toBe("same");
  });

  it("changes nothing when our own download is imported straight back", async () => {
    const mine = [
      asset({ display_name: "=Shop", criticality: "high", environment: "test", responsible_user: ADMIN }),
      asset({ id: "a2", asset_key: "old.example", label: "old.example", responsible_user: "gone" }),
      { ...PC, responsible_name: "IT contractor" },
    ];
    const listed = mine.map((a) => ({ ...a, internet_facing: { value: "yes" }, ownership: null, seen_by: [], first_seen_at: null, last_seen_at: null, last_test: a.id === "a2" ? "unread" : { on: "2026-11-05", retestedOn: null }, responsible_label: a.responsible_user === ADMIN ? "Admin@shop.example" : a.responsible_user ? "Former team member" : a.responsible_name })) as unknown as ListedAsset[];
    const list = await csv(assetsToCsv(listed));
    if (!list.ok) throw new Error(list.error);
    expect(list.ignored).toEqual(["internet_facing", "whose", "status", "seen_by", "first_seen", "last_seen", "last_penetration_test"]);
    expect(planImport(list.rows, ctx({ assets: mine })).map((p) => p.outcome)).toEqual(["same", "same", "same"]);
  });

  it("adds office kit only when the row says that's what it is, and never a website or a device", () => {
    expect(plan({ name: "Office NAS", kind: "Office kit", model: "DS220+", quantity: "2", notes: "Cupboard" })).toMatchObject({ outcome: "add", kit: { name: "Office NAS", model: "DS220+", version: null, quantity: 2 }, edit: { notes: "Cupboard" } });
    expect(plan({ name: "Office NAS" }).reason).toContain("Office kit in the kind column");
    expect(plan({ name: "new.example" }).reason).toContain("site to monitor");
    expect(plan({ name: "Laptop 4", kind: "Device" }).reason).toContain("device agent");
  });

  it("won't add kit twice, past the limit, or for someone who can't", () => {
    const kit = { name: "NAS", kind: "kit" };
    expect(planImport([row(kit), row({ ...kit, line: 3, name: "nas" })], ctx()).map((p) => p.outcome)).toEqual(["add", "problem"]);
    expect(planImport([row(kit), row({ ...kit, line: 3, name: "Router" })], ctx({ kit: { names: new Set(), room: 1 } })).map((p) => p.outcome)).toEqual(["add", "problem"]);
    expect(plan(kit, ctx({ kit: { names: new Set(["nas"]), room: 5 } })).outcome).toBe("problem");
    expect(plan(kit, ctx({ kit: null, role: "admin" })).reason).toContain("account owner");
  });

  it("asks rather than guesses when a name fits two assets or a row repeats one", () => {
    const two = ctx({ assets: [PC, asset({ id: "k1", kind: "kit_item", asset_key: "kit:k1", label: "reception pc" })] });
    expect(plan({ name: "Reception PC", notes: "x" }, two)).toMatchObject({ outcome: "problem", reason: expect.stringContaining("kind column") });
    expect(plan({ name: "Reception PC", kind: "Device", notes: "x" }, two)).toMatchObject({ outcome: "update", assetId: "d1" });
    const again = planImport([row({ name: "shop.example", notes: "a" }), row({ line: 3, name: "http://shop.example", notes: "b" })], ctx());
    expect(again[1]).toMatchObject({ outcome: "problem", reason: expect.stringContaining("row 2") });
  });

  it("keeps the role rules of editing by hand", () => {
    expect(plan({ name: "shop.example", criticality: "high" }, ctx({ role: "developer" }))).toMatchObject({ outcome: "problem", reason: expect.stringContaining("can't change criticality") });
    expect(plan({ name: "shop.example", notes: "x" }, ctx({ role: "developer" })).outcome).toBe("update");
  });

  it.each([
    [{ name: "" }, "no name"],
    [{ name: "shop.example", kind: "boat" }, "Kind must be"],
    [{ name: "shop.example", criticality: "urgent" }, "Criticality must be"],
    [{ name: "shop.example", environment: "moon" }, "Environment must be"],
    [{ name: "shop.example", owner: "x".repeat(81) }, "Owner"],
    [{ name: "shop.example", your_name: "x".repeat(81) }, "Your name"],
    [{ name: "shop.example", notes: "x".repeat(1001) }, "Notes"],
    [{ name: "x".repeat(81), kind: "kit" }, "Name can be"],
    [{ name: "NAS", kind: "kit", model: "x".repeat(61) }, "Model and version"],
    [{ name: "NAS", kind: "kit", quantity: "1.5" }, "Quantity"],
  ])("explains a row it can't use: %j", (over, words) => {
    expect(plan(over)).toMatchObject({ outcome: "problem", reason: expect.stringContaining(words) });
  });
});
