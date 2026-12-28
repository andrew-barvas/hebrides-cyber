// A customer's own asset list against the register (docs/ASSET-REGISTER.md
// §8.4a). Pure: reads the sheet's rows and says, for each one, what saving it
// would do. Nothing here writes.
//
//   - A row that names an asset we already have changes that asset's details,
//     under the same role rules as editing it by hand.
//   - Office kit we don't have is added to the office kit list.
//   - A website or device we don't have is not added: a website is proved and
//     monitored first, and a device joins when its agent reports.
//   - An empty cell leaves what's there. What scans found (internet-facing,
//     whose it is, status, dates) is never taken from a file.
import { CRITICALITIES, ENVIRONMENTS } from "../targetCriticality";
import type { RawSheet } from "../questionnaire/spreadsheet";
import type { RegisterRole } from "./access";
import { planAssetEdit, type AssetEdit, type EditableAsset } from "./edit";
import { IMPORT_MAX_ROWS } from "./importLimits";
import { webHostKey, type AssetKind } from "./keys";
import { CRITICALITY_LABELS, ENVIRONMENT_LABELS, KIND_LABELS } from "./labels";

/** How far down the heading row may be. */
export const HEADING_SCAN_ROWS = 15;

export const IMPORT_FIELDS = ["name", "kind", "your_name", "owner", "criticality", "environment", "notes", "model", "version", "quantity"] as const;
export type ImportField = (typeof IMPORT_FIELDS)[number];
/** One row of the sheet: `line` is its number in the spreadsheet. */
export type ImportRow = { line: number } & Record<ImportField, string>;

/** Headings we understand, compared without case, spaces or punctuation. The first of each is our own export's. */
const HEADINGS: Record<ImportField, readonly string[]> = {
  name: ["name", "asset", "assetname", "hostname", "host", "website", "url", "domain"],
  kind: ["kind", "type", "assettype"],
  your_name: ["yourname", "displayname", "friendlyname"],
  owner: ["owner", "responsible", "responsibleperson", "assetowner"],
  criticality: ["criticality", "importance"],
  environment: ["environment"],
  notes: ["notes", "note", "comments"],
  model: ["model"],
  version: ["version", "firmware", "firmwareversion"],
  quantity: ["quantity", "qty"],
};
const plain = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
const fieldOf = (heading: string): ImportField | null => IMPORT_FIELDS.find((f) => HEADINGS[f].includes(plain(heading))) ?? null;

/** A cell as the customer meant it: our own CSV puts an apostrophe before a value a spreadsheet would run. */
const cell = (v: string | undefined): string => (v ?? "").replace(/\u0000/g, "").trim().replace(/^'(?=[=+\-@])/, "");

export type ReadList = { ok: true; rows: ImportRow[]; ignored: string[] } | { ok: false; error: string };

/** The first sheet with a name column, as rows. */
export function readList(sheets: readonly RawSheet[]): ReadList {
  for (const { raw } of sheets) {
    const at = raw.slice(0, HEADING_SCAN_ROWS).findIndex((r) => r.some((c) => fieldOf(c) === "name"));
    if (at < 0) continue;
    const columns = new Map<ImportField, number>();
    const ignored: string[] = [];
    // A heading earlier in our own list wins, so "Name" beats "Website" in the same sheet.
    for (const f of IMPORT_FIELDS) {
      for (const h of HEADINGS[f]) {
        const i = raw[at].findIndex((c) => plain(c) === h);
        if (i >= 0) {
          columns.set(f, i);
          break;
        }
      }
    }
    const used = new Set(columns.values());
    raw[at].forEach((c, i) => {
      if (c.trim() && !used.has(i)) ignored.push(c.trim().slice(0, 60));
    });
    const rows: ImportRow[] = [];
    raw.slice(at + 1).forEach((r, i) => {
      if (!r.some((c) => c.trim())) return;
      const row = { line: at + 2 + i } as ImportRow;
      for (const f of IMPORT_FIELDS) row[f] = cell(columns.has(f) ? r[columns.get(f)!] : "");
      rows.push(row);
    });
    if (rows.length === 0) return { ok: false, error: "There are no rows under the headings." };
    if (rows.length > IMPORT_MAX_ROWS) return { ok: false, error: `That's more than ${IMPORT_MAX_ROWS.toLocaleString("en-GB")} rows. Split the list and import it in parts.` };
    return { ok: true, rows, ignored };
  }
  return { ok: false, error: "We couldn't find a column called Name. Add that heading above your list and try again." };
}

/** An asset the row may name, with the words the register shows for it. */
export type KnownAsset = EditableAsset & { asset_key: string; label: string };
export type ImportContext = {
  role: RegisterRole;
  actorId: string;
  assets: readonly KnownAsset[];
  people: ReadonlyArray<{ id: string; email: string | null }>;
  /** Null when this person or plan can't add office kit. */
  kit: { names: ReadonlySet<string>; room: number } | null;
  now: Date;
};

export type ImportChange = { field: string; from: string | null; to: string | null };
export type NewKit = { name: string; model: string | null; version: string | null; quantity: number };
export type ImportOutcome = "update" | "add" | "same" | "problem";
export type PlannedRow = {
  row: ImportRow;
  outcome: ImportOutcome;
  changes: ImportChange[];
  reason: string | null;
  assetId: string | null;
  kit: NewKit | null;
  edit: AssetEdit;
};

const KIND_WORDS: Record<string, AssetKind> = {
  websitehost: "web_host",
  website: "web_host",
  site: "web_host",
  domain: "web_host",
  officekit: "kit_item",
  kit: "kit_item",
  device: "device",
  computer: "device",
  laptop: "device",
};

/** Blank and "nobody" words our own pages show for an empty value. */
const EMPTY_WORDS = new Set(["", "unassigned", "notset", "none"]);
const lower = (s: string) => s.trim().toLowerCase();
const chars = (s: string) => Array.from(s).length;
const choice = <T extends string>(value: string, allowed: readonly T[], labels: Record<T, string>): T | null => allowed.find((v) => v === lower(value) || lower(labels[v]) === lower(value)) ?? null;

/** The details a row asks for, only where they differ from what the asset has now. */
function wanted(row: ImportRow, asset: Omit<EditableAsset, "id" | "kind" | "status" | "status_reason">, people: ImportContext["people"]): { ok: true; edit: AssetEdit; changes: ImportChange[] } | { ok: false; reason: string } {
  const edit: AssetEdit = {};
  const changes: ImportChange[] = [];
  if (row.criticality && !EMPTY_WORDS.has(plain(row.criticality))) {
    const to = choice(row.criticality, CRITICALITIES, CRITICALITY_LABELS);
    if (!to) return { ok: false, reason: "Criticality must be Low, Normal or High." };
    if (to !== asset.criticality) {
      edit.criticality = to;
      changes.push({ field: "Criticality", from: CRITICALITY_LABELS[asset.criticality], to: CRITICALITY_LABELS[to] });
    }
  }
  if (row.environment && !EMPTY_WORDS.has(plain(row.environment))) {
    const to = choice(row.environment, ENVIRONMENTS, ENVIRONMENT_LABELS);
    if (!to) return { ok: false, reason: "Environment must be Production, Staging, Development or Test." };
    if (to !== asset.environment) {
      edit.environment = to;
      changes.push({ field: "Environment", from: asset.environment && ENVIRONMENT_LABELS[asset.environment], to: ENVIRONMENT_LABELS[to] });
    }
  }
  if (!EMPTY_WORDS.has(plain(row.owner))) {
    const now = asset.responsible_user ? (people.find((p) => p.id === asset.responsible_user)?.email ?? "Former team member") : asset.responsible_name;
    if (lower(row.owner) !== lower(now ?? "")) {
      const person = people.find((p) => p.email && lower(p.email) === lower(row.owner));
      if (person) edit.responsible_user = person.id;
      else if (chars(row.owner) > 80) return { ok: false, reason: "Owner can be at most 80 characters." };
      else edit.responsible_name = row.owner;
      changes.push({ field: "Owner", from: now, to: person?.email ?? row.owner });
    }
  }
  if (chars(row.your_name) > 80) return { ok: false, reason: "Your name can be at most 80 characters." };
  if (row.your_name && row.your_name !== asset.display_name) {
    edit.display_name = row.your_name;
    changes.push({ field: "Your name", from: asset.display_name, to: row.your_name });
  }
  if (chars(row.notes) > 1000) return { ok: false, reason: "Notes can be at most 1,000 characters." };
  if (row.notes && row.notes !== asset.notes) {
    edit.notes = row.notes;
    changes.push({ field: "Notes", from: asset.notes, to: row.notes });
  }
  return { ok: true, edit, changes };
}

const BLANK_ASSET: Omit<EditableAsset, "id"> = {
  kind: "kit_item",
  criticality: "normal",
  environment: null,
  internet_facing_manual: null,
  internet_facing_note: null,
  ownership_mark: null,
  status: "active",
  status_reason: null,
  responsible_user: null,
  responsible_name: null,
  display_name: null,
  notes: null,
};

/** What saving each row would do. Saving the same list again gives "same" for every row that worked. */
export function planImport(rows: readonly ImportRow[], ctx: ImportContext): PlannedRow[] {
  const byName = new Map<string, KnownAsset[]>();
  const note = (key: string | null, asset: KnownAsset) => {
    if (!key) return;
    const list = byName.get(key);
    if (!list) byName.set(key, [asset]);
    else if (!list.includes(asset)) list.push(asset);
  };
  for (const a of ctx.assets) {
    note(a.kind === "web_host" ? a.asset_key : null, a);
    note(lower(a.label), a);
    note(a.display_name && lower(a.display_name), a);
  }
  const teamUserIds = new Set(ctx.people.map((p) => p.id));
  const seen = new Map<string, number>();
  let room = ctx.kit?.room ?? 0;

  return rows.map((row): PlannedRow => {
    const base: PlannedRow = { row, outcome: "problem", changes: [], reason: null, assetId: null, kit: null, edit: {} };
    const problem = (reason: string): PlannedRow => ({ ...base, reason });
    const allowed = (asset: EditableAsset, edit: AssetEdit): string | null => {
      const plan = planAssetEdit({ asset, edit, role: ctx.role, actorId: ctx.actorId, sources: [], teamUserIds, now: ctx.now });
      return plan.ok ? null : plan.error;
    };

    if (!row.name) return problem("This row has no name.");
    const kind = row.kind ? KIND_WORDS[plain(row.kind)] : undefined;
    if (row.kind && !kind) return problem(`Kind must be ${KIND_LABELS.web_host}, ${KIND_LABELS.device} or ${KIND_LABELS.kit_item}.`);

    const host = webHostKey(row.name);
    const found = [...new Set([...(byName.get(lower(row.name)) ?? []), ...(host ? (byName.get(host) ?? []).filter((a) => a.kind === "web_host") : [])])].filter((a) => !kind || a.kind === kind);
    if (found.length > 1) {
      const mixed = new Set(found.map((a) => a.kind)).size > 1;
      return problem(`${found.length} of your assets have this name. ${mixed ? "Fill in the kind column to say which." : "Give each one its own name in the register first."}`);
    }

    const asset = found[0];
    const key = asset ? asset.id : `new:${lower(row.name)}`;
    const earlier = seen.get(key);
    if (earlier !== undefined) return problem(`This is the same asset as row ${earlier}.`);

    if (asset) {
      seen.set(key, row.line);
      const w = wanted(row, asset, ctx.people);
      if (!w.ok) return problem(w.reason);
      if (w.changes.length === 0) return { ...base, outcome: "same", assetId: asset.id };
      const refused = allowed(asset, w.edit);
      if (refused) return problem(refused);
      return { ...base, outcome: "update", changes: w.changes, assetId: asset.id, edit: w.edit };
    }

    if (kind !== "kit_item") {
      if (kind === "device") return problem("Not on your register. Devices join it when the device agent is installed on them.");
      if (kind === "web_host" || (host && host.includes("."))) return problem("Not on your register. Add it as a site to monitor first, then import this row again.");
      return problem(`Not on your register. If it's equipment, put ${KIND_LABELS.kit_item} in the kind column to add it.`);
    }
    if (!ctx.kit) return problem("Not on your register. Only the account owner can add office kit, on the Pro plan and above.");
    if (ctx.kit.names.has(lower(row.name))) return problem("Already on your office kit list, but not on the register yet. It joins overnight; import this row again after that.");
    if (chars(row.name) > 80) return problem("Name can be at most 80 characters.");
    if (chars(row.model) > 60 || chars(row.version) > 60) return problem("Model and version can be at most 60 characters each.");
    const quantity = row.quantity ? Number(row.quantity) : 1;
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 10_000) return problem("Quantity must be a whole number from 1 to 10,000.");
    const w = wanted(row, BLANK_ASSET, ctx.people);
    if (!w.ok) return problem(w.reason);
    const refused = allowed({ ...BLANK_ASSET, id: "new" }, w.edit);
    if (refused) return problem(refused);
    if (room <= 0) return problem("Your office kit list is full. Remove items you no longer use first.");
    room -= 1;
    seen.set(key, row.line);
    return { ...base, outcome: "add", changes: w.changes, edit: w.edit, kit: { name: row.name, model: row.model || null, version: row.version || null, quantity } };
  });
}
