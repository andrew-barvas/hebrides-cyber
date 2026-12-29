// The agent's inventory payload, validated field by field. Everything in it
// is untrusted: a device token can be copied off a machine, so the body is
// whatever its holder chooses to send.
//
// This is the server half of the contract in agent/internal/inventory/
// inventory.go: the limits are the same numbers. Unknown keys are stripped
// (never stored), so a newer agent that sends an extra field still reports.
//
// Schema version 2 (Threat Watch phase 4) adds `facts`: the .NET, Java, IIS,
// HTTP.sys and CPU collectors, each with its own `checked` flag. Version 1
// agents keep working: they send no facts, and the rules that need them
// answer Couldn't check. A facts block that doesn't validate is dropped (as
// if the agent hadn't sent it), never the whole report: a device keeps its
// patch status whatever one collector sent.
import { z } from "zod";

/** The newest payload version; the server accepts every version in ACCEPTED_SCHEMA_VERSIONS. */
export const INVENTORY_SCHEMA_VERSION = 2;
export const ACCEPTED_SCHEMA_VERSIONS = [1, 2] as const;
export const LIMITS = {
  software: 5000,
  pendingUpdates: 1000,
  hotfixes: 1000,
  errors: 20,
  short: 100,
  name: 200,
  error: 300,
  /** Install folders (Java runtimes). */
  path: 400,
  dotnetReleases: 20,
  dotnetUpdates: 500,
  dotnetRuntimes: 100,
  javaRuntimes: 100,
  cpuFeatures: 64,
  settings: 20,
  disks: 50,
  ports: 200,
  /** Request body limit; also the Next.js bodyParser sizeLimit on the route. */
  bodyBytes: 2 * 1024 * 1024,
} as const;

// No control characters: they have no business in a package name and would
// end up in the dashboard and in logs.
const CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const text = (max: number) =>
  z
    .string()
    .max(max, `must be ${max} characters or fewer`)
    .refine((s) => !CONTROL_RE.test(s), "must not contain control characters");
const optText = (max: number) => text(max).optional().default("");
const isoDate = z
  .string()
  .max(LIMITS.short)
  .refine((s) => s === "" || /^\d{4}-\d{2}-\d{2}$/.test(s), "must be YYYY-MM-DD")
  .optional()
  .default("");

const osSchema = z.object({
  family: z.enum(["windows", "macos", "linux"]),
  name: optText(LIMITS.name),
  version: optText(LIMITS.short),
  build: optText(LIMITS.short),
  release: optText(LIMITS.name),
  kernel: optText(LIMITS.short),
  arch: optText(LIMITS.short),
  distro_id: optText(LIMITS.short),
  distro_version_id: optText(LIMITS.short),
});

const softwareSchema = z.object({
  name: text(LIMITS.name).min(1, "is required"),
  version: text(LIMITS.short),
  publisher: optText(LIMITS.name),
  source: z.enum(["registry", "dpkg", "rpm", "pkgutil", "app"]),
  installed_at: isoDate,
  arch: optText(LIMITS.short),
  source_name: optText(LIMITS.name),
  source_version: optText(LIMITS.short),
});

const pendingSchema = z.object({
  id: text(LIMITS.name).min(1, "is required"),
  title: optText(LIMITS.name),
  version: optText(LIMITS.short),
  severity: z.enum(["", "critical", "important", "moderate", "low"]).optional().default(""),
  security: z.boolean(),
  released_at: isoDate,
  source: z.enum(["apt", "dnf", "softwareupdate", "windows-update"]),
});

const hotfixSchema = z.object({
  id: text(LIMITS.short).min(1, "is required"),
  installed_on: isoDate,
  description: optText(LIMITS.name),
});

// ---- Threat Watch facts (schema version 2) ----------------------------------------

const kbNumber = z.string().regex(/^KB\d{4,8}$/, "must be a KB number");
/** A block that fails validation reads as not sent (Couldn't check), never as a 400. */
const lenient = <T extends z.ZodType>(schema: T) => schema.optional().catch(undefined);

const dotnetFactsSchema = z.object({
  checked: z.boolean(),
  releases: z.array(text(LIMITS.short)).max(LIMITS.dotnetReleases).optional().default([]),
  updates: z.array(kbNumber).max(LIMITS.dotnetUpdates).optional().default([]),
  runtimes: z
    .array(z.object({ name: text(LIMITS.name).min(1), version: text(LIMITS.short).min(1) }))
    .max(LIMITS.dotnetRuntimes)
    .optional()
    .default([]),
});

const javaFactsSchema = z.object({
  checked: z.boolean(),
  runtimes: z
    .array(
      z.object({
        version: text(LIMITS.short).min(1),
        vendor: optText(LIMITS.name),
        build: optText(LIMITS.short),
        path: optText(LIMITS.path),
      })
    )
    .max(LIMITS.javaRuntimes)
    .optional()
    .default([]),
});

const factsSchema = z.object({
  dotnet: lenient(dotnetFactsSchema),
  java: lenient(javaFactsSchema),
  http_sys: lenient(z.object({ checked: z.boolean(), version: optText(LIMITS.short) })),
  iis: lenient(z.object({ checked: z.boolean(), installed: z.boolean(), version: optText(LIMITS.short) })),
  cpu: lenient(
    z.object({
      checked: z.boolean(),
      features: z
        .array(z.string().regex(/^[a-z0-9_]{2,32}$/))
        .max(LIMITS.cpuFeatures)
        .optional()
        .default([]),
      virtual_machine: z.boolean().nullable().optional().default(null),
      hypervisor: optText(LIMITS.short),
    })
  ),
});

// ---- Security settings, health and open ports -------------------------------------
// Sent by newer agents under any schema version (posture.ts says what they mean).

const settingsSchema = z.object({
  checked: z.boolean(),
  items: z
    .array(z.object({ id: z.string().regex(/^[a-z_]{2,40}$/), state: z.enum(["on", "off", "unknown", "not_applicable"]), detail: optText(LIMITS.name) }))
    .max(LIMITS.settings),
  admins: z.number().int().min(0).max(100_000).nullable().optional().default(null),
});

const healthSchema = z.object({
  checked: z.boolean(),
  started_at: z
    .string()
    .max(LIMITS.short)
    .refine((s) => s === "" || !Number.isNaN(Date.parse(s)), "must be an RFC 3339 time")
    .optional()
    .default(""),
  restart_needed: z.boolean().nullable().optional().default(null),
  disks: z.array(z.object({ name: text(LIMITS.name).min(1), total_mb: z.number().int().min(0), used_percent: z.number().int().min(0).max(100) })).max(LIMITS.disks),
});

const portsSchema = z.object({
  checked: z.boolean(),
  open: z.array(z.object({ protocol: z.enum(["tcp", "udp"]), port: z.number().int().min(1).max(65535), program: optText(LIMITS.short) })).max(LIMITS.ports),
});

export const inventorySchema = z.object({
  schema_version: z.union([z.literal(ACCEPTED_SCHEMA_VERSIONS[0]), z.literal(ACCEPTED_SCHEMA_VERSIONS[1])]),
  agent_version: text(LIMITS.short),
  collected_at: z.string().max(LIMITS.short).refine((s) => !Number.isNaN(Date.parse(s)), "must be an RFC 3339 time"),
  hostname: optText(LIMITS.name),
  os: osSchema,
  software: z.array(softwareSchema).max(LIMITS.software),
  software_checked: z.boolean(),
  pending_updates: z.array(pendingSchema).max(LIMITS.pendingUpdates),
  pending_updates_checked: z.boolean(),
  hotfixes: z.array(hotfixSchema).max(LIMITS.hotfixes).optional().default([]),
  facts: lenient(factsSchema),
  settings: lenient(settingsSchema),
  health: lenient(healthSchema),
  ports: lenient(portsSchema),
  truncated: z.boolean().optional().default(false),
  errors: z.array(text(LIMITS.error)).max(LIMITS.errors).optional().default([]),
});

export type DeviceInventory = z.infer<typeof inventorySchema>;
export type InventorySoftware = DeviceInventory["software"][number];
export type InventoryPendingUpdate = DeviceInventory["pending_updates"][number];
export type InventoryOs = DeviceInventory["os"];
export type InventoryFacts = NonNullable<DeviceInventory["facts"]>;
