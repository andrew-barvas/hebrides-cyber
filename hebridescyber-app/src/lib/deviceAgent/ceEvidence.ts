// What the device agent's reports say about a customer's Cyber Essentials
// answers (AG-13). Shown beside each answer, and in the evidence pack and
// questionnaire drafts. Pure apart from the loader; safe in the browser.
//
// The rules:
//   - it never answers for the customer: their devices may not all have the
//     agent, and one that has it may be out of scope
//   - a device that is silent, lapsed, or couldn't read a setting is "not
//     known": neither good nor bad (CLAUDE.md rule 7)
//   - only a setting the question really asks for can contradict a "Yes"
//   - names stay in the dashboard. A document says how many
import type { SupabaseClient } from "@supabase/supabase-js";
import { readAllRows, type ReadError } from "../pagedRead";
import { displayStatus } from "./patchRule";
import type { PostureId, PostureState } from "./posture";

const NAMES_SHOWN = 5;

export type CeDeviceRow = {
  name: string;
  last_seen_at: string | null;
  token_expires_at: string;
  patch_status: string;
  posture: unknown;
  last_match: { osEol?: { state?: string } | null } | null;
};
const COLUMNS = "id, name, last_seen_at, token_expires_at, patch_status, posture, last_match";

type Check = {
  label: string;
  good: string;
  bad: string;
  /** Said when it contradicts an answer. Without it, it is only shown. */
  conflict?: string;
  read: PostureId | ((row: CeDeviceRow) => PostureState);
};

const osState = (row: CeDeviceRow): PostureState => (row.last_match?.osEol?.state === "supported" ? "ok" : row.last_match?.osEol?.state === "unsupported" ? "problem" : "unknown");
const patchState = (row: CeDeviceRow): PostureState => (row.patch_status === "passes" || row.patch_status === "at_risk" ? "ok" : row.patch_status === "fails" ? "problem" : "unknown");

/** By question key (ceSelfAssessment.ts). */
const CHECKS: Record<string, Check[]> = {
  "firewalls.host": [{ label: "Firewall", good: "on", bad: "off", conflict: "the firewall is off", read: "firewall" }],
  "secure-config.default-accounts": [{ label: "Guest account", good: "off", bad: "can sign in", conflict: "the guest account can sign in", read: "guest_account" }],
  // The agent sees what is listening. A firewall may already refuse it.
  "secure-config.software-removed": [{ label: "Services open to other machines that usually shouldn't be", good: "none", bad: "some to review", read: "risky_services" }],
  // Says nothing about a PIN's strength or a lockout.
  "secure-config.device-lock": [{ label: "Screen locks by itself", good: "yes", bad: "no", read: "screen_lock" }],
  "malware.protection": [{ label: "Malware protection", good: "running", bad: "not running", conflict: "malware protection isn't running", read: "antivirus" }],
  "malware.updates": [{ label: "Malware definitions", good: "up to date", bad: "out of date", conflict: "malware definitions are out of date", read: "antivirus_current" }],
  "updates.supported": [{ label: "Operating system", good: "supported", bad: "no longer supported", conflict: "the operating system is no longer supported", read: osState }],
  "updates.patch-window": [
    { label: "High-risk updates more than 14 days old", good: "none waiting", bad: "some waiting", conflict: "high-risk updates are more than 14 days late", read: patchState },
    { label: "Automatic updates", good: "on", bad: "off", read: "auto_updates" },
  ],
  // A late update can be the system's or an application's. It counts against the question above, and is shown here too.
  "updates.patch-window-apps": [{ label: "High-risk updates more than 14 days old, system or application", good: "none waiting", bad: "some waiting", read: patchState }],
};
const ADMIN_KEY = "user-access.admin-separation";
export const CE_DEVICE_QUESTIONS: readonly string[] = [...Object.keys(CHECKS), ADMIN_KEY];

export type DeviceCheckCounts = { ok: number; problem: number; unknown: number; /** The first few with the problem. */ names: string[] };
export type DeviceCeEvidence = {
  /** Every device that hasn't been removed. */
  total: number;
  /** Those with a current report. */
  reporting: number;
  /** The newest report. */
  asOf: string | null;
  checks: Record<string, DeviceCheckCounts[]>;
  administrators: { read: number; min: number; max: number };
};

function readPosture(row: CeDeviceRow, id: PostureId): PostureState {
  const items = (row.posture as { items?: Array<{ id: string; state: PostureState }> } | null)?.items;
  return (Array.isArray(items) && items.find((i) => i.id === id)?.state) || "unknown";
}

/** Null when no device has been added. `rows` leaves removed devices out. */
export function summariseCeDevices(rows: readonly CeDeviceRow[], now: Date): DeviceCeEvidence | null {
  if (rows.length === 0) return null;
  const current = (r: CeDeviceRow) => Date.parse(r.token_expires_at) > now.getTime() && !["never_reported", "stale"].includes(displayStatus(r.patch_status, r.last_seen_at, now));
  const fresh = new Set(rows.filter(current));
  const count = (check: Check): DeviceCheckCounts => {
    const c: DeviceCheckCounts = { ok: 0, problem: 0, unknown: 0, names: [] };
    for (const row of rows) {
      const state = !fresh.has(row) ? "unknown" : typeof check.read === "function" ? check.read(row) : readPosture(row, check.read);
      if (state === "not_applicable") continue;
      c[state]++;
      if (state === "problem" && c.names.length < NAMES_SHOWN) c.names.push(row.name);
    }
    return c;
  };
  const admins = [...fresh].map((r) => (r.posture as { administrators?: number | null } | null)?.administrators).filter((n): n is number => typeof n === "number");
  return {
    total: rows.length,
    reporting: fresh.size,
    asOf: [...fresh].map((r) => r.last_seen_at!).sort().at(-1) ?? null,
    checks: Object.fromEntries(Object.entries(CHECKS).map(([key, checks]) => [key, checks.map(count)])),
    administrators: { read: admins.length, min: admins.length ? Math.min(...admins) : 0, max: admins.length ? Math.max(...admins) : 0 },
  };
}

const devices = (n: number) => `${n} device${n === 1 ? "" : "s"}`;

export type DeviceLine = { state: "ok" | "problem" | "unknown"; text: string };

/** What to show beside one answer. Empty when the devices say nothing about it. */
export function deviceLines(e: DeviceCeEvidence, questionKey: string, { names = true }: { names?: boolean } = {}): DeviceLine[] {
  if (questionKey === ADMIN_KEY) {
    const { read, min, max } = e.administrators;
    const parts = [read > 0 && `${min === max ? min : `${min} to ${max}`} on each device (${devices(read)})`, e.total > read && `not known (${devices(e.total - read)})`].filter(Boolean);
    // A number isn't good or bad news by itself.
    return [{ state: "unknown", text: `Administrator accounts: ${parts.join(", ")}` }];
  }
  return (CHECKS[questionKey] ?? []).flatMap((check, i): DeviceLine[] => {
    const c = e.checks[questionKey]?.[i];
    if (!c || c.ok + c.problem + c.unknown === 0) return [];
    const more = c.problem - c.names.length;
    const who = names ? `: ${c.names.join(", ")}${more > 0 ? ` and ${more} more` : ""}` : "";
    const parts = [c.ok > 0 && `${check.good} (${devices(c.ok)})`, c.problem > 0 && `${check.bad} (${devices(c.problem)}${who})`, c.unknown > 0 && `not known (${devices(c.unknown)})`].filter(Boolean);
    return [{ state: c.problem > 0 ? "problem" : c.ok > 0 ? "ok" : "unknown", text: `${check.label}: ${parts.join(", ")}` }];
  });
}

/** How a device's report contradicts "Yes" to this question, or null. */
export function deviceConflict(e: DeviceCeEvidence | null | undefined, questionKey: string): string | null {
  const i = (CHECKS[questionKey] ?? []).findIndex((check, n) => check.conflict && (e?.checks[questionKey]?.[n]?.problem ?? 0) > 0);
  if (!e || i < 0) return null;
  return `${CHECKS[questionKey][i].conflict} on ${e.checks[questionKey][i].problem} of your ${devices(e.total)}`;
}

/** How many devices back up a "Yes" to all of these, when none contradicts it. Null when nothing does. */
export function deviceSupport(e: DeviceCeEvidence | null | undefined, questionKeys: readonly string[]): { devices: number; total: number } | null {
  if (!e) return null;
  const counts = questionKeys.map((key) => {
    const i = (CHECKS[key] ?? []).findIndex((check) => check.conflict);
    return i < 0 ? undefined : e.checks[key]?.[i];
  });
  if (counts.some((c) => !c || c.problem > 0 || c.ok === 0)) return null;
  return { devices: Math.min(...counts.map((c) => c!.ok)), total: e.total };
}

export type CeDevicesRead = { ok: true; evidence: DeviceCeEvidence | null } | { ok: false; error: ReadError };

export async function loadCeDevices(sb: SupabaseClient, ownerId: string, now: Date): Promise<CeDevicesRead> {
  const read = await readAllRows<CeDeviceRow & { id: string }>(() => sb.from("agent_devices").select(COLUMNS).eq("owner", ownerId).is("revoked_at", null));
  if (!read.ok) return read;
  return { ok: true, evidence: summariseCeDevices(read.rows.sort((a, b) => a.name.localeCompare(b.name)), now) };
}
