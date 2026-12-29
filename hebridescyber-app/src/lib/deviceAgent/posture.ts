// What a device's report says about its protections: which are on, whether it
// has room and has restarted for updates, and which risky services other
// machines can reach. Pure, and safe in the browser.
//
// "Couldn't check" is never good news and never a problem: only what the agent
// read for certain counts as either. The agent's half is
// agent/internal/collect/posture.go.
import type { DeviceInventory } from "./inventorySchema";

export type PostureState = "ok" | "problem" | "unknown" | "not_applicable";
export type Disk = { name: string; total_mb: number; used_percent: number };
export type OpenPort = { protocol: string; port: number; program: string };
type StoredItem = { id: PostureId; state: PostureState; detail: string | null };
/** agent_devices.posture. Names and advice are added when it's read, so they can improve. */
export type StoredPosture = {
  items: StoredItem[];
  administrators: number | null;
  started_at: string | null;
  restart_needed: boolean | null;
  disks: Disk[];
  /** null when the list couldn't be read, which isn't the same as none. */
  open_ports: OpenPort[] | null;
};

export const FULL_DISK_PERCENT = 90;
/** A full disk that was reported counts as dealt with only below this, so one hovering at the limit isn't reported daily. */
export const DISK_CLEAR_PERCENT = 85;
export const RESTART_DAYS = 7;
const DAY_MS = 86_400_000;

/** Services that are unencrypted, or meant for other programs rather than for a network. */
const RISKY_PORTS: Record<number, string> = {
  21: "FTP",
  23: "Telnet",
  1433: "SQL Server",
  2375: "Docker without a password",
  3306: "MySQL",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  9200: "Elasticsearch",
  27017: "MongoDB",
};

const ITEMS = {
  disk_encryption: { label: "Disk encryption", problem: "Disk encryption is off", fix: "Turn on BitLocker on Windows, or full-disk encryption (LUKS) on Linux, so a lost or stolen device can't be read. On Linux this usually means reinstalling, so plan it. A server in a locked room or a cloud data centre may already be covered another way." },
  firewall: { label: "Firewall", problem: "The firewall is off", fix: "Turn the firewall on for every network, including public ones. On Windows: Windows Security, then Firewall & network protection. On Linux: allow the services you need, SSH included, before you turn on ufw or firewalld." },
  antivirus: { label: "Malware protection", problem: "Malware protection isn't running", fix: "Turn Microsoft Defender or your own antivirus back on. If you removed it for a reason, put another product in its place." },
  antivirus_current: { label: "Malware definitions", problem: "Malware definitions are out of date", fix: "Open the antivirus and update it. If updates keep failing, check the device can reach the internet and the licence hasn't ended." },
  auto_updates: { label: "Automatic updates", problem: "Automatic updates are off", fix: "Let the device install security updates by itself. On Windows, turn the Windows Update service or policy back on. On Ubuntu and Debian, install and enable unattended-upgrades; on Red Hat systems, dnf-automatic." },
  screen_lock: { label: "Screen lock", problem: "The screen doesn't lock by itself", fix: "Set the screen to lock after 15 minutes or less and ask for a password to come back." },
  remote_login: { label: "Remote sign-in", problem: "Remote sign-in is weaker than it should be", fix: "For Remote Desktop, turn on Network Level Authentication, or turn Remote Desktop off. For SSH, use keys instead of passwords, and test that a key works before you turn passwords off." },
  guest_account: { label: "Guest account", problem: "The guest account can sign in", fix: "Disable the guest account, so everyone who uses the device has their own." },
  disk_space: { label: "Disk space", problem: "A disk is nearly full", fix: "Free some space or add more. Updates fail when there's no room for them." },
  restart: { label: "Restart after updates", problem: "Updates are waiting for a restart", fix: "Restart the device. Until then it's still running the old, unpatched versions." },
  risky_services: { label: "Services open to other machines", problem: "Services are open to other machines that usually shouldn't be", fix: "If only programs on this device use them, make them listen on 127.0.0.1. Otherwise let in only the machines that need them, with the firewall. A firewall may already be doing this: the agent sees what is listening, not what gets through." },
} as const;
export type PostureId = keyof typeof ITEMS;
export const POSTURE_IDS = Object.keys(ITEMS) as PostureId[];
const isPostureId = (id: string): id is PostureId => Object.hasOwn(ITEMS, id);

const FROM_AGENT: Record<string, PostureState> = { on: "ok", off: "problem", unknown: "unknown", not_applicable: "not_applicable" };

/** Null when the agent is too old to send any of this. */
export function evaluatePosture(inventory: Pick<DeviceInventory, "settings" | "health" | "ports">, now: Date): StoredPosture | null {
  const { settings, health, ports } = inventory;
  if (!settings?.checked && !health?.checked && !ports?.checked) return null;
  const items: StoredItem[] = [];
  if (settings?.checked) {
    for (const s of settings.items) {
      if (isPostureId(s.id) && !items.some((i) => i.id === s.id)) items.push({ id: s.id, state: FROM_AGENT[s.state], detail: s.detail || null });
    }
  }
  if (health?.checked) items.push(diskItem(health.disks), restartItem(health.restart_needed, health.started_at, now));
  if (ports?.checked) {
    const risky = ports.open.filter((p) => RISKY_PORTS[p.port]);
    const named = [...new Set(risky.map((p) => `${RISKY_PORTS[p.port]} (port ${p.port})`))];
    items.push({ id: "risky_services", state: risky.length > 0 ? "problem" : "ok", detail: named.length > 0 ? named.join(", ") : null });
  }
  return {
    items,
    administrators: (settings?.checked ? settings.admins : null) ?? null,
    started_at: (health?.checked && health.started_at) || null,
    restart_needed: (health?.checked ? health.restart_needed : null) ?? null,
    disks: health?.checked ? health.disks : [],
    open_ports: ports?.checked ? ports.open.map(({ protocol, port, program }) => ({ protocol, port, program })) : null,
  };
}

function diskItem(disks: readonly Disk[]): StoredItem {
  const full = disks.filter((d) => d.used_percent >= FULL_DISK_PERCENT);
  const state = full.length > 0 ? "problem" : disks.length > 0 ? "ok" : "unknown";
  return { id: "disk_space", state, detail: full.length > 0 ? full.map((d) => `${d.name} is ${d.used_percent}% full`).join(", ") : null };
}

function restartItem(needed: boolean | null, startedAt: string, now: Date): StoredItem {
  const days = Math.floor((now.getTime() - Date.parse(startedAt)) / DAY_MS);
  const up = Number.isFinite(days) && days >= 0 ? `Last started ${days === 0 ? "today" : `${days} day${days === 1 ? "" : "s"} ago`}` : null;
  if (needed === null) return { id: "restart", state: "unknown", detail: up };
  // A restart owed since yesterday's updates is normal; one put off for a week isn't.
  if (needed && up !== null && days >= RESTART_DAYS) return { id: "restart", state: "problem", detail: up };
  return { id: "restart", state: needed && up === null ? "unknown" : "ok", detail: needed ? "A restart is waiting" : up };
}

/** What's stored, for people: with names and what to do about each problem. */
export function describePosture(stored: unknown) {
  const p = stored as StoredPosture | null;
  if (!p || !Array.isArray(p.items)) return null;
  const items = p.items
    .filter((i) => isPostureId(i.id))
    .map((i) => ({ id: i.id, label: ITEMS[i.id].label, state: i.state, detail: i.detail, fix: i.state === "problem" ? ITEMS[i.id].fix : null }));
  return { ...p, items, problem_count: items.filter((i) => i.state === "problem").length };
}
export type DescribedPosture = NonNullable<ReturnType<typeof describePosture>>;

export const problemTitle = (id: PostureId): string => ITEMS[id].problem;

/** The problems an owner should know about after this report, given what they knew before. */
export function nextTold(posture: StoredPosture, told: readonly string[]): { told: string[]; fresh: PostureId[] } {
  const state = new Map(posture.items.map((i) => [i.id as string, i.state]));
  const cleared = (id: string) => {
    if (id === "disk_space" && posture.disks.some((d) => d.used_percent >= DISK_CLEAR_PERCENT)) return false;
    // Not being able to look this time doesn't mean it was fixed.
    return state.get(id) === "ok" || state.get(id) === "not_applicable";
  };
  const kept = told.filter((id) => !cleared(id));
  const fresh = POSTURE_IDS.filter((id) => state.get(id) === "problem" && !kept.includes(id));
  return { told: [...kept, ...fresh].sort(), fresh };
}
