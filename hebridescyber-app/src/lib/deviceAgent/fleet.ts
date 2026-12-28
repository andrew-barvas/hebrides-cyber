// The device list summed up for the charts: how the account stands now, by
// operating system, and which overdue updates would help the most devices.
// Pure, and safe in the browser.
export type FleetStatus = "passes" | "at_risk" | "fails" | "no_evidence";
export type FleetDevice = {
  status: string;
  os: { family: string | null };
  evaluation: { overdue?: { key: string; title: string }[] } | null;
};
export type FleetCounts = Record<FleetStatus, number>;

const OS_NAMES: Record<string, string> = { windows: "Windows", macos: "macOS", linux: "Linux" };
export const TOP_UPDATES = 5;

/** Only a recent answer counts. Silent, lapsed and new devices have none. */
export function fleetStatus(status: string): FleetStatus {
  return status === "passes" || status === "at_risk" || status === "fails" ? status : "no_evidence";
}

export function summariseFleet(devices: readonly FleetDevice[]) {
  const empty = (): FleetCounts => ({ passes: 0, at_risk: 0, fails: 0, no_evidence: 0 });
  const total = empty();
  const byOs = new Map<string, FleetCounts>();
  const updates = new Map<string, { title: string; devices: number }>();
  for (const d of devices) {
    const status = fleetStatus(d.status);
    total[status]++;
    const os = OS_NAMES[d.os.family ?? ""] ?? "Not reported yet";
    if (!byOs.has(os)) byOs.set(os, empty());
    byOs.get(os)![status]++;
    // An old list may name updates installed since.
    if (status === "no_evidence") continue;
    for (const key of new Set((d.evaluation?.overdue ?? []).map((i) => i.key))) {
      const item = d.evaluation!.overdue!.find((i) => i.key === key)!;
      const seen = updates.get(key);
      if (seen) seen.devices++;
      else updates.set(key, { title: item.title, devices: 1 });
    }
  }
  const size = (c: FleetCounts) => c.passes + c.at_risk + c.fails + c.no_evidence;
  return {
    total,
    byOs: [...byOs].map(([os, counts]) => ({ os, counts, devices: size(counts) })).sort((a, b) => b.devices - a.devices || a.os.localeCompare(b.os)),
    topUpdates: [...updates].map(([key, u]) => ({ key, ...u })).sort((a, b) => b.devices - a.devices || a.title.localeCompare(b.title)).slice(0, TOP_UPDATES),
    updatesOverdue: updates.size,
  };
}
