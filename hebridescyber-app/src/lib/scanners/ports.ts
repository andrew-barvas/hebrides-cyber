// TCP port scanner — pure Node.js net.createConnection, no nmap binary
// required. Checks the 30 most security-relevant ports with a short timeout
// per connection. Runs all probes in parallel for speed.
import { createConnection } from "node:net";
import { pacedConnection } from "../testPace";
import { PORT_TARGETS, type PortRisk } from "./portRisk";

export type PortsResult =
  | { status: "checked"; openPorts: OpenPort[]; riskyPorts: OpenPort[]; /** checkIds whose probe proved nothing (findingLifecycle.ts). */ incompleteChecks?: string[] }
  | { status: "error"; note: string };

// The port, service, risk and reason classification lives in portRisk.ts, so
// networkExposure.ts (naabu+nmap discovery) classifies a discovered port the
// same way this base check does.
export type OpenPort = PortRisk;

const CONNECT_TIMEOUT_MS = 2_000;

/**
 * "silent": no reply, or a router said it can't be reached. A firewall that
 * drops the port and a dead network look the same here. "failed": our side
 * broke (DNS, sockets) or the connection was cut, which says nothing at all.
 */
export type Probe = "open" | "refused" | "silent" | "failed";

const SILENT_CODES = new Set(["ETIMEDOUT", "EHOSTUNREACH", "ENETUNREACH", "EHOSTDOWN"]);

function probeFromError(err: Error): Probe {
  // A host with several addresses fails with one error per address.
  const errors = err instanceof AggregateError ? err.errors : [err];
  const codes = errors.map((e) => String((e as { code?: unknown } | null)?.code));
  if (codes.includes("ECONNREFUSED")) return "refused";
  return codes.every((code) => SILENT_CODES.has(code)) ? "silent" : "failed";
}

export async function probePort(host: string, port: number): Promise<Probe> {
  await pacedConnection(host);
  return new Promise((resolve) => {
    const socket = createConnection({ host, port }, () => {
      socket.destroy();
      resolve("open");
    });
    socket.setTimeout(CONNECT_TIMEOUT_MS);
    socket.on("timeout", () => {
      socket.destroy();
      resolve("silent");
    });
    socket.on("error", (err) => resolve(probeFromError(err)));
  });
}

export async function checkOpenPorts(targetUrl: string): Promise<PortsResult> {
  const { hostname: host, port: sitePort } = new URL(targetUrl);

  try {
    const first = await Promise.all(PORT_TARGETS.map((t) => probePort(host, t.port)));

    // Silence means "firewalled" only from a host we can reach: one that
    // opened or refused another port. Otherwise the network may be dead.
    // The site's own port counts too, when it isn't one of those listed.
    const answered = (r: Probe) => r === "open" || r === "refused";
    if (!first.some(answered) && !(sitePort && answered(await probePort(host, Number(sitePort))))) {
      return { status: "error", note: "No port answered, open or closed, so open ports weren't checked." };
    }
    // Asked again, so that one lost packet doesn't pass for a firewall.
    const results = await Promise.all(first.map((r, i) => (r === "silent" ? probePort(host, PORT_TARGETS[i].port) : r)));

    const openPorts: OpenPort[] = PORT_TARGETS.filter((_, i) => results[i] === "open");
    const incompleteChecks = PORT_TARGETS.filter((_, i) => results[i] === "failed").map((t) => `ports.risky-port:${t.port}`);

    const riskyPorts = openPorts.filter((p) => p.risk === "critical" || p.risk === "high");

    return { status: "checked", openPorts, riskyPorts, ...(incompleteChecks.length ? { incompleteChecks } : {}) };
  } catch (err) {
    return { status: "error", note: `Port scan failed: ${(err as Error).message}` };
  }
}
