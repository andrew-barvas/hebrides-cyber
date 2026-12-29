// What one device's last report says about its protections, problems first.
import type { DescribedPosture, PostureState } from "@/lib/deviceAgent/posture";
import { cn } from "@/lib/utils";

const STATES: Record<PostureState, { label: string; tone: string }> = {
  problem: { label: "Needs attention", tone: "text-danger" },
  unknown: { label: "Couldn't check", tone: "text-warning" },
  ok: { label: "OK", tone: "text-neon" },
  not_applicable: { label: "Doesn't apply", tone: "text-cybermuted" },
};
const ORDER = Object.keys(STATES) as PostureState[];
const PORTS_SHOWN = 30;
const HEADING = "mb-1 font-mono text-xs uppercase tracking-wide text-cybermuted";

const size = (mb: number) => (mb >= 1024 * 1024 ? `${(mb / 1024 / 1024).toFixed(1)} TB` : `${Math.round(mb / 1024)} GB`);

export default function DeviceProtection({ posture }: { posture: DescribedPosture }) {
  const items = [...posture.items].sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state));
  const ports = posture.open_ports;
  const facts = [
    posture.administrators !== null && `${posture.administrators} administrator account${posture.administrators === 1 ? "" : "s"}`,
    posture.started_at && `last started ${new Date(posture.started_at).toLocaleDateString("en-GB")}`,
    ...posture.disks.map((d) => `${d.name} ${d.used_percent}% full of ${size(d.total_mb)}`),
  ].filter(Boolean);
  return (
    <div className="space-y-3">
      <div>
        <p className={HEADING}>Protection</p>
        <ul className="space-y-1 text-xs">
          {items.map((i) => (
            <li key={i.id} className="leading-relaxed">
              <span className="text-cybertext">{i.label}</span>: <span className={cn("font-medium", STATES[i.state].tone)}>{STATES[i.state].label}</span>
              {i.detail && <span className="break-words text-cybermuted"> · {i.detail}</span>}
              {i.fix && <span className="block text-cybermuted">{i.fix}</span>}
            </li>
          ))}
        </ul>
        {facts.length > 0 && <p className="mt-2 text-xs text-cybermuted">{facts.join(" · ")}</p>}
      </div>
      {ports && (
        <div>
          <p className={HEADING}>Listening for other machines</p>
          <p className="break-words text-xs text-cybermuted">
            {ports.length === 0
              ? "Nothing on this device is waiting for connections from other machines."
              : `${ports.slice(0, PORTS_SHOWN).map((p) => (p.program ? `${p.port} (${p.program})` : p.port)).join(", ")}${ports.length > PORTS_SHOWN ? ` and ${ports.length - PORTS_SHOWN} more` : ""}. A firewall may still refuse them.`}
          </p>
        </div>
      )}
    </div>
  );
}
