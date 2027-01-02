"use client";

// Which systems probably share a server or a certificate with one being tested
// (/api/engagements/<id>/system-map). For the customer and our team, on both
// screens. What couldn't be seen is always said: an empty map isn't "nothing
// is shared".
import type { MapPlace, SharedGroup, SystemMap as Map } from "@/lib/engagementSystemMap";
import { cn } from "@/lib/utils";
import { useEngagementPart } from "./useEngagementPart";

const FIRST_SYSTEMS = 12;
const PLACE: Readonly<Record<MapPlace, { label: string; className: string }>> = {
  in: { label: "Being tested", className: "border-neon/40" },
  left_out: { label: "Left out on purpose", className: "border-warning/60" },
  taken_out: { label: "Taken out part-way", className: "border-warning/60" },
  outside: { label: "Not in this test", className: "border-cyberborder" },
};

function heading(g: SharedGroup): string {
  const server = g.addresses.length > 0 ? `${g.unsure ? "Possibly" : "Probably"} the same server` : null;
  if (!server) return "The same certificate";
  return g.certificate ? `${server}, and the same certificate` : server;
}

function Group({ group, asTeam }: { group: SharedGroup; asTeam: boolean }) {
  const shown = group.systems.slice(0, FIRST_SYSTEMS);
  const more = group.systems.length - shown.length;
  const untested = group.systems.some((s) => s.place !== "in");
  return (
    <div className="space-y-2 rounded-md border border-cyberborder p-4">
      <h4 className="font-medium">{heading(group)}</h4>
      {group.addresses.length > 0 && <p className="break-words font-mono text-xs text-cybermuted">{group.addresses.join(", ")}</p>}
      <ul aria-label={heading(group)} className="flex flex-wrap gap-2">
        {shown.map((s) => (
          <li key={s.host} className={cn("min-w-0 rounded-md border px-3 py-2 text-sm", PLACE[s.place].className)}>
            <span className="block break-all font-mono">{s.host}</span>
            <span className="text-xs text-cybermuted">{PLACE[s.place].label}</span>
          </li>
        ))}
      </ul>
      {more > 0 && <p className="text-sm text-cybermuted">And {more} more.</p>}
      {group.certificate && <p className="text-sm text-cybermuted">Each one probably holds the same private key, so a copy taken from one would work for the others.</p>}
      {group.unsure && group.addresses.length > 0 && <p className="text-sm text-cybermuted">We couldn&apos;t tell whether all of these are behind a network that many sites share. If they are, they may be on separate servers.</p>}
      {untested && (
        <p className="text-sm">
          Somebody who broke into one that isn&apos;t being tested might reach the ones that are. {asTeam ? "Check the customer knows before testing starts." : "Send us a message if you'd like it tested too, or if testing its neighbour could cause you a problem."}
        </p>
      )}
    </div>
  );
}

const List = ({ items }: { items: readonly string[] }) => <span className="break-words font-mono">{items.join(", ")}</span>;

export function SystemMap({ engagementId, accessToken, asTeam = false }: { engagementId: string; accessToken: string; asTeam?: boolean }) {
  const { data, failed } = useEngagementPart<{ map?: Map }>(`/api/engagements/${engagementId}/system-map`, accessToken);
  const map = data?.map;
  if (!map) return failed ? <p className="mt-4 text-sm text-cybermuted">How these systems connect couldn&apos;t be loaded. Refresh to try again.</p> : null;
  if (map.groups.length + map.alone.length + map.behind.length + map.unknown.length === 0) return null;
  return (
    <div className="mt-4 space-y-3">
      <div className="max-w-2xl space-y-1">
        <h3 className="font-semibold">How {asTeam ? "these" : "your"} systems connect</h3>
        <p className="text-sm text-cybermuted">Worked out from scans we already hold, so it sends nothing to {asTeam ? "any" : "your"} systems.</p>
      </div>
      {map.groups.map((g) => (
        <Group key={g.systems.map((s) => s.host).join(" ")} group={g} asTeam={asTeam} />
      ))}
      <div className="space-y-1 text-sm text-cybermuted">
        {map.alone.length > 0 && (
          <p>
            Nothing shared that we can see: <List items={map.alone} />. This only compares systems scanned here in the last six months.
          </p>
        )}
        {map.behind.map((b) => (
          <p key={b.host}>
            <List items={[b.host]} /> is behind {b.network}, which hides its real server, so we can&apos;t tell what it shares.
          </p>
        ))}
        {map.unknown.length > 0 && (
          <p>
            Not known: <List items={map.unknown} />. We hold no address for {map.unknown.length === 1 ? "it" : "them"} from the last six months. A scan would fill this in.
          </p>
        )}
        {map.truncated && <p className="text-warning">There are more systems on this account than one map compares, so some links may be missing.</p>}
      </div>
    </div>
  );
}
