"use client";

import { Alert } from "@/components/ui/alert";
import type { useScanRights } from "@/lib/useScanRights";

/** Whose scan this is, and why some buttons aren't here. Nothing on your own. */
export function SharedScanNote({ state }: { state: ReturnType<typeof useScanRights>["state"] }) {
  if (state.kind === "unknown") return <Alert variant="warning">This scan belongs to another account, and we couldn&apos;t check what your role allows. Reload the page to try again.</Alert>;
  if (state.kind !== "shared") return null;
  const { role, ownerEmail, actions, ticketing } = state.rights;
  const can = ["read it", actions.includes("replay") && "scan the site again", actions.includes("recheck") && "recheck a finding", actions.includes("triage") && "mark findings", actions.includes("ticket") && ticketing && "raise tickets"].filter(Boolean) as string[];
  return (
    <Alert>
      This scan belongs to {ownerEmail ?? "another account"}. Your role on their team ({role}) lets you {can.length > 1 ? `${can.slice(0, -1).join(", ")} and ${can.at(-1)}` : can[0]}. Exports, sharing and the site&apos;s public profile
      stay with them.
    </Alert>
  );
}
