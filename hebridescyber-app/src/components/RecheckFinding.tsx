"use client";

// "Check it's fixed" on one finding (E-30), on a scan report and in the findings
// list. The server picks the smallest check that can answer honestly
// (api/scans/[id]/retest-finding.ts): a quick scan, only the tool that found it,
// or the site's own full scan. The last has nothing to wait for on the page.
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import type { RecheckBy } from "@/lib/findingRetest";

type State = "idle" | "checking" | "queued" | "later" | "fixed" | "still-present" | "not-checked" | "error";

/** Quick: about three minutes, as any "Scan now" click. One deep tool: 45 minutes. */
const WAIT = { quick: { every: 4_000, times: 45 }, tool: { every: 15_000, times: 180 } } as const;

export default function RecheckFinding({
  scanId,
  token,
  checkId,
  by,
  of,
  inList = false,
}: {
  /** A scan whose results hold this finding. */
  scanId: string;
  token: string;
  checkId: string;
  /** Says so on the button when it takes a full scan. Leave out where the page already does. */
  by?: RecheckBy;
  /** Names the finding to a screen reader, where there are many of these on a page. */
  of?: string;
  inList?: boolean;
}) {
  const [state, setState] = useState<State>("idle");
  const [message, setMessage] = useState("");
  const [newScanId, setNewScanId] = useState<string | null>(null);
  const gone = useRef(false);
  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
    };
  }, []);

  async function recheck() {
    setState("checking");
    setMessage("Re-checking…");
    try {
      const res = await fetch(`/api/scans/${scanId}/retest-finding`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ checkId }),
      });
      const started = (await res.json().catch(() => null)) as { scanId?: string | null; mode?: string; error?: string } | null;
      if (!res.ok || !started) throw new Error(started?.error ?? "Could not start the recheck. Try again shortly.");
      if (!started.scanId) return setState("queued");

      const oneTool = started.mode === "tool";
      // A single tool's recheck keeps no report to link to.
      setNewScanId(oneTool ? null : started.scanId);
      if (oneTool) setMessage("Running just the check that found this. It can take up to half an hour; you can leave this page.");

      const url = `/api/scans/${started.scanId}/retest-finding?checkId=${encodeURIComponent(checkId)}`;
      const ask = async () => {
        const answer = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
        if (!answer.ok) throw new Error(`Recheck status check failed (${answer.status})`);
        return ((await answer.json()) as { outcome: string }).outcome;
      };
      const wait = WAIT[oneTool ? "tool" : "quick"];
      let outcome = await ask();
      for (let n = 0; outcome === "running" && n < wait.times; n++) {
        await new Promise((resolve) => setTimeout(resolve, wait.every));
        if (gone.current) return;
        outcome = await ask();
      }
      if (outcome === "running") return setState("later");
      if (outcome === "failed") throw new Error("Recheck scan failed. Try again.");
      setState(outcome === "still_present" ? "still-present" : outcome === "fixed" ? "fixed" : "not-checked");
    } catch (err) {
      setMessage((err as Error).message);
      setState("error");
    }
  }

  if (state === "idle") {
    return (
      <Button size="sm" variant="secondary" className={inList ? "max-md:h-11" : "mt-3 print:hidden"} onClick={recheck}>
        Check it&apos;s fixed{by === "full" && " (full scan)"}
        {of && <>{" "}<span className="sr-only">for {of}</span></>}
      </Button>
    );
  }
  const text = inList ? "text-xs" : "mt-3 text-xs print:hidden";
  const link = "text-neon underline hover:no-underline";
  const scanLink = newScanId && (
    <Link href={`/dashboard/scans/${newScanId}`} className={link}>
      See the new report
    </Link>
  );
  const again = (label: string) => (
    <Button size="sm" variant="ghost" onClick={recheck}>
      {label}
      {of && <>{" "}<span className="sr-only">for {of}</span></>}
    </Button>
  );
  return (
    <div role="status" className={`${text} text-cybermuted`}>
      {state === "checking" && message}
      {state === "queued" && (
        <>
          A full scan of this site is queued. Deep checks can take an hour or more; the result will be in{" "}
          <Link href="/dashboard/scans" className={link}>
            your scans
          </Link>
          .
        </>
      )}
      {state === "later" &&
        (inList ? (
          "Still checking. Reload this page in a while to see the answer."
        ) : (
          <>
            Still checking. The answer will show on{" "}
            <Link href="/dashboard/findings" className={link}>
              your findings
            </Link>
            .
          </>
        ))}
      {state === "not-checked" && (
        <span className="text-warning">We couldn&apos;t recheck this: the check that found it didn&apos;t finish this time. That doesn&apos;t mean it&apos;s fixed.</span>
      )}
      {state === "fixed" && (
        <>
          <span className="font-semibold text-neon">✓ Fixed — confirmed just now.</span> {inList && "It leaves this list when you next load it. "}
          {scanLink}
        </>
      )}
      {state === "still-present" && (
        <>
          <span className="font-semibold text-warning">Still present as of just now.</span> {scanLink} {again("Check again")}
        </>
      )}
      {state === "error" && (
        <>
          <span className="text-danger">{message}</span> {again("Try again")}
        </>
      )}
    </div>
  );
}
