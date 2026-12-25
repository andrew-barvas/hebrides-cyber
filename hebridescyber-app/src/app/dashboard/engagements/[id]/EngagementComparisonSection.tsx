"use client";

// What changed since the test this one repeats (/api/engagements/<id>/comparison).
// Nothing is shown when there was no test before. A finding nobody looked for
// again is never listed as fixed.
import { useEffect, useState } from "react";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { NOTE_TEXT, type ComparedFinding, type Comparison } from "@/lib/engagementComparisonText";

export default function EngagementComparisonSection({ engagementId, accessToken }: { engagementId: string; accessToken: string }) {
  const [data, setData] = useState<Comparison | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let current = true;
    fetch(`/api/engagements/${engagementId}/comparison`, { headers: { Authorization: `Bearer ${accessToken}` } })
      .then(async (r) => {
        if (!r.ok) throw new Error(String(r.status));
        const { comparison } = (await r.json()) as { comparison: Comparison | null };
        if (current) setData(comparison);
      })
      .catch(() => current && setFailed(true));
    return () => {
      current = false;
    };
  }, [engagementId, accessToken]);

  if (failed) return <p className="mt-6 text-sm text-cybermuted">The comparison with your last test couldn&apos;t be loaded. Refresh to try again.</p>;
  if (!data) return null;
  return (
    <Card className="mt-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">Since your last test ({data.previous.reference})</CardTitle>
          <CardDescription>Compares the confirmed findings in the two published reports.</CardDescription>
        </div>
      </CardHeader>
      <div className="space-y-4">
        <Group title="Still there" findings={data.still} />
        <Group title="New" findings={data.new} />
        <Group title="Shown to be fixed" findings={data.gone.filter((f) => f.note === "fixed")} />
        <Group title="Not found or not checked this time" findings={data.gone.filter((f) => f.note !== "fixed")} />
        {data.still.length + data.new.length + data.gone.length === 0 && <p className="text-sm">Neither test confirmed any findings.</p>}
      </div>
    </Card>
  );
}

function Group({ title, findings }: { title: string; findings: ComparedFinding[] }) {
  if (findings.length === 0) return null;
  const heading = `${title}: ${findings.length}`;
  return (
    <div>
      <h3 className="text-sm font-semibold">{heading}</h3>
      <ul aria-label={heading} className="mt-1 space-y-1 text-sm">
        {findings.map((f, i) => (
          <li key={i} className="break-words">
            <span className="mr-2 text-xs uppercase text-cybermuted">{f.severity}</span>
            {f.title} <span className="font-mono text-xs text-cybermuted">{f.host}</span>
            {f.note !== "fixed" && NOTE_TEXT[f.note] && <span className="block text-xs text-cybermuted">{NOTE_TEXT[f.note]}</span>}
          </li>
        ))}
      </ul>
    </div>
  );
}
