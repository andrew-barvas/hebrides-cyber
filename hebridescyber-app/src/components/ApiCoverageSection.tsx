// Which of an API's documented endpoints this scan checked (scanners/apiSpec.ts).
// "Skipped" and "failed" come first and say why: neither means "fine".
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { ApiSpecResult, EndpointCoverage } from "@/lib/scanners/apiSpec";
import { cn } from "@/lib/utils";

const ORDER: Record<EndpointCoverage["state"], number> = { failed: 0, skipped: 1, checked: 2 };
const LABEL: Record<EndpointCoverage["state"], string> = { failed: "Couldn't check", skipped: "Not checked", checked: "Checked" };
const COLOUR: Record<EndpointCoverage["state"], string> = { failed: "text-danger", skipped: "text-warning", checked: "text-cybertext" };

export function ApiCoverageSection({ result }: { result: ApiSpecResult | undefined }) {
  if (result?.status === "error") {
    return (
      <Card>
        <CardTitle>API endpoints</CardTitle>
        <p className="mt-2 text-sm text-warning">We couldn&apos;t check your API this time. That doesn&apos;t mean it&apos;s fine.</p>
      </Card>
    );
  }
  if (result?.status !== "completed" || !result.coverage?.length) return null;
  const total = result.endpointsTotal ?? result.coverage.length;
  const rows = [...result.coverage].sort((a, b) => ORDER[a.state] - ORDER[b.state]);
  return (
    <Card className="print:border-slate-300 print:bg-white">
      <CardHeader className="mb-2">
        <CardTitle>API endpoints</CardTitle>
        <CardDescription>
          {result.endpointsTested} of {total} checked, from {result.specSource === "stored" ? "the API file you uploaded" : "the API description published on the site"}. We only send requests that can&apos;t change your data.
        </CardDescription>
      </CardHeader>
      <details>
        <summary className="min-h-6 cursor-pointer text-sm font-medium text-neon max-md:min-h-11">See each endpoint</summary>
        <ul className="mt-2 divide-y divide-cyberborder text-sm">
          {rows.map((r) => (
            <li key={`${r.method} ${r.path}`} className="py-2">
              <p className="flex flex-wrap items-baseline justify-between gap-x-3">
                <span className="font-mono text-xs text-cybertext wrap-anywhere">
                  {r.method} {r.path}
                </span>
                <span className={cn("text-xs font-medium", COLOUR[r.state])}>{LABEL[r.state]}</span>
              </p>
              {r.reason && <p className="text-xs text-cybermuted">{r.reason}</p>}
            </li>
          ))}
        </ul>
        {total > rows.length && <p className="mt-2 text-xs text-cybermuted">And {total - rows.length} more endpoints not listed here.</p>}
      </details>
    </Card>
  );
}
