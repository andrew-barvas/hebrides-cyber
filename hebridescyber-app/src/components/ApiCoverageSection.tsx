// Which of an API's documented endpoints this scan checked, as anyone could
// (scanners/apiSpec.ts) and with the site's saved sign-in (scanners/apiSignedIn.ts).
// "Skipped" and "failed" come first and say why: neither means "fine".
import { Alert } from "@/components/ui/alert";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { ApiSignedInResult } from "@/lib/scanners/apiSignedIn";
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
  return (
    <Card className="print:border-slate-300 print:bg-white">
      <CardHeader className="mb-2">
        <CardTitle>API endpoints</CardTitle>
        <CardDescription>
          {result.endpointsTested} of {total} checked, from {result.specSource === "stored" ? "the API file you uploaded" : "the API description published on the site"}. We only send requests that can&apos;t change your data.
        </CardDescription>
      </CardHeader>
      <Endpoints coverage={result.coverage} total={total} />
    </Card>
  );
}

/** Says so when nothing was read, rather than leave a saved sign-in looking used. */
export function SignedInApiSection({ result }: { result: ApiSignedInResult | undefined }) {
  if (!result) return null;
  const about = "coverage" in result && result.coverage?.length ? { coverage: result.coverage, total: result.endpointsTotal ?? result.coverage.length, tested: result.endpointsTested ?? 0 } : null;
  if (!about && !result.note) return null;
  return (
    <Card className="print:border-slate-300 print:bg-white">
      <CardHeader className="mb-2">
        <CardTitle>API endpoints, signed in</CardTitle>
        {about && (
          <CardDescription>
            {about.tested} of {about.total} read with this site&apos;s saved sign-in. We only read, and never keep what an endpoint answers.
          </CardDescription>
        )}
      </CardHeader>
      {result.note && (
        <Alert variant={result.status === "not_configured" ? "info" : "warning"} className="mb-3">
          {result.note}
        </Alert>
      )}
      {about && <Endpoints coverage={about.coverage} total={about.total} />}
    </Card>
  );
}

function Endpoints({ coverage, total }: { coverage: EndpointCoverage[]; total: number }) {
  const rows = [...coverage].sort((a, b) => ORDER[a.state] - ORDER[b.state]);
  return (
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
  );
}
