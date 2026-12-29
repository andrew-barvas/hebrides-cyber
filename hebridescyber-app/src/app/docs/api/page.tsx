import type { Metadata } from "next";
import Link from "next/link";
import { ERRORS, NOTICE_MONTHS, publishedScopeHelp, referenceGroups, type Field, type ReferenceEntry } from "@/lib/apiContract/reference";

// Built once at deploy time from the same contract as /openapi.json.
export const dynamic = "force-static";

export const metadata: Metadata = {
  title: "API reference: scans, findings, sites and threats — Hebrides Cyber",
  description: "Every route of the Hebrides Cyber API: what to send, what comes back, the scope each needs, error codes and how much notice we give before a change.",
  alternates: { canonical: "/docs/api" },
};

const EXAMPLE = `curl https://www.hebridescyber.co.uk/api/v1/scans \\
  -H "Authorization: Bearer $HEBRIDES_CYBER_API_KEY"`;

const ASSISTANT_CONFIG = `{
  "mcpServers": {
    "hebrides-cyber": {
      "type": "http",
      "url": "https://www.hebridescyber.co.uk/api/mcp",
      "headers": { "Authorization": "Bearer YOUR_API_KEY" }
    }
  }
}`;

/** The test holds this to the tools themselves (src/lib/assistant/tools.ts). */
const ASSISTANT_TOOLS: Array<{ name: string; scopes: string; about: string }> = [
  { name: "account_summary", scopes: "summary:read", about: "Counts for the whole account." },
  { name: "what_to_fix_first", scopes: "findings:read", about: "The most urgent open findings, and why each is where it is." },
  { name: "list_findings", scopes: "findings:read", about: "Open findings, with filters." },
  { name: "explain_finding", scopes: "findings:read and scans:read", about: "One finding: what it is, why it matters and how to fix it." },
  { name: "latest_scan", scopes: "scans:read", about: "A site's latest scan: when it ran, its score, and what is new or fixed." },
  { name: "list_sites", scopes: "sites:read", about: "The sites you monitor." },
  { name: "threat_exposures", scopes: "threats:read", about: "What is exposed to the threats we track. On the plans that include the Threat Watch API." },
  { name: "list_devices", scopes: "devices:read", about: "Your devices and their patch status. On the plans that include device reporting." },
];

const link = "text-neon hover:underline";

function Code({ children }: { children: string }) {
  return <code className="rounded-sm bg-cyberbg px-1 py-0.5 font-mono text-xs text-neon [overflow-wrap:anywhere]">{children}</code>;
}

function FieldList({ title, rows, note }: { title: string; rows: Array<Field & { place?: string }>; note: (f: Field & { place?: string }) => string }) {
  if (rows.length === 0) return null;
  return (
    <div className="mt-4">
      <h4 className="mb-2 text-sm font-semibold">{title}</h4>
      <dl className="space-y-2 text-sm">
        {rows.map((f) => (
          <div key={`${f.place ?? ""}${f.name}`} className="border-l border-cyberborder pl-3">
            <dt className="font-mono text-xs text-neon [overflow-wrap:anywhere]">{f.name}</dt>
            <dd className="text-cybertext/70 [overflow-wrap:anywhere]">
              {f.type}
              {note(f)}
              {f.description && <span className="block text-cybertext/80">{f.description}</span>}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function Entry({ e }: { e: ReferenceEntry }) {
  return (
    <article id={e.id} aria-labelledby={`${e.id}-title`} className="scroll-mt-6 rounded-lg border border-cyberborder bg-cyberpanel p-5">
      <h3 id={`${e.id}-title`} className="text-lg font-semibold">{e.summary}</h3>
      <p className="mt-1 font-mono text-sm text-neon [overflow-wrap:anywhere]">
        {e.method} {e.path}
      </p>
      {e.retiring && (
        <p className="mt-3 rounded-md border border-warning/40 p-3 text-sm">
          Stops working on {e.retiring.stops}. {e.retiring.instead}
        </p>
      )}
      {e.description && <p className="mt-3 text-sm text-cybertext/80">{e.description}</p>}
      <p className="mt-3 text-sm text-cybertext/70">
        Scope: <Code>{e.scope}</Code>
      </p>
      <FieldList title="In the address" rows={e.params} note={(f) => (f.place === "path" ? ", part of the path" : "")} />
      <FieldList title="Optional headers" rows={e.headers} note={() => ""} />
      <FieldList title="Send as JSON" rows={e.body} note={(f) => (f.required ? ", required" : "")} />
      <h4 className="mt-4 mb-2 text-sm font-semibold">What comes back</h4>
      <p className="text-sm text-cybertext/80">
        <Code>{String(e.success.status)}</Code> {e.success.description}
        {e.unchanged && (
          <>
            {" "}
            <Code>200</Code> {e.unchanged}
          </>
        )}
      </p>
      {e.files.length > 0 && (
        <ul className="mt-2 space-y-1 text-sm text-cybertext/80">
          {e.files.map((f) => (
            <li key={f.type}>
              <Code>{f.type}</Code> {f.description}
            </li>
          ))}
        </ul>
      )}
      {e.response.length > 0 && (
        <details className="mt-3">
          <summary className="cursor-pointer text-sm text-neon max-md:py-3">
            Fields in the answer ({e.response.length})<span className="sr-only"> of {e.id}</span>
          </summary>
          <FieldList title="Fields" rows={e.response} note={(f) => (f.required ? "" : ", not always there")} />
        </details>
      )}
      <p className="mt-3 text-sm text-cybertext/70">
        Errors:{" "}
        {[...e.errors, 500].map((s, i) => (
          <span key={s}>
            {i > 0 && ", "}
            <a href="#errors" className={link}>{s}</a>
          </span>
        ))}
      </p>
    </article>
  );
}

export default function ApiReferencePage() {
  const groups = referenceGroups();
  return (
    <div className="min-h-screen bg-cyberbg text-cybertext">
      <div className="relative overflow-hidden border-b border-cyberborder px-6 py-20 text-center">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-40" aria-hidden="true" />
        <div className="relative">
          <h1 className="mx-auto max-w-2xl text-4xl font-bold sm:text-5xl">API reference</h1>
          <p className="mx-auto mt-4 max-w-xl text-cybertext/70">Run scans and read your results from your own tools. This page and the OpenAPI file are made from the same contract our tests hold the API to.</p>
          <div className="mt-8 flex flex-wrap justify-center gap-3">
            <Link href="/dashboard/integrations" className="rounded-md bg-neon px-6 py-2.5 text-sm font-semibold text-cyberbg shadow-glow hover:opacity-90">
              Create an API key
            </Link>
            <a href="/openapi.json" className="rounded-md border border-cybertext/20 px-6 py-2.5 text-sm font-semibold text-cybertext hover:border-neon hover:text-neon">
              Get the OpenAPI file
            </a>
          </div>
        </div>
      </div>

      <div className="mx-auto max-w-4xl space-y-14 px-6 py-16">
        <section aria-labelledby="start">
          <h2 id="start" className="mb-4 text-2xl font-bold">Your first request</h2>
          <p className="mb-4 text-sm leading-relaxed text-cybertext/80">
            Every request needs an API key, sent as a bearer token. A key is shown once, so keep it in your secret store. To run scans from a pipeline, start with the{" "}
            <Link href="/docs/ci" className={link}>CI templates</Link>.
          </p>
          <pre tabIndex={0} aria-label="Example request" className="overflow-x-auto rounded-md bg-cyberpanel p-4 text-xs leading-relaxed text-cybertext/80">{EXAMPLE}</pre>
        </section>

        <section aria-labelledby="changes">
          <h2 id="changes" className="mb-4 text-2xl font-bold">What may change, and how much notice you get</h2>
          <ul className="list-disc space-y-2 pl-5 text-sm leading-relaxed text-cybertext/80">
            <li>We may add routes, optional parameters, fields and new values to v1 at any time. Ignore what you don&apos;t know.</li>
            <li>Before we remove one, or change what it means, we give at least {NOTICE_MONTHS} months&apos; notice. It is marked here and as deprecated in the OpenAPI file, with the date it stops and what to use instead.</li>
            <li>The one exception is a change we have to make sooner because leaving it would put customers at risk.</li>
            <li>The words in <Code>error</Code> may change. Test the status or <Code>code</Code> instead.</li>
          </ul>
        </section>

        <section aria-labelledby="paging">
          <h2 id="paging" className="mb-4 text-2xl font-bold">Paging and limits</h2>
          <p className="text-sm leading-relaxed text-cybertext/80">
            Where a route takes <Code>cursor</Code>, send the <Code>next_cursor</Code> from the page before, and stop when it is null. A <Code>429</Code> means too many requests: wait for the number of seconds in its <Code>Retry-After</Code> header.
          </p>
        </section>

        <section aria-labelledby="scopes">
          <h2 id="scopes" className="mb-4 text-2xl font-bold">Scopes</h2>
          <p className="mb-4 text-sm text-cybertext/80">A key can do only what its scopes say. Choose the fewest it needs.</p>
          <dl className="space-y-3 text-sm">
            {publishedScopeHelp().map((s) => (
              <div key={s.scope}>
                <dt className="font-mono text-xs text-neon">{s.scope}</dt>
                <dd className="text-cybertext/70">{s.help}</dd>
              </div>
            ))}
          </dl>
        </section>

        <section aria-labelledby="assistant">
          <h2 id="assistant" className="mb-4 scroll-mt-6 text-2xl font-bold">Connect an AI assistant</h2>
          <p className="mb-4 text-sm leading-relaxed text-cybertext/80">
            An assistant that supports the Model Context Protocol (MCP) can answer questions such as &quot;what should I fix first?&quot; from your own scans. It can only read: it can&apos;t start a scan or change anything here. It is off until you add the <Code>assistant:read</Code> scope to a key.
          </p>
          <ol className="mb-4 list-decimal space-y-2 pl-5 text-sm leading-relaxed text-cybertext/80">
            <li>
              Under <Link href="/dashboard/integrations" className={link}>Integrations</Link>, create a key just for the assistant. Tick &quot;Connect an AI assistant&quot; and the Read scopes for what it may see. Leave the rest unticked.
            </li>
            <li>
              Add a remote (HTTP) MCP server to your assistant, with this address and your key in an <Code>Authorization</Code> header. Many take a file like the one below, but the setting&apos;s name varies, so follow your assistant&apos;s own instructions. Keep the key out of any file you share.
            </li>
            <li>Ask it something.</li>
          </ol>
          <pre tabIndex={0} aria-label="Example assistant settings" className="overflow-x-auto rounded-md bg-cyberpanel p-4 text-xs leading-relaxed text-cybertext/80">{ASSISTANT_CONFIG}</pre>
          <p className="mt-4 text-sm leading-relaxed text-cybertext/80">
            Your assistant has to let you set a header. One that only connects by signing in (OAuth) can&apos;t be used yet.
          </p>
          <h3 className="mt-6 mb-2 text-sm font-semibold">What it can ask, and the scopes each needs</h3>
          <dl className="space-y-3 text-sm">
            {ASSISTANT_TOOLS.map((t) => (
              <div key={t.name}>
                <dt className="font-mono text-xs text-neon [overflow-wrap:anywhere]">{t.name}: {t.scopes}</dt>
                <dd className="text-cybertext/70">{t.about}</dd>
              </div>
            ))}
          </dl>
          <h3 className="mt-6 mb-2 text-sm font-semibold">Before you connect one</h3>
          <ul className="list-disc space-y-2 pl-5 text-sm leading-relaxed text-cybertext/80">
            <li>What it reads goes to the company that runs the assistant, under your agreement with them. That includes your site names and their open weaknesses.</li>
            <li>Findings can repeat text from a scanned site, and someone who controls that site could write text meant to mislead an assistant. We remove hidden characters, shorten it and label it as quoted, but no label can stop every assistant being fooled. Be careful with an assistant that can also send messages, run commands or change files, and check what it proposes.</li>
            <li>An assistant can misread an answer. Check anything important in your dashboard. No findings is not proof that a site is secure.</li>
            <li>To stop it, revoke the key or untick the scope. That works on its next request.</li>
          </ul>
        </section>

        <nav aria-label="Routes" className="space-y-4">
          <h2 className="text-2xl font-bold">Routes</h2>
          {groups.map((g) => (
            <div key={g.id}>
              <p className="mb-1 text-sm font-semibold">{g.title}</p>
              <ul className="space-y-1 text-sm">
                {g.entries.map((e) => (
                  <li key={e.id}>
                    <a href={`#${e.id}`} className={`${link} max-md:inline-block max-md:py-1.5`}>{e.summary}</a>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>

        {groups.map((g) => (
          <section key={g.id} aria-labelledby={`group-${g.id}`}>
            <h2 id={`group-${g.id}`} className="mb-4 text-2xl font-bold">{g.title}</h2>
            <div className="space-y-6">
              {g.entries.map((e) => (
                <Entry key={e.id} e={e} />
              ))}
            </div>
          </section>
        ))}

        <section aria-labelledby="errors">
          <h2 id="errors" className="mb-4 scroll-mt-6 text-2xl font-bold">Errors</h2>
          <p className="mb-4 text-sm text-cybertext/80">
            Every error is JSON with <Code>error</Code>, in words, and for some a fixed <Code>code</Code>.
          </p>
          <dl className="space-y-3 text-sm">
            {ERRORS.map((e) => (
              <div key={e.status}>
                <dt className="font-mono text-xs text-neon">{e.status}</dt>
                <dd className="text-cybertext/70">{e.text.replace(/`/g, "")}</dd>
              </div>
            ))}
          </dl>
        </section>
      </div>
    </div>
  );
}
