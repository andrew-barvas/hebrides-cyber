"use client";

// "Add several at once" on the monitored sites card: paste a list or choose a
// CSV, see what would happen to each line, then add them. Each is added the
// same way as one typed by hand, so the plan's limit is the database's to keep.
import { useId, useRef, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { MAX_SITE_LINES, readSiteList, type SiteLineState, type SiteList } from "@/lib/siteList";
import { supabase } from "@/lib/supabaseClient";

const MAX_FILE_BYTES = 1024 * 1024;
const WORDS: Record<SiteLineState, string> = {
  add: "Will be added",
  already: "Already on your list",
  repeat: "Same site as one above",
  no_room: "Over your plan's limit",
  not_a_site: "Not a site address",
};

type Props = {
  existing: string[];
  room: number | null;
  onAdded: (url: string) => void;
  onDone: () => Promise<void>;
  /** An agency's clients to choose from, and how to give one the sites (null when it worked). */
  clients?: { id: string; name: string }[];
  chooseClient?: (urls: string[], clientId: string) => Promise<string | null>;
};

export function AddManySites({ existing, room, onAdded, onDone, clients = [], chooseClient }: Props) {
  const id = useId();
  const [text, setText] = useState("");
  const [preview, setPreview] = useState<SiteList | null>(null);
  const [progress, setProgress] = useState<string | null>(null);
  const status = useRef<HTMLParagraphElement>(null);
  const [result, setResult] = useState<{ added: number; failed: string[]; full: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [clientId, setClientId] = useState("");
  const [notGiven, setNotGiven] = useState<{ to: string; why: string } | null>(null);

  function change(next: string) {
    setText(next);
    setPreview(null);
    setResult(null);
    setError(null);
    setNotGiven(null);
  }

  async function chooseFile(file: File | undefined) {
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      setError("That file is too big. Choose one smaller than 1 MB.");
      return;
    }
    try {
      change(await file.text());
    } catch {
      setError("We couldn't read that file.");
    }
  }

  const toAdd = (preview?.lines ?? []).filter((l) => l.state === "add").map((l) => l.url!);

  async function add() {
    // Before the first wait, so a second click can't start a second run.
    setProgress("Adding");
    setError(null);
    // The button goes away with the preview; the keyboard stays here, where the result is said.
    status.current?.focus();
    const {
      data: { user },
    } = await supabase.auth.getUser().catch(() => ({ data: { user: null } }));
    if (!user) {
      setProgress(null);
      setError("We couldn't confirm you're signed in. Nothing was added. Reload the page and try again.");
      return;
    }
    const failed: string[] = [];
    const added: string[] = [];
    let full = false;
    // One at a time: the database counts what's already there before each one.
    for (const [i, url] of toAdd.entries()) {
      setProgress(`Adding ${i + 1} of ${toAdd.length}`);
      const { error: insertError } = await supabase.from("monitored_targets").insert({ owner: user.id, target_url: url });
      if (!insertError) {
        added.push(url);
        onAdded(url);
      } else if (insertError.code === "42501") {
        full = true;
        failed.push(...toAdd.slice(i));
        break;
      } else failed.push(url);
    }
    const client = clients.find((c) => c.id === clientId);
    if (client && chooseClient && added.length > 0) {
      const why = await chooseClient(added, client.id);
      setNotGiven(why ? { to: client.name, why } : null);
    }
    setProgress(null);
    setPreview(null);
    // What wasn't added stays in the box, ready to try again.
    setText(failed.join("\n"));
    setResult({ added: added.length, failed, full });
    await onDone();
  }

  return (
    <details className="mb-4 text-sm text-cybertext">
      <summary className="cursor-pointer text-xs text-cybermuted hover:text-neon max-md:py-3">Add several at once</summary>
      <div className="mt-3 space-y-3">
        <div className="space-y-1">
          <Label htmlFor={`${id}-list`}>Sites, one on each line</Label>
          <textarea
            id={`${id}-list`}
            rows={5}
            value={text}
            disabled={progress !== null}
            onChange={(e) => change(e.target.value)}
            placeholder={"client-one.co.uk\nhttps://client-two.com"}
            aria-describedby={`${id}-help`}
            className="w-full rounded-md border border-cyberborder bg-cyberbg px-3 py-2 font-mono text-xs text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40"
          />
          <p id={`${id}-help`} className="text-xs text-cybermuted">
            Or choose a CSV file. Other columns are ignored. At most {MAX_SITE_LINES} lines. Nothing is added until you&apos;ve seen the list.
          </p>
        </div>
        {clients.length > 0 && (
          <div className="max-w-sm space-y-1">
            <Label htmlFor={`${id}-client`}>Client for these sites</Label>
            <select
              id={`${id}-client`}
              value={clientId}
              disabled={progress !== null}
              onChange={(e) => setClientId(e.target.value)}
              className="h-9 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 max-md:h-11"
            >
              <option value="">None</option>
              {clients.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <input
            type="file"
            accept=".csv,.txt,text/csv,text/plain"
            aria-label="Choose a CSV file of sites"
            disabled={progress !== null}
            onChange={(e) => {
              void chooseFile(e.target.files?.[0]);
              e.target.value = "";
            }}
            className="max-w-full text-xs text-cybermuted"
          />
          <Button size="sm" disabled={!text.trim() || progress !== null} onClick={() => setPreview(readSiteList(text, existing, room))}>
            Check the list
          </Button>
        </div>

        {error && <Alert variant="danger">{error}</Alert>}

        {preview && (
          <div className="space-y-3">
            {preview.tooMany && <Alert variant="warning">Only the first {MAX_SITE_LINES} are shown. Add the rest separately.</Alert>}
            {preview.lines.length === 0 ? (
              <p className="text-cybermuted">There is nothing in that list.</p>
            ) : (
              <div role="region" aria-label="The list you gave" tabIndex={0} className="max-h-64 overflow-y-auto rounded-md border border-cyberborder focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40">
              <ul aria-label="What will happen" className="divide-y divide-cyberborder text-xs">
                {preview.lines.map((l, i) => (
                  <li key={i} className="flex flex-wrap justify-between gap-x-4 gap-y-1 px-3 py-2">
                    <span className="min-w-0 break-all font-mono">{l.url ?? l.text.slice(0, 120)}</span>
                    <span className={l.state === "add" ? "text-neon" : "text-cybermuted"}>{WORDS[l.state]}</span>
                  </li>
                ))}
              </ul>
              </div>
            )}
            <p className="text-xs text-cybermuted">Adding a site doesn&apos;t prove it&apos;s yours. We don&apos;t scan it on a schedule until you&apos;ve proved you control its domain.</p>
            <Button size="sm" disabled={toAdd.length === 0 || progress !== null} onClick={() => void add()}>
              {`Add ${toAdd.length} site${toAdd.length === 1 ? "" : "s"}`}
            </Button>
          </div>
        )}

        <p ref={status} role="status" tabIndex={-1} className="text-xs text-cybermuted focus:outline-hidden">
          {progress ?? (preview ? `${toAdd.length} of ${preview.lines.length} would be added.` : result && `${result.added} site${result.added === 1 ? "" : "s"} added.`)}
        </p>
        {notGiven && (
          <Alert variant="warning">
            The sites were added but weren&apos;t given to {notGiven.to}. {notGiven.why} You can choose their client in the list below.
          </Alert>
        )}
        {result && result.failed.length > 0 && (
          <Alert variant="warning">
            {result.failed.length} {result.failed.length === 1 ? "site wasn't" : "sites weren't"} added{result.full ? " because your plan's limit was reached" : ""}. {result.failed.length === 1 ? "It's" : "They're"} still in the box above.
          </Alert>
        )}
      </div>
    </details>
  );
}
