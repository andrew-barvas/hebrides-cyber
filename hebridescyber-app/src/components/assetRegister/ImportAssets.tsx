"use client";

// Import your own asset list into the register (docs/ASSET-REGISTER.md §8.4a).
// Choose a file, read what each row would do, then save. Nothing is saved
// until the button that says how many rows it will save.

import { useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { IMPORT_BATCH } from "@/lib/assetRegister/importLimits";
import type { ImportOutcome, PlannedRow } from "@/lib/assetRegister/importList";
import type { SavedRow } from "@/lib/assetRegister/importStore";
import { readFileAsDataUrl } from "@/lib/questionnaire/client";

type PreviewRow = Pick<PlannedRow, "row" | "outcome" | "changes" | "reason">;
type Preview = { rows: PreviewRow[]; ignored: string[] };

const MAX_BYTES = 5 * 1024 * 1024;
/** Rows drawn per group: a long list is still counted in full. */
const SHOWN = 100;

const GROUPS: Array<[ImportOutcome, string]> = [
  ["problem", "Can't be saved"],
  ["add", "Will be added to your office kit list"],
  ["update", "Will change"],
];
const rowsText = (n: number) => `${n.toLocaleString("en-GB")} ${n === 1 ? "row" : "rows"}`;

export default function ImportAssets({ token, account, onSaved, onClose }: { token: string; account: string; onSaved: () => void; onClose: () => void }) {
  const [preview, setPreview] = useState<Preview | null>(null);
  const [busy, setBusy] = useState<"reading" | "saving" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState(0);
  const [results, setResults] = useState<SavedRow[] | null>(null);

  async function send<T>(body: unknown): Promise<T> {
    const res = await fetch(`/api/asset-register/import${account ? `?account=${encodeURIComponent(account)}` : ""}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const answer = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(answer.error ?? "Something went wrong. Please try again.");
    return answer as T;
  }

  async function read(file: File | undefined) {
    setPreview(null);
    setResults(null);
    setError(null);
    if (!file) return;
    if (!/\.(xlsx|csv)$/i.test(file.name)) return setError("Choose an .xlsx or .csv file. Save an older .xls file as .xlsx first.");
    if (file.size > MAX_BYTES) return setError("The file is larger than 5 MB.");
    setBusy("reading");
    try {
      setPreview(await send<Preview>({ fileName: file.name, dataUrl: await readFileAsDataUrl(file) }));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const count = (o: ImportOutcome) => preview?.rows.filter((r) => r.outcome === o).length ?? 0;
  const toSave = preview?.rows.filter((r) => r.outcome === "add" || r.outcome === "update") ?? [];

  async function save() {
    setBusy("saving");
    setError(null);
    setProgress(0);
    const all: SavedRow[] = [];
    try {
      for (let i = 0; i < toSave.length; i += IMPORT_BATCH) {
        const { results: part } = await send<{ results: SavedRow[] }>({ rows: toSave.slice(i, i + IMPORT_BATCH).map((r) => r.row) });
        all.push(...part);
        setProgress(all.length);
      }
      setPreview(null);
    } catch (err) {
      setPreview(null);
      setError(`${(err as Error).message} ${rowsText(all.length)} of ${toSave.length.toLocaleString("en-GB")} had been dealt with. Choose the file again to carry on: rows already saved won't change twice.`);
    } finally {
      setResults(all);
      setBusy(null);
      if (all.length) onSaved();
    }
  }

  const failed = results?.filter((r) => r.outcome === "problem") ?? [];
  const savedCount = (results?.length ?? 0) - failed.length;

  return (
    <Card className="space-y-4 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <h2 className="text-lg font-semibold text-cybertext">Import a list</h2>
        <Button size="sm" variant="ghost" onClick={onClose} disabled={busy === "saving"}>
          Close
        </Button>
      </div>
      <p className="text-sm text-cybermuted">
        Your sheet needs a <strong className="text-cybertext">Name</strong> column. You can also have Kind, Your name, Owner, Criticality, Environment and Notes, and for new office kit Model, Version and Quantity. The file from
        &ldquo;Download CSV&rdquo; works too. An empty cell leaves what&apos;s there. You&apos;ll see what would change before anything is saved.
      </p>
      <div className="flex flex-col gap-1">
        <Label htmlFor="asset-import-file">Spreadsheet (.xlsx or .csv, up to 5,000 rows)</Label>
        <Input
          id="asset-import-file"
          type="file"
          accept=".xlsx,.csv"
          disabled={busy !== null}
          className="max-w-md"
          onChange={(e) => {
            void read(e.target.files?.[0]);
            // So choosing the same file again reads it again.
            e.target.value = "";
          }}
        />
      </div>

      <p role="status" className="text-sm text-cybertext empty:hidden">
        {busy === "reading" ? "Reading your list…" : busy === "saving" ? `Saving: ${progress.toLocaleString("en-GB")} of ${rowsText(toSave.length)} done.` : ""}
      </p>
      {error && <Alert variant="danger">{error}</Alert>}

      {results && savedCount > 0 && <Alert variant="success">{rowsText(savedCount)} saved.</Alert>}
      {failed.length > 0 && (
        <Alert variant="warning" title={`${rowsText(failed.length)} not saved in full`}>
          <ul className="list-disc space-y-1 pl-5">
            {failed.slice(0, SHOWN).map((r) => (
              <li key={r.line}>
                Row {r.line}, {r.name}: {r.reason}
              </li>
            ))}
          </ul>
          {failed.length > SHOWN && <p className="mt-2">And {rowsText(failed.length - SHOWN)} more.</p>}
        </Alert>
      )}

      {preview && (
        <div className="space-y-4">
          <p className="text-sm text-cybertext">
            {count("update")} will change, {count("add")} will be added, {count("same")} already match and {count("problem")} can&apos;t be saved.
          </p>
          {preview.ignored.length > 0 && <p className="text-sm text-cybermuted">Columns we don&apos;t use: {preview.ignored.join(", ")}.</p>}
          {GROUPS.map(([outcome, title]) => {
            const rows = preview.rows.filter((r) => r.outcome === outcome);
            if (rows.length === 0) return null;
            return (
              <section key={outcome} aria-label={title} className="space-y-2">
                <h3 className="text-sm font-semibold text-cybertext">
                  {title} ({rows.length.toLocaleString("en-GB")})
                </h3>
                <ul className="divide-y divide-cyberborder rounded-md border border-cyberborder text-sm">
                  {rows.slice(0, SHOWN).map((r) => (
                    <li key={r.row.line} className="px-3 py-2">
                      <span className="text-cybermuted">Row {r.row.line}</span> <span className="break-all text-cybertext">{r.row.name || "(no name)"}</span>
                      {r.reason && <span className="block text-cybermuted">{r.reason}</span>}
                      {r.changes.map((c) => (
                        <span key={c.field} className="block break-words text-cybermuted">
                          {c.field}: {outcome === "update" && <>{c.from ?? "not set"} → </>}
                          {c.to}
                        </span>
                      ))}
                    </li>
                  ))}
                </ul>
                {rows.length > SHOWN && <p className="text-xs text-cybermuted">And {rowsText(rows.length - SHOWN)} more.</p>}
              </section>
            );
          })}
          {count("add") > 0 && <p className="text-sm text-cybermuted">New office kit is checked for known problems within a few hours. Choose its product on the office kit page if we didn&apos;t recognise the name.</p>}
          {toSave.length > 0 ? (
            <Button onClick={() => void save()} disabled={busy !== null}>
              {busy === "saving" ? "Saving…" : `Save ${rowsText(toSave.length)}`}
            </Button>
          ) : (
            <p className="text-sm text-cybertext">There&apos;s nothing to save from this list.</p>
          )}
        </div>
      )}
    </Card>
  );
}
