"use client";

// The files attached to one finding (/api/findings/files), shown under its
// comments in the Findings Explorer and on the board.
import { useEffect, useId, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { endingOf, FILE_ACCEPT, MAX_FILE_BYTES, MAX_FILES_PER_FINDING, PICTURE_ENDINGS, type FindingFile } from "@/lib/findingFileRules";
import { prepareScreenshot } from "@/lib/screenshotPrep";
import { cn } from "@/lib/utils";

type State = { kind: "loading" } | { kind: "error"; message: string } | { kind: "ready"; available: boolean; canAct: boolean; items: FindingFile[] };

const ROUTE = "/api/findings/files";
const sizeOf = (bytes: number) => (bytes < 1024 ? `${bytes} bytes` : bytes < 1024 * 1024 ? `${Math.round(bytes / 1024)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`);
const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });

async function ask(url: string, init: RequestInit & { token: string }, otherwise: string): Promise<Response> {
  const { token, ...rest } = init;
  const res = await fetch(url, { ...rest, headers: { Authorization: `Bearer ${token}`, ...(rest.body ? { "Content-Type": "application/json" } : {}) } }).catch(() => null);
  if (res?.ok) return res;
  const body = (await res?.json().catch(() => null)) as { error?: string } | null;
  throw new Error(body?.error ?? otherwise);
}

const readWhole = (file: Blob) =>
  new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as string);
    reader.onerror = () => reject(new Error("That file couldn't be read."));
    reader.readAsDataURL(file);
  });

/** A picture is redrawn, which drops where it was taken. Anything else goes as it is. */
async function prepare(file: File): Promise<string> {
  if (PICTURE_ENDINGS.includes(endingOf(file.name))) {
    const ready = await prepareScreenshot(file);
    if (!ready.ok) throw new Error(ready.error);
    return ready.dataUrl;
  }
  if (file.size > MAX_FILE_BYTES) throw new Error("A file can be 2 MB at most.");
  // An empty file's data URL has no base64 part; the server refuses it by name.
  if (file.size === 0) throw new Error("That file is empty.");
  return readWhole(file);
}

export function FindingFiles({ token, account, host, checkId, title, onCountChange }: { token: string | null; account?: string; host: string; checkId: string; title: string; onCountChange?: (count: number) => void }) {
  const id = useId();
  const [state, setState] = useState<State>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ ok: boolean; message: string } | null>(null);
  const params = (values: Record<string, string>) => new URLSearchParams({ ...values, ...(account ? { account } : {}) });

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    ask(`${ROUTE}?${new URLSearchParams({ host, checkId, ...(account ? { account } : {}) })}`, { token }, "Could not load the files. Try again.")
      .then((res) => res.json() as Promise<{ available: boolean; canAct: boolean; items: FindingFile[] }>)
      .then((body) => !cancelled && setState({ kind: "ready", ...body }))
      .catch((err: Error) => !cancelled && setState({ kind: "error", message: err.message }));
    return () => {
      cancelled = true;
    };
  }, [token, account, host, checkId]);

  if (state.kind === "ready" && !state.available) return null;
  const items = state.kind === "ready" ? state.items : [];

  function setItems(next: FindingFile[]) {
    setState((s) => (s.kind === "ready" ? { ...s, items: next } : s));
    onCountChange?.(next.length);
  }

  async function run(work: (token: string) => Promise<string | null>) {
    if (!token) return;
    setBusy(true);
    setNotice(null);
    try {
      const message = await work(token);
      if (message) setNotice({ ok: true, message });
    } catch (err) {
      setNotice({ ok: false, message: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  const attach = (file: File) =>
    run(async (t) => {
      const dataUrl = await prepare(file);
      const res = await ask(ROUTE, { token: t, method: "POST", body: JSON.stringify({ targetHost: host, checkId, name: file.name, dataUrl, ...(account ? { account } : {}) }) }, "Could not save the file. Try again.");
      setItems([...items, ((await res.json()) as { item: FindingFile }).item]);
      return "File attached.";
    });

  const download = (file: FindingFile) =>
    run(async (t) => {
      const res = await ask(`${ROUTE}?${params({ id: file.id })}`, { token: t }, "That file couldn't be opened. Try again.");
      const url = URL.createObjectURL(await res.blob());
      Object.assign(document.createElement("a"), { href: url, download: file.name }).click();
      URL.revokeObjectURL(url);
      return null;
    });

  const remove = (file: FindingFile) =>
    run(async (t) => {
      await ask(`${ROUTE}?${params({ id: file.id })}`, { token: t, method: "DELETE" }, "Could not delete the file. Try again.");
      setConfirming(null);
      setItems(items.filter((f) => f.id !== file.id));
      return "File deleted.";
    });

  return (
    <section aria-labelledby={`${id}-heading`} className="space-y-2">
      <h3 id={`${id}-heading`} className="text-xs font-semibold uppercase tracking-wide text-cybermuted">
        Files{" "}<span className="sr-only">on {title} on {host}</span>
      </h3>
      {state.kind === "loading" && <p className="text-xs text-cybermuted">Loading files…</p>}
      {state.kind === "error" && <Alert variant="danger">{state.message}</Alert>}
      {state.kind === "ready" && items.length === 0 && <p className="text-xs text-cybermuted">No files yet.</p>}
      {items.length > 0 && (
        <ul className="space-y-2">
          {items.map((f) => (
            <li key={f.id} className="flex flex-wrap items-center gap-2 rounded-md border border-cyberborder p-2">
              <div className="min-w-0 flex-1 basis-48">
                <p className="text-sm text-cybertext wrap-anywhere">{f.name}</p>
                <p className="text-xs text-cybermuted wrap-anywhere">
                  {sizeOf(f.size)}, added by {f.addedByEmail ?? "a former team member"} on {day(f.createdAt)}
                </p>
              </div>
              <Button variant="secondary" size="sm" disabled={busy} onClick={() => void download(f)}>
                Download{" "}<span className="sr-only">{f.name}</span>
              </Button>
              {f.canDelete && confirming !== f.id && (
                <Button variant="ghost" size="sm" disabled={busy} onClick={() => setConfirming(f.id)}>
                  Delete{" "}<span className="sr-only">{f.name}</span>
                </Button>
              )}
              {confirming === f.id && (
                <>
                  <Button variant="danger" size="sm" disabled={busy} onClick={() => void remove(f)}>
                    Yes, delete{" "}<span className="sr-only">{f.name}</span>
                  </Button>
                  <Button variant="ghost" size="sm" disabled={busy} onClick={() => setConfirming(null)}>
                    Keep it
                  </Button>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      {state.kind === "ready" && state.canAct && items.length < MAX_FILES_PER_FINDING && (
        <div className="space-y-1.5">
          <Label htmlFor={`${id}-new`}>Attach a file</Label>
          <input
            id={`${id}-new`}
            type="file"
            accept={FILE_ACCEPT}
            disabled={busy}
            aria-describedby={`${id}-hint`}
            className="block w-full text-sm text-cybermuted file:mr-3 file:h-8 file:cursor-pointer file:rounded-md file:border file:border-solid file:border-cyberborder file:bg-transparent file:px-3 file:text-xs file:font-medium file:text-cybertext"
            onChange={(e) => {
              const file = e.target.files?.[0];
              // So the same file can be chosen again after a problem.
              e.target.value = "";
              if (file) void attach(file);
            }}
          />
          <p id={`${id}-hint`} className="text-xs text-cybermuted">
            A picture, PDF or text file, up to 2 MB. Stored encrypted, and visible to your account and its team. We don&apos;t check files for viruses.
          </p>
        </div>
      )}
      <p role="status" className={cn("text-xs", notice?.ok === false ? "text-danger" : "text-cybermuted")}>
        {busy ? "Working…" : (notice?.message ?? "")}
      </p>
    </section>
  );
}
