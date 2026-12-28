"use client";

// A finding's screenshots, for the customer and for us. Each opens only when
// asked for, through our own route (`url`), because the file is private and each
// one an admin opens is recorded.
import { useEffect, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import type { Screenshot } from "@/lib/screenshotRules";

export default function Screenshots({ shots, url, accessToken, action }: { shots: readonly Screenshot[] | undefined; url: (id: string) => string; accessToken: string; /** What else can be done with one. */ action?: (s: Screenshot) => ReactNode }) {
  if (!shots?.length) return null;
  return (
    <ul className="mt-2 space-y-3 text-sm" aria-label="Screenshots">
      {shots.map((s) => (
        <li key={s.id}>
          {s.deleted_at ? (
            <p className="text-cybermuted">A screenshot was deleted on {s.deleted_at.slice(0, 10)}.</p>
          ) : (
            <Shot shot={s} url={url(s.id)} accessToken={accessToken}>
              {action?.(s)}
            </Shot>
          )}
          <details className="text-xs text-cybermuted">
            <summary className="cursor-pointer">Fingerprint (SHA-256)</summary>
            <code className="block break-all">{s.sha256}</code>
          </details>
        </li>
      ))}
    </ul>
  );
}

function Shot({ shot, url, accessToken, children }: { shot: Screenshot; url: string; accessToken: string; children?: ReactNode }) {
  const [src, setSrc] = useState<string | null>(null);
  const [state, setState] = useState<"idle" | "busy" | "failed">("idle");
  useEffect(() => () => void (src && URL.revokeObjectURL(src)), [src]);

  async function show() {
    setState("busy");
    const r = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    const file = r?.ok ? await r.blob().catch(() => null) : null;
    setSrc(file ? URL.createObjectURL(file) : null);
    setState(file ? "idle" : "failed");
  }

  return (
    <figure className="space-y-2">
      <figcaption className="break-words">
        <span className="text-cybermuted">Screenshot:</span> {shot.caption}
      </figcaption>
      {/* eslint-disable-next-line @next/next/no-img-element -- a private file, already in memory */}
      {src && <img src={src} alt={shot.caption} width={shot.width} height={shot.height} className="h-auto max-w-full rounded-md border border-cyberborder" />}
      {state === "failed" && (
        <p role="alert" className="text-danger">
          That screenshot couldn&apos;t be opened. Try again in a minute.
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="secondary" disabled={state === "busy"} aria-label={`${src ? "Hide" : "Show"} screenshot: ${shot.caption}`} onClick={() => (src ? setSrc(null) : void show())}>
          {src ? "Hide" : "Show"}
        </Button>
        {children}
      </div>
    </figure>
  );
}
