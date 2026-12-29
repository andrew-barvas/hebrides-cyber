"use client";

import { useEffect, useId, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";

const LOGO_TYPES = ["image/png", "image/jpeg"];
const MAX_LOGO_BYTES = 1024 * 1024;
const FAILED = "Something went wrong. Try again.";
const dataUrlOf = (file: File) =>
  new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as string);
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });

/**
 * A saved logo as a picture the page may show. Our file storage isn't a place
 * the page may load pictures from (csp.ts), so this asks the API for it.
 * `logo` is where it's kept: a new address means a new picture.
 */
export function useLogo(url: string, logo: string | null, token: string | null): { src: string | null; problem: string | null } {
  const [found, setFound] = useState<{ src: string | null; problem: string | null }>({ src: null, problem: null });
  useEffect(() => {
    let gone = false;
    let made: string | null = null;
    void (async () => {
      if (!logo) return;
      const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } }).catch(() => null);
      if (!res || gone) return;
      if (res.status === 415) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        if (!gone) setFound({ src: null, problem: body.error ?? null });
        return;
      }
      if (!res.ok) return;
      const picture = await res.blob();
      if (gone) return;
      made = URL.createObjectURL(picture);
      setFound({ src: made, problem: null });
    })();
    return () => {
      gone = true;
      setFound({ src: null, problem: null });
      if (made) URL.revokeObjectURL(made);
    };
  }, [url, logo, token]);
  return found;
}

/** Shows, changes and removes a logo for reports. Saved as soon as it's chosen; `save` and `remove` answer what went wrong, or null. */
export default function LogoPicker({ url, logo, token, name, hint, save, remove }: { url: string; logo: string | null; token: string | null; name: string; hint: string; save: (dataUrl: string) => Promise<string | null>; remove: () => Promise<string | null> }) {
  const id = useId();
  const { src, problem } = useLogo(url, logo, token);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run(send: () => Promise<string | null>) {
    setBusy(true);
    setError(await send().catch(() => FAILED));
    setBusy(false);
  }
  const choose = (file: File) =>
    run(async () => {
      if (!LOGO_TYPES.includes(file.type)) return "The logo must be a PNG or JPG file.";
      if (file.size > MAX_LOGO_BYTES) return "The logo must be 1 MB or smaller.";
      return save(await dataUrlOf(file));
    });
  const wrong = error ?? problem;

  return (
    <div className="space-y-1">
      <Label htmlFor={id}>Logo</Label>
      <div className="flex flex-wrap items-center gap-3">
        {logo && (
          // White, as it will be on the report.
          <span className="flex h-14 w-32 shrink-0 items-center justify-center rounded-md border border-cyberborder bg-white p-1">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            {src ? <img src={src} alt={name} className="max-h-full max-w-full object-contain" /> : <span className="text-xs text-slate-600">{problem ? "Can't be used" : "Logo saved"}</span>}
          </span>
        )}
        <input
          id={id}
          type="file"
          accept={LOGO_TYPES.join(",")}
          disabled={busy}
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = "";
            if (file) void choose(file);
          }}
          className="min-h-11 min-w-0 max-w-full text-sm text-cybermuted file:mr-3 file:min-h-9 file:rounded-md file:border file:border-solid file:border-cyberborder file:bg-cyberbg file:px-3 file:text-sm file:text-cybertext disabled:opacity-50 max-md:file:min-h-11"
        />
        {logo && <Button variant="secondary" size="sm" disabled={busy} onClick={() => void run(remove)}>Remove logo</Button>}
      </div>
      <p className="text-xs text-cybermuted">{hint} PNG or JPG, up to 1 MB. Saved as soon as you choose it.</p>
      {wrong && <Alert variant="danger" role="alert">{wrong}</Alert>}
    </div>
  );
}
