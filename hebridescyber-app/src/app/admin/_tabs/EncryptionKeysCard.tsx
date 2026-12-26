"use client";

// Which keys this website has, as short codes (GET /api/admin/encryption-keys),
// to compare with what the "Encrypt stored secrets" job prints (RUNBOOK.md 7.4).
import { useEffect, useState } from "react";
import { apiFetch } from "../_shared";

type Keys = { current: string | null; second: string | null; secondState: "none" | "ready" | "invalid" };

export default function EncryptionKeysCard({ token }: { token: string }) {
  const [keys, setKeys] = useState<Keys | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    apiFetch<Keys>("/api/admin/encryption-keys", token).then(
      (k) => live && setKeys(k),
      (e: Error) => live && setErr(e.message)
    );
    return () => {
      live = false;
    };
  }, [token]);

  return (
    <div className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <h3 className="mb-2 font-mono text-xs uppercase tracking-wide text-cybermuted">// stored credentials key</h3>
      <p className="mb-3 text-sm text-cybertext/70">A short code for each key this website has. When you change the key, they must match the codes the &ldquo;Encrypt stored secrets&rdquo; job prints.</p>
      {err && <p className="text-sm text-red-400">{err}</p>}
      {keys && (
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm text-cybertext">
          <dt>Current key</dt>
          <dd className="font-mono">{keys.current ?? "Not set, or not a valid key"}</dd>
          <dt>Second key</dt>
          <dd className="font-mono">{keys.secondState === "invalid" ? "Not a valid key, or the same as the current one" : (keys.second ?? "None")}</dd>
        </dl>
      )}
    </div>
  );
}
