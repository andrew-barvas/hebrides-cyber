// Reads crt.sh, the public Certificate Transparency search. It is often
// unwell: errors that last for many seconds, right answers that take 20
// seconds or more, 404s for a search that works a moment later, and HTML error
// pages sent as a 200. All of those are tried again. A lookup that still fails
// is a failure with a reason, never an empty list (CLAUDE.md rule 7).

export type Certificate = { name_value: string; issuer_name?: string; not_before?: string };

export type CrtShPatience = {
  /** How long one try may take, reply included. */
  timeoutMs: number;
  /** The wait before each further try, so there is one more try than waits. */
  waitsMs: readonly number[];
};

/** For a scan's own lookup, which runs beside its slower checks: at most 85 seconds. */
export const SCAN: CrtShPatience = { timeoutMs: 20_000, waitsMs: [5_000, 20_000] };
/** For a lookup something is waiting on. */
export const QUICK: CrtShPatience = { timeoutMs: 12_000, waitsMs: [1_500] };
/** For the background sweep: long enough to outlast a burst of errors. */
export const SWEEP: CrtShPatience = { timeoutMs: 30_000, waitsMs: [5_000, 20_000, 45_000] };

/** `reason` lists what went wrong on each try. It never holds the domain: jobs print it to public logs. */
export type CertificateRead = { ok: true; certificates: Certificate[] } | { ok: false; reason: string };

/** The certificates naming anything under `domain`. */
export async function readCertificates(domain: string, patience: CrtShPatience): Promise<CertificateRead> {
  // "%" is crt.sh's wildcard and must be percent-encoded itself.
  const url = `https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`;
  const reasons: string[] = [];
  for (const wait of [0, ...patience.waitsMs]) {
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(patience.timeoutMs), headers: { Accept: "application/json" } });
      if (res.ok) {
        const body: unknown = JSON.parse(await res.text());
        if (Array.isArray(body)) return { ok: true, certificates: body as Certificate[] };
        reasons.push("not a certificate list");
        continue;
      }
      reasons.push(`HTTP ${res.status}`);
      if (res.status < 500 && res.status !== 404 && res.status !== 429) break; // it won't change its mind
    } catch (err) {
      const name = (err as Error).name;
      reasons.push(name === "TimeoutError" || name === "AbortError" ? "no answer in time" : name === "SyntaxError" ? "not a certificate list" : "connection failed");
    }
  }
  return { ok: false, reason: reasons.join(", ") };
}
