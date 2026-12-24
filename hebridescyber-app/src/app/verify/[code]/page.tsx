// /verify/<code> — anyone holding a testing letter can check it is genuine
// (src/lib/engagementLetters.ts). Rendered on the server from the letter's own
// snapshot: it shows what the letter says and nothing else. An unknown code and
// a mistyped one get the same answer. Kept out of search engines, and not linked
// from the site.
import type { Metadata } from "next";
import { LETTER_LIMITS, checkLetter, letterStatements } from "@/lib/engagementLetters";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

export const dynamic = "force-dynamic";
export const metadata: Metadata = { title: "Check a security testing letter", robots: { index: false, follow: false }, referrer: "no-referrer" };

const longDay = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

export default async function VerifyLetterPage({ params }: { params: Promise<{ code: string }> }) {
  const { code } = await params;
  const checked = await checkLetter(supabaseAdmin, code);
  if (!checked.ok) console.error("[verify] could not check a letter:", checked.error.message);
  return (
    <div className="mx-auto max-w-2xl px-6 py-16">
      <h1 className="text-2xl font-bold">Check a security testing letter</h1>
      {!checked.ok ? (
        <p role="alert" className="mt-6 text-warning">
          We couldn&apos;t check this letter just now. This doesn&apos;t mean it isn&apos;t genuine. Try again in a few minutes.
        </p>
      ) : checked.data.status === "unknown" ? (
        <p className="mt-6 text-danger">We have no letter with this code. Check it against the letter. If it matches, don&apos;t rely on the letter: ask whoever sent it to you.</p>
      ) : checked.data.status === "withdrawn" ? (
        <p className="mt-6 text-danger">This letter was withdrawn on {longDay(checked.data.withdrawnAt)}. Don&apos;t rely on it: ask whoever sent it to you for a current one.</p>
      ) : (
        <>
          <p className="mt-6 text-neon">Hebrides Cyber issued this letter on {longDay(checked.data.issuedAt)}. Check that your copy says the same as this page.</p>
          {checked.data.newerIssuedAt && <p className="mt-2 text-warning">A newer letter for the same test was issued on {longDay(checked.data.newerIssuedAt)}. Ask for that one.</p>}
          {checked.data.old && <p className="mt-2 text-warning">The testing it describes finished more than a year ago.</p>}
          <dl className="mt-6 divide-y divide-cyberborder rounded-xl border border-cyberborder bg-cyberpanel px-5">
            <div className="py-3 sm:flex">
              <dt className="w-48 shrink-0 text-sm text-cybermuted">Code</dt>
              <dd className="font-mono text-sm">{checked.data.code}</dd>
            </div>
            {letterStatements(checked.data.details).map((s) => (
              <div key={s.label} className="py-3 sm:flex">
                <dt className="w-48 shrink-0 text-sm text-cybermuted">{s.label}</dt>
                <dd className="min-w-0 break-words text-sm">{s.text}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-6 text-sm text-cybermuted">
            <strong className="text-cybertext">What this letter doesn&apos;t say.</strong> {LETTER_LIMITS}
          </p>
        </>
      )}
    </div>
  );
}
