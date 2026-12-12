// /lesson/<token> — where every link in a practice phishing email goes
// (docs/PHISHING-AWARENESS-DESIGN.md §6.3). Rendered on the server with the
// service role. Loading it records nothing: LessonView posts back once it has
// rendered in a real browser, so email link scanners never count as clicks.
// Kept out of search engines.
import type { Metadata } from "next";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { readPhishingConfig } from "@/lib/phishing/config";
import { loadLessonPage } from "@/lib/phishing/events";
import { LessonView } from "@/components/phishing/LessonView";

export const metadata: Metadata = {
  title: "A practice email",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export default async function LessonPage({ params }: { params: Promise<{ token: string }> }) {
  const { token: raw } = await params;
  let token = raw;
  try {
    token = decodeURIComponent(raw);
  } catch {
    // A mangled link: loadLessonPage treats it as invalid.
  }
  const page = await loadLessonPage(supabaseAdmin, token, readPhishingConfig());
  return <LessonView token={token} page={page} />;
}
