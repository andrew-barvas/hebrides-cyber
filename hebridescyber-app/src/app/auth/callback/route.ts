// E-21: server-side auth callback — exchanges the OAuth/magic-link ?code=
// for a session server-side so the tokens are set as cookies by the server,
// not by client-side JS. This replaces the client-side exchangeCodeForSession
// that stored tokens in localStorage.
import { NextResponse } from "next/server";
import { createServerSupabaseClient } from "@/lib/supabase/server";
import { safeNextPath } from "@/lib/safeRedirect";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { recordTermsAcceptance, TERMS_VERSION } from "@/lib/terms";

/**
 * Keeps the acceptance ticked on /signup, which travels with the new account
 * (signInWithMagicLink's metadata). It never stops the sign-in: anyone it
 * misses is asked in the dashboard (TermsPrompt).
 */
async function keepTermsAcceptance(user: { id: string; email?: string; user_metadata?: Record<string, unknown> } | null | undefined): Promise<void> {
  if (user?.user_metadata?.terms_version !== TERMS_VERSION) return;
  try {
    const result = await recordTermsAcceptance(supabaseAdmin, { id: user.id, email: user.email ?? null }, "sign_up");
    if (!result.ok) console.error("[auth callback] terms acceptance not recorded:", result.error.message);
  } catch (err) {
    console.error("[auth callback] terms acceptance not recorded:", (err as Error).message);
  }
}

export async function GET(request: Request) {
  const { searchParams, origin } = new URL(request.url);
  const code = searchParams.get("code");
  // Only a path on this site: `${origin}${next}` with "@evil.example" would leave it.
  const next = safeNextPath(searchParams.get("next"));

  if (code) {
    const supabase = await createServerSupabaseClient();
    const { data, error } = await supabase.auth.exchangeCodeForSession(code);
    if (!error) {
      await keepTermsAcceptance(data?.user);
      return NextResponse.redirect(`${origin}${next}`);
    }
  }

  return NextResponse.redirect(`${origin}/login?error=auth_callback_failed`);
}
