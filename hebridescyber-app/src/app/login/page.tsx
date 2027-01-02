"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { getUser, signInWithMagicLink, signInWithPassword } from "@/lib/auth";
import { safeNextPath } from "@/lib/safeRedirect";
import GoogleSignInButton from "@/components/GoogleSignInButton";
import { showsDeveloperHints } from "@/lib/siteEnv";

// Magic link is the primary sign-in flow. Password sign-in is available so
// the seeded demo accounts (admin, basic/pro/agency/no-plan customers from
// `npm run seed:users`) are usable without inbox access.
export default function LoginPage() {
  return (
    <Suspense>
      <LoginForm />
    </Suspense>
  );
}

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const redirectTo = safeNextPath(searchParams?.get("redirect"));
  const callbackError = searchParams?.get("error");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [usePassword, setUsePassword] = useState(false);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(
    callbackError === "auth_callback_failed" ? "Sign-in failed — please try again." : null
  );
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    // Ask the server: a saved sign-in may have been ended from another device,
    // and forwarding on that would only bounce back here.
    getUser().then((user) => {
      if (user) router.replace(redirectTo);
    });
  }, [router, redirectTo]);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);

    if (usePassword) {
      const { error: signInError } = await signInWithPassword(email, password);
      setSubmitting(false);
      if (signInError) {
        setError(signInError.message);
      } else {
        // A full page load: the router may still hold a redirect back to this page
        // from before they signed in, and would reuse it.
        window.location.assign(redirectTo);
      }
      return;
    }

    const { error: signInError } = await signInWithMagicLink(email, undefined, redirectTo);
    setSubmitting(false);
    if (signInError) {
      setError(signInError.message);
    } else {
      setSent(true);
    }
  }

  return (
    <div className="bg-cyberbg min-h-screen flex items-center justify-center px-6">
      <div className="w-full max-w-sm">
        <p className="font-mono text-xs text-neon mb-2" aria-hidden="true">$ ./login</p>
        <h1 className="mb-2 text-2xl font-bold text-cybertext">Sign in</h1>
        <p className="mb-8 text-sm text-cybertext/60">
          {usePassword
            ? "Sign in with your password."
            : "No password needed — we'll email you a one-time link."}
        </p>

        {searchParams?.get("ended") === "idle" && !sent && (
          <p role="status" className="mb-6 rounded-lg border border-cyberborder bg-cyberpanel p-4 text-sm text-cybertext">
            Nobody had used this browser for the time you chose, so we signed it out. Sign in to carry on.
          </p>
        )}

        {sent ? (
          <div className="rounded-lg border border-neon/20 bg-neon/10 p-4 text-sm text-neon">
            Check <strong>{email}</strong> for a sign-in link. You can close this tab.
          </div>
        ) : (
          <>
          <div className="mb-4">
            <GoogleSignInButton next={redirectTo} />
          </div>
          <form onSubmit={handleSubmit} className="space-y-4">
            <label htmlFor="email" className="sr-only">Email address</label>
            <input
              id="email"
              autoComplete="email"
              type="email"
              required
              placeholder="you@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-md border border-cyberborder bg-cyberbg px-3 py-2.5 text-sm text-cybertext placeholder-cybertext/30 focus:border-neon focus:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 transition-colors"
            />
            {usePassword && (
              <>
              <label htmlFor="password" className="sr-only">Password</label>
              <input
                id="password"
                autoComplete="current-password"
                type="password"
                required
                placeholder="Password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-md border border-cyberborder bg-cyberbg px-3 py-2.5 text-sm text-cybertext placeholder-cybertext/30 focus:border-neon focus:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 transition-colors"
              />
              </>
            )}
            {error && (
              <p role="alert" className="text-sm text-red-400">{error}</p>
            )}
            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-md bg-neon px-4 py-2.5 text-sm font-semibold text-cyberbg hover:opacity-90 disabled:opacity-50 shadow-glowsm transition-opacity"
            >
              {submitting ? "Signing in…" : usePassword ? "Sign in" : "Send magic link"}
            </button>
            <button
              type="button"
              onClick={() => setUsePassword((v) => !v)}
              className="w-full text-center text-xs text-cybermuted hover:text-cybertext/70 underline"
            >
              {usePassword ? "Use a magic link instead" : "Have a password? Sign in with it"}
            </button>
            {usePassword && (
              <Link
                href="/forgot-password"
                className="block w-full text-center text-xs text-cybermuted hover:text-cybertext/70 underline"
              >
                Forgot your password?
              </Link>
            )}
          </form>
          </>
        )}

        <p className="mt-6 text-center text-xs text-cybermuted">
          New here?{" "}
          <Link href="/signup" className="text-neon hover:underline">Create an account</Link>
        </p>

        {showsDeveloperHints() && (
          <p className="mt-10 text-center text-xs text-cybermuted">
            Demo accounts: run <code className="text-neon">npm run seed:users</code>, then sign in with
            one of the emails it prints and the SEED_USER_PASSWORD you set.
          </p>
        )}
      </div>
    </div>
  );
}
