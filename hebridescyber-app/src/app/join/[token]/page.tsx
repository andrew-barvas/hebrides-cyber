"use client";

// /join/<token> — answer a team invitation (migration 074). Signed out: sign in
// or sign up, and come back here. Signed in: say which team it is and wait for
// Accept or Decline; opening the link joins nothing. The API checks the
// address, expiry, plan and member limit.
import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { getSession } from "@/lib/auth";

type Action = "view" | "accept" | "decline";
type State =
  | { kind: "working" }
  | { kind: "signedOut" }
  | { kind: "invited" | "joined" | "declined"; teamName: string; role: string; needsTwoStep: boolean }
  | { kind: "error"; message: string };

const RESULT = { view: "invited", accept: "joined", decline: "declined" } as const;
const PRIMARY = "inline-block rounded-md bg-neon px-5 py-2 font-semibold text-cyberbg hover:opacity-90";
const SECONDARY = "inline-block rounded-md border border-cyberborder px-5 py-2 font-semibold text-cybertext hover:border-neon";

export default function JoinTeamPage() {
  const token = useParams<{ token: string }>()?.token;
  const [state, setState] = useState<State>({ kind: "working" });
  const started = useRef(false);

  const send = useCallback(
    async (action: Action) => {
      setState({ kind: "working" });
      try {
        const session = await getSession();
        if (!session) return setState({ kind: "signedOut" });
        const res = await fetch("/api/team/invites/accept", {
          method: "POST",
          headers: { Authorization: `Bearer ${session.access_token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ token, action }),
        });
        const body = (await res.json().catch(() => ({}))) as { teamName?: string; role?: string; needsTwoStep?: boolean; error?: string };
        setState(
          res.ok
            ? { kind: RESULT[action], teamName: body.teamName ?? "the team", role: body.role ?? "member", needsTwoStep: body.needsTwoStep === true }
            : { kind: "error", message: body.error ?? "Something went wrong with this invitation. Please try again." }
        );
      } catch {
        setState({ kind: "error", message: "Couldn't reach the service. Please try again." });
      }
    },
    [token]
  );

  useEffect(() => {
    if (started.current || !token) return;
    started.current = true;
    void send("view");
  }, [token, send]);

  const back = `redirect=${encodeURIComponent(`/join/${token}`)}`;

  return (
    <div className="mx-auto max-w-md px-6 py-24">
      <h1 className="text-2xl font-bold">Team invitation</h1>
      <div role="status" aria-live="polite" className="mt-6">
        {state.kind === "working" && <p className="text-cybermuted">One moment…</p>}
        {state.kind === "signedOut" && (
          <>
            <p className="text-cybertext">Sign in with the email address you were invited on to see this invitation.</p>
            <div className="mt-6 flex flex-wrap gap-3">
              <Link href={`/login?${back}`} className={PRIMARY}>
                Sign in
              </Link>
              <Link href={`/signup?${back}`} className={SECONDARY}>
                Create an account
              </Link>
            </div>
          </>
        )}
        {state.kind === "invited" && (
          <>
            <p className="text-cybertext">
              You&apos;ve been invited to join <strong>{state.teamName}</strong> as {state.role}.
            </p>
            <p className="mt-3 text-sm text-cybermuted">
              If you accept, you&apos;ll see that team&apos;s scans and reports, and the team will see your email address. Your own scans stay private. You can leave at any time from your account page.
            </p>
            {state.needsTwoStep && (
              <p className="mt-3 text-sm text-warning">
                This team requires two-factor sign-in, which your account doesn&apos;t have yet.{" "}
                You can set it up on your account page after you accept.
              </p>
            )}
            <div className="mt-6 flex flex-wrap gap-3">
              <button type="button" onClick={() => send("accept")} className={PRIMARY}>
                Accept
              </button>
              <button type="button" onClick={() => send("decline")} className={SECONDARY}>
                Decline
              </button>
            </div>
          </>
        )}
        {state.kind === "joined" && (
          <>
            <p className="text-cybertext">
              You&apos;ve joined <strong>{state.teamName}</strong> as {state.role}.
            </p>
            {state.needsTwoStep && (
              <p className="mt-3 text-sm text-warning">
                This team requires two-factor sign-in, which your account doesn&apos;t have yet.{" "}
                Set it up on your account page to see the team&apos;s scans.
              </p>
            )}
            <Link href={state.needsTwoStep ? "/account" : "/dashboard"} className={`mt-6 ${PRIMARY}`}>
              {state.needsTwoStep ? "Open your account page" : "Go to the dashboard"}
            </Link>
          </>
        )}
        {state.kind === "declined" && (
          <p className="text-cybertext">
            You&apos;ve declined the invitation to <strong>{state.teamName}</strong>. The link no longer works.
          </p>
        )}
        {state.kind === "error" && (
          <>
            <p role="alert" className="text-danger">
              {state.message}
            </p>
            <p className="mt-4 text-sm text-cybermuted">
              Just created your account? Open the invitation link again after confirming your email.
            </p>
          </>
        )}
      </div>
    </div>
  );
}
