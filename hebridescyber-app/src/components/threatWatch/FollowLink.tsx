"use client";
// Starts or stops the emails someone follows, from the link we emailed them:
// /threats/follow#confirm=<token> or #stop=<token>. It asks for a press, as
// mail filters open every link in an email.
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";

type Asked = { action: "confirm" | "stop"; token: string };
const BODY = "mt-4 text-slatedark/80 dark:text-cybermuted";

export default function FollowLink() {
  const [asked, setAsked] = useState<Asked | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const read = () => {
      const m = /^#(confirm|stop)=([0-9a-f-]{36})$/.exec(window.location.hash);
      setAsked(m ? { action: m[1] as Asked["action"], token: m[2] } : null);
      setDone(null);
      setError(null);
    };
    read();
    window.addEventListener("hashchange", read);
    return () => window.removeEventListener("hashchange", read);
  }, []);

  async function send(path: "confirm" | "stop", body: object, say: (r: { following?: string }) => string) {
    setBusy(true);
    setError(null);
    const r = await fetch(`/api/threat-follows/${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
    const answer = (await r?.json().catch(() => null)) as { following?: string; error?: string } | null;
    setBusy(false);
    if (r?.ok && answer) setDone(say(answer));
    else setError(answer?.error ?? "That didn't go through. Try again.");
  }

  if (asked === undefined) return null;
  if (asked === null) return <p className={BODY}>That link isn&apos;t complete. Copy all of it from the email.</p>;
  if (done)
    return (
      <p role="status" className={BODY}>
        {done}
      </p>
    );
  const { token } = asked;
  return (
    <div className={BODY}>
      {asked.action === "confirm" ? (
        <>
          <p>Press the button to start the emails you asked for. We send one a day at most, and every one has a link to stop.</p>
          <Button className="mt-4" disabled={busy} onClick={() => send("confirm", { token }, (r) => `Done. We'll email you when something new is listed for ${r.following}.`)}>
            Start the emails
          </Button>
        </>
      ) : (
        <>
          <p>Stop just the emails this link is for, or everything this address follows. Searches saved in an account are changed there.</p>
          <div className="mt-4 flex flex-wrap gap-3">
            <Button disabled={busy} onClick={() => send("stop", { token }, () => "Stopped. You won't get any more of these emails.")}>
              Stop these emails
            </Button>
            <Button variant="secondary" disabled={busy} onClick={() => send("stop", { token, all: true }, () => "Stopped. We've deleted your address from this list.")}>
              Stop all of them
            </Button>
          </div>
        </>
      )}
      {error && (
        <p role="alert" className="mt-3 text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
