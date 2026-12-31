"use client";

// /dashboard/alerts — everything we send, to whom, and whether it can be
// switched off (MB-05). The settings themselves stay on Integrations; this
// shows what they add up to.
import { useEffect, useState } from "react";
import Link from "next/link";
import { useAppSession } from "@/components/app-shell/AppShell";
import PushDevices from "@/components/PushDevices";
import { PageHeader } from "@/components/ui/page-header";
import { MESSAGE_GROUPS, type CustomerMessage } from "@/lib/customerMessages";

const SETTINGS = "/dashboard/integrations#alerts";

type Prefs = { notify_email: boolean; notify_weekly_fix: boolean; alerts_off?: string[] };

/** On or off as saved; null when we couldn't read it. */
function isOn(control: CustomerMessage["control"], prefs: Prefs | null): boolean | null {
  if (!prefs || !("switch" in control)) return null;
  if (control.switch === "notify_email" || control.switch === "notify_weekly_fix") return prefs[control.switch];
  return prefs.alerts_off ? !prefs.alerts_off.includes(control.switch) : null;
}

function Control({ message, prefs, paid }: { message: CustomerMessage; prefs: Prefs | null; paid: boolean }) {
  const { control } = message;
  if ("switch" in control && !paid) return <span className="text-cybermuted">On paid plans</span>;
  const on = isOn(control, prefs);
  const text = "note" in control ? control.note : on === null ? "You can switch this off" : on ? "On" : "Off";
  return (
    <>
      <span className={on === false ? "font-semibold text-warning" : on ? "font-semibold text-neon" : "text-cybermuted"}>{text}</span>
      {("switch" in control || control.settings) && (
        <>
          {" "}
          <Link href={SETTINGS} aria-label={`Change: ${message.title}`} className="text-neon hover:underline">
            Change
          </Link>
        </>
      )}
    </>
  );
}

export default function AlertsPage() {
  const { accessToken, plan, email } = useAppSession();
  const paid = plan !== "none";
  const [prefs, setPrefs] = useState<Prefs | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!accessToken || !paid) return;
    fetch("/api/account/notification-prefs", { headers: { Authorization: `Bearer ${accessToken}` } })
      .then(async (r) => (r.ok ? ((await r.json()) as Prefs) : Promise.reject(new Error("not read"))))
      .then((p) => {
        setPrefs(p);
        setFailed(false);
      })
      .catch(() => setFailed(true));
  }, [accessToken, paid]);

  return (
    <div className="space-y-8">
      <PageHeader title="Alerts" description="Everything we send, who gets it, and what you can switch off." />
      <p className="text-sm text-cybermuted">
        {email && (
          <>
            Email to the account owner goes to the address they sign in with. You&apos;re signed in as <span className="break-all text-cybertext">{email}</span>.{" "}
          </>
        )}
        Connect Slack or Teams and change your switches in{" "}
        <Link href={SETTINGS} className="text-neon hover:underline">
          Integrations
        </Link>
        . Alerts we&apos;ve sent you are kept for 90 days in{" "}
        <Link href="/dashboard/notices" className="text-neon hover:underline">
          Notices
        </Link>
        .
      </p>
      {failed && (
        <p role="alert" className="text-sm text-danger">
          Couldn&apos;t read your switches, so this page can&apos;t say which are on. Refresh to try again.
        </p>
      )}
      {accessToken && paid && <PushDevices token={accessToken} />}
      {MESSAGE_GROUPS.map((group) => (
        <section key={group.title} aria-label={group.title}>
          <h2 className="mb-2 text-lg font-semibold">{group.title}</h2>
          <ul className="divide-y divide-cyberborder border-y border-cyberborder">
            {group.messages.map((m) => (
              <li key={m.id} className="grid gap-1 py-3 text-sm md:grid-cols-[2fr_2fr_1fr] md:gap-6">
                <div>
                  <h3 className="font-semibold">{m.title}</h3>
                  <p className="text-cybermuted">{m.when}</p>
                </div>
                <p>{m.goesTo}</p>
                <p>
                  <Control message={m} prefs={prefs} paid={paid} />
                </p>
              </li>
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}
