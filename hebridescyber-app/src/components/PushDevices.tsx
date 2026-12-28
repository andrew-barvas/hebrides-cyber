"use client";

import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardTitle } from "@/components/ui/card";

type Device = { id: string; device: string | null; added: string; current: boolean };
type State = { available: boolean; public_key?: string; devices: Device[] };

const supported = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;
const isApple = () => /iPhone|iPad/.test(navigator.userAgent) || (navigator.userAgent.includes("Mac") && navigator.maxTouchPoints > 1);

/** Urgent alerts on this phone or computer, and the others that have them (/api/account/push). Nothing until our keys are set. */
export default function PushDevices({ token }: { token: string }) {
  const [state, setState] = useState<State | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const ask = useCallback(
    async (method: string, body?: object) => {
      const res = await fetch("/api/account/push", {
        method,
        headers: { Authorization: `Bearer ${token}`, ...(body && { "Content-Type": "application/json" }) },
        ...(body && { body: JSON.stringify(body) }),
      });
      const answer = (await res.json().catch(() => ({}))) as State & { error?: string };
      if (!res.ok) throw new Error(answer.error ?? "Something went wrong. Try again.");
      return answer;
    },
    [token]
  );
  const load = useCallback(() => ask("GET").then(setState, () => setError("Couldn't load which devices have alerts on. Refresh to try again.")), [ask]);

  useEffect(() => {
    void load();
  }, [load]);

  async function run(work: () => Promise<string>) {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      setMessage(await work());
    } catch (err) {
      setError((err as Error).message);
    }
    await load();
    setBusy(false);
  }

  async function join() {
    if ((await Notification.requestPermission()) !== "granted") throw new Error("Your browser is blocking alerts from us. Allow notifications for this site in its settings, then try again.");
    await navigator.serviceWorker.register("/sw.js");
    const worker = await navigator.serviceWorker.ready;
    // One made for a different key can't be used.
    await (await worker.pushManager.getSubscription())?.unsubscribe();
    const made = await worker.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: state!.public_key });
    const { endpoint, keys } = made.toJSON();
    await ask("PUT", { endpoint, p256dh: keys?.p256dh, auth: keys?.auth });
    return "Alerts are on for this device. Send a test to see one.";
  }

  async function leave(device: Device) {
    await ask("DELETE", { id: device.id });
    if (device.current && supported()) await (await (await navigator.serviceWorker.getRegistration())?.pushManager.getSubscription())?.unsubscribe();
    return "Alerts are off for that device.";
  }

  if (error && !state) return <p role="alert" className="text-sm text-danger">{error}</p>;
  if (!state?.available) return null;
  const here = state.devices.some((d) => d.current);

  return (
    <Card>
      <CardTitle className="mb-4">urgent alerts on your devices</CardTitle>
      <CardDescription>
        A notification on your phone or computer when a scan finds a new critical problem, a flaw attackers are using affects you, or a site goes down. It only says that something needs attention, never what or where. You still get the email.
      </CardDescription>
      {error && <p role="alert" className="mt-3 text-sm text-danger">{error}</p>}
      {message && <p role="status" className="mt-3 text-sm text-neon">{message}</p>}
      {state.devices.length > 0 && (
        <ul className="mt-4 divide-y divide-cyberborder rounded-lg border border-cyberborder">
          {state.devices.map((d) => {
            const name = d.device ?? "A browser";
            return (
              <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
                <p className="text-sm text-cybertext">
                  {name}
                  {d.current && <span className="ml-2 text-xs text-neon">This device</span>}
                </p>
                <div className="flex gap-2">
                  <Button variant="secondary" size="sm" disabled={busy} aria-label={`Send a test to ${name}`} onClick={() => run(async () => (await ask("POST", { id: d.id }), "Test sent. It should arrive within a minute."))}>
                    Send a test
                  </Button>
                  <Button variant="secondary" size="sm" disabled={busy} aria-label={`Turn off alerts on ${name}`} onClick={() => run(() => leave(d))}>
                    Turn off
                  </Button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {!here &&
        (supported() ? (
          <Button className="mt-4" disabled={busy} onClick={() => run(join)}>
            Turn on for this device
          </Button>
        ) : (
          <p className="mt-4 text-sm text-cybermuted">
            {isApple() ? "On an iPhone or iPad, add Hebrides Cyber to your Home Screen, then open it from there to turn alerts on." : "This browser can't show alerts."}
          </p>
        ))}
      <p className="mt-3 text-xs text-cybermuted">Alerts stop on a device when you sign out of it, or when its sign-in runs out. Turn them on again after you sign back in.</p>
    </Card>
  );
}
