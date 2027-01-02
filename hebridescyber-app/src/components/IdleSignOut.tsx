"use client";

import { useState, useSyncExternalStore } from "react";
import { Card, CardDescription, CardTitle } from "@/components/ui/card";
import { IDLE_MINUTES } from "@/components/app-shell/IdleCover";
import { IDLE_SIGN_OUT_CHOICES, idleSignOutMinutes, setIdleSignOut } from "@/lib/idleSignOut";

const words = (minutes: number) => (minutes < 60 ? `${minutes} minutes` : minutes === 60 ? "1 hour" : `${minutes / 60} hours`);
const onChange = (changed: () => void) => {
  window.addEventListener("storage", changed);
  return () => window.removeEventListener("storage", changed);
};

/** Whether this browser signs itself out when nobody uses it (idleSignOut.ts). */
export default function IdleSignOut() {
  const minutes = useSyncExternalStore(onChange, idleSignOutMinutes, () => null);
  const [saved, setSaved] = useState<boolean | null>(null);
  return (
    <Card>
      <CardTitle className="mb-4">when you leave this device</CardTitle>
      <CardDescription>
        We hide your dashboard after {IDLE_MINUTES} minutes without use, but anyone holding the device can show it again. You can have this browser sign out as well. Anything
        you haven&apos;t saved is lost when it does.
      </CardDescription>
      <label htmlFor="idle-sign-out" className="mt-4 block text-sm font-medium text-cybertext">
        Sign out of this browser after
      </label>
      <select
        id="idle-sign-out"
        className="mt-2 h-11 w-full max-w-xs rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext focus:border-neon focus:outline-hidden"
        value={minutes ?? ""}
        onChange={(e) => {
          setSaved(setIdleSignOut(e.target.value ? Number(e.target.value) : null));
          // The other tabs hear of it from the browser; this one has to be told.
          window.dispatchEvent(new Event("storage"));
        }}
      >
        <option value="">Never: only hide the dashboard</option>
        {IDLE_SIGN_OUT_CHOICES.map((m) => (
          <option key={m} value={m}>
            {words(m)} without use
          </option>
        ))}
      </select>
      {saved === true && <p role="status" className="mt-2 text-sm text-neon">Saved for this browser.</p>}
      {saved === false && <p role="alert" className="mt-2 text-sm text-danger">Your browser wouldn&apos;t save this. Check that it lets this site store data.</p>}
      <p className="mt-2 text-xs text-cybermuted">This applies to this browser only. Clearing its data turns it off.</p>
    </Card>
  );
}
