"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { CircleAlert, CircleCheck, Circle } from "lucide-react";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { loadLookoutSetup, type SetupStep } from "@/lib/lookoutSetup";
import { supabase } from "@/lib/supabaseClient";

/** What's left to set up. Gone once every step is done. */
export function LookoutSetup() {
  const [steps, setSteps] = useState<SetupStep[]>([]);
  useEffect(() => {
    let gone = false;
    loadLookoutSetup(supabase).then(
      (s) => !gone && setSteps(s),
      (err) => console.error("[lookout] setup list:", (err as Error).message)
    );
    return () => {
      gone = true;
    };
  }, []);
  if (steps.every((s) => s.done)) return null;
  const left = steps.filter((s) => !s.done).length;
  return (
    <Card className="my-6">
      <CardHeader className="mb-2">
        <CardTitle>Get set up</CardTitle>
        <CardDescription>{left === 1 ? "One step left." : `${left} steps left.`} Each ticks itself once it&apos;s done.</CardDescription>
      </CardHeader>
      <ul className="divide-y divide-cyberborder">
        {steps.map((s) => {
          const Icon = s.done ? CircleCheck : s.done === null ? CircleAlert : Circle;
          return (
            <li key={s.key} className="flex items-start gap-3 py-3 text-sm">
              <Icon className={s.done ? "mt-0.5 size-4 shrink-0 text-neon" : "mt-0.5 size-4 shrink-0 text-cybermuted"} aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className="text-cybertext">
                  {s.label}
                  <span className="sr-only">{s.done ? " (done)" : s.done === false ? " (to do)" : ""}</span>
                </p>
                {!s.done && <p className="text-xs text-cybermuted">{s.done === null ? "We couldn't check this just now." : s.why}</p>}
              </div>
              {s.done === false && (
                <Link href={s.href} className="inline-flex min-h-6 shrink-0 items-center font-medium text-neon hover:underline max-md:min-h-11">
                  {s.action}
                </Link>
              )}
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
