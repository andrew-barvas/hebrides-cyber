"use client";

import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardTitle } from "@/components/ui/card";
import { downloadFile } from "@/lib/downloadFile";

/** The person's own data as a JSON file (/api/account/export). */
export default function AccountExport({ token }: { token: string }) {
  const [state, setState] = useState<"idle" | "busy" | "done" | "failed">("idle");

  async function download() {
    setState("busy");
    setState((await downloadFile("/api/account/export", token, "hebrides-cyber-data.json")) ? "done" : "failed");
  }

  return (
    <Card>
      <CardTitle className="mb-4">your data</CardTitle>
      <CardDescription>
        Download your account, sites, findings and settings as a JSON file. Passwords and access tokens are left out, and the file says what else isn&apos;t in it.
      </CardDescription>
      <Button variant="secondary" className="mt-4" onClick={download} disabled={state === "busy"}>
        {state === "busy" ? "Preparing…" : "Download your data"}
      </Button>
      {state === "done" && (
        <p role="status" className="mt-3 text-sm text-cybermuted">
          Your download has started.
        </p>
      )}
      {state === "failed" && (
        <p role="alert" className="mt-3 text-sm text-danger">
          We couldn&apos;t prepare your data. You can download your data three times an hour, so try again shortly, or email us.
        </p>
      )}
    </Card>
  );
}
