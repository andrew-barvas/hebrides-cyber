"use client";

import { useState } from "react";
import LogoPicker from "@/components/LogoPicker";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";

const URL_PATH = "/api/account/branding-logo";
type Saved = { brand_logo_url: string | null; brand_name: string | null };

/** The agency's own logo and name, which replace ours on the reports they send (/api/account/branding-logo). */
export default function BrandingSection({ token, initialLogoUrl, initialBrandName }: { token: string; initialLogoUrl: string | null; initialBrandName: string | null }) {
  const [logo, setLogo] = useState(initialLogoUrl);
  const [name, setName] = useState(initialBrandName ?? "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  /** What went wrong, or what is saved now. */
  async function send(method: "POST" | "DELETE", body?: { dataUrl?: string; brandName?: string }): Promise<string | Saved> {
    const res = await fetch(URL_PATH, {
      method,
      headers: { Authorization: `Bearer ${token}`, ...(body && { "Content-Type": "application/json" }) },
      ...(body && { body: JSON.stringify(body) }),
    });
    const answer = (await res.json().catch(() => ({}))) as Saved & { error?: string };
    return res.ok ? answer : answer.error ?? "Something went wrong. Try again.";
  }
  async function changeLogo(method: "POST" | "DELETE", body?: { dataUrl: string }) {
    const answer = await send(method, body);
    if (typeof answer === "string") return answer;
    setLogo(method === "DELETE" ? null : answer.brand_logo_url);
    return null;
  }

  async function saveName(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setSaved(false);
    const answer = await send("POST", { brandName: name }).catch(() => "Something went wrong. Try again.");
    setError(typeof answer === "string" ? answer : null);
    if (typeof answer !== "string") {
      setName(answer.brand_name ?? "");
      setSaved(true);
    }
    setSaving(false);
  }

  return (
    <Card>
      <CardTitle className="mb-4">your branding on reports</CardTitle>
      <CardDescription>Your logo and name go on the PDF reports you create, in place of ours. Leave both empty to use the Hebrides Cyber header.</CardDescription>
      <div className="mt-4 space-y-4">
        <LogoPicker url={URL_PATH} logo={logo} token={token} name="Your logo" hint="Goes at the top of your reports." save={(dataUrl) => changeLogo("POST", { dataUrl })} remove={() => changeLogo("DELETE")} />
        <form onSubmit={saveName} className="space-y-1">
          <Label htmlFor="brand-name">Name on reports</Label>
          <div className="flex flex-wrap gap-2">
            <Input id="brand-name" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Security" className="min-w-0 flex-1 sm:min-w-60" />
            <Button type="submit" disabled={saving}>
              {saving ? "Saving…" : "Save name"}
            </Button>
          </div>
          {error && <Alert variant="danger" role="alert">{error}</Alert>}
          {saved && !error && <p role="status" className="text-sm text-neon">Name saved.</p>}
        </form>
      </div>
    </Card>
  );
}
