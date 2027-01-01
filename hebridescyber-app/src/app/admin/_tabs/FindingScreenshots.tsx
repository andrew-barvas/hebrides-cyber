"use client";

// Screenshots on one finding, for the analyst (/api/admin/engagement-screenshots,
// migration 164): choose or paste one, look at it, say what it shows, and add it.
import { useState } from "react";
import Screenshots from "@/components/Screenshots";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { pastedPicture, prepareScreenshot } from "@/lib/screenshotPrep";
import { MAX_CAPTION, MAX_PER_FINDING, type Screenshot } from "@/lib/screenshotRules";

const ROUTE = "/api/admin/engagement-screenshots";
/** Sends one change; true when it went through. */
export type ScreenshotAct = (body: Record<string, unknown>, done: string) => Promise<boolean>;

export default function FindingScreenshots({ findingId, status, engagementId, shots, token, disabled, readOnly = false, act }: { findingId: string; status: "draft" | "confirmed" | "withdrawn" | "ruled_out"; engagementId: string; shots: readonly Screenshot[] | undefined; token: string; disabled: boolean; /** Look, but not add or delete. */ readOnly?: boolean; act: ScreenshotAct }) {
  const [picture, setPicture] = useState<string | null>(null);
  const [caption, setCaption] = useState("");
  const [covered, setCovered] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const live = (shots ?? []).filter((s) => !s.deleted_at).length;

  const choose = async (file: File | null | undefined) => {
    if (!file) return;
    const ready = await prepareScreenshot(file);
    setCovered(false);
    setPicture(ready.ok ? ready.dataUrl : null);
    setProblem(ready.ok ? null : ready.error);
  };
  const clear = () => {
    setPicture(null);
    setCaption("");
    setCovered(false);
  };
  const add = async () => {
    if (await act({ action: "add", findingId, caption: caption.trim(), dataUrl: picture, covered }, status === "confirmed" ? "Screenshot added. The customer can see it now." : "Screenshot added.")) clear();
  };
  const remove = (s: Screenshot) => {
    const shown = status === "draft" ? "" : " The customer will see that one was deleted, and when.";
    if (window.confirm(`Delete this screenshot? It can't be brought back.${shown}`)) void act({ action: "remove", screenshotId: s.id }, "Screenshot deleted.");
  };

  return (
    <div className="space-y-3" onPaste={(e) => {
      const file = pastedPicture(e.clipboardData?.files);
      if (!file || disabled || readOnly || status === "withdrawn" || live >= MAX_PER_FINDING) return;
      e.preventDefault();
      void choose(file);
    }}>
      <Screenshots
        shots={shots}
        accessToken={token}
        url={(id) => `${ROUTE}?engagementId=${engagementId}&screenshot=${id}`}
        action={readOnly ? undefined : (s) => (
          <Button size="sm" variant="ghost" disabled={disabled} aria-label={`Delete screenshot: ${s.caption}`} onClick={() => remove(s)}>
            Delete
          </Button>
        )}
      />
      {!readOnly && status !== "withdrawn" && live < MAX_PER_FINDING && (
        <div className="flex flex-wrap items-end gap-3">
          <div className="space-y-1">
            <Label htmlFor={`${findingId}-screenshot`}>Add a screenshot</Label>
            <Input
              id={`${findingId}-screenshot`}
              type="file"
              accept="image/png,image/jpeg,image/webp"
              className="max-w-md"
              disabled={disabled}
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = "";
                void choose(file);
              }}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${findingId}-paste`}>Or paste one here</Label>
            <Input id={`${findingId}-paste`} readOnly value="" placeholder="Click, then press Ctrl+V" className="w-56" disabled={disabled} />
          </div>
        </div>
      )}
      {problem && (
        <p role="alert" className="text-sm text-danger">
          {problem}
        </p>
      )}
      {picture && (
        <div className="space-y-3 rounded-md border border-cyberborder p-3">
          {/* eslint-disable-next-line @next/next/no-img-element -- not uploaded yet */}
          <img src={picture} alt="The screenshot you chose" className="h-auto max-h-96 max-w-full rounded-md border border-cyberborder" />
          <div className="space-y-1">
            <Label htmlFor={`${findingId}-caption`}>What it shows</Label>
            <Input id={`${findingId}-caption`} value={caption} maxLength={MAX_CAPTION} disabled={disabled} onChange={(e) => setCaption(e.target.value)} />
          </div>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-1 accent-neon" checked={covered} disabled={disabled} onChange={(e) => setCovered(e.target.checked)} />
            I&apos;ve looked, and no password, key or person&apos;s details can be read in it
          </label>
          <div className="flex gap-2">
            <Button disabled={disabled || !caption.trim() || !covered} onClick={() => void add()}>
              {status === "confirmed" ? "Add and show the customer" : "Add screenshot"}
            </Button>
            <Button variant="ghost" onClick={clear}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
