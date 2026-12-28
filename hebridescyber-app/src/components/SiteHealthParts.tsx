"use client";

// Parts of the Site health section (SiteHealthSection.tsx): the phone visit,
// what would make the page faster, the loading timeline, links and files that
// aren't there, and what search engines read.
import { useState } from "react";
import { Check, X } from "lucide-react";
import { CHART_TONES } from "@/components/charts/tones";
import { Button } from "@/components/ui/button";
import { StatCard } from "@/components/ui/stat-card";
import { PHONE_WAIT_SECONDS, basicChecks, blockedRating, formatBytes, formatMs, shiftRating, speedRating, type FileKind, type SavingId, type SiteHealth, type SpeedNumbers, type brokenLinks } from "@/lib/siteHealth";
import { cn } from "@/lib/utils";

const FILES_SHOWN = 3;
const TIMELINE_SHOWN = 12;

export const plural = (n: number, one: string) => `${n.toLocaleString("en-GB")} ${one}${n === 1 ? "" : "s"}`;
export const Note = ({ children }: { children: React.ReactNode }) => <p className="text-xs text-cybermuted">{children}</p>;

/** Movement and busy time, for either visit. Nothing on scans from before they were measured. */
export function Smoothness({ speed }: { speed: SpeedNumbers }) {
  if (speed.layoutShift === undefined) return null;
  const shift = shiftRating(speed.layoutShift);
  const blocked = blockedRating(speed.blockedMs);
  return (
    <>
      <StatCard label="Moves while loading" value={speed.layoutShift === null ? "Not measured" : speed.layoutShift.toFixed(2)} tone={shift?.tone} hint={shift?.text} className="p-4" />
      <StatCard label="Too busy to respond" value={speed.blockedMs === 0 ? "0 ms" : formatMs(speed.blockedMs ?? null)} tone={blocked?.tone} hint={blocked?.text} className="p-4" />
    </>
  );
}

export function MainContent({ main }: { main: SpeedNumbers["mainContent"] }) {
  if (!main) return null;
  const steps = [
    ["waiting for the server to answer", main.answerMs],
    ["before the browser asked for it", main.waitMs],
    ["downloading it", main.downloadMs],
    ["drawing it on the page", main.drawMs],
  ] as const;
  const [longest, took] = steps.reduce((a, b) => (b[1] > a[1] ? b : a));
  return (
    <p className="text-sm text-cybertext">
      The main content is {main.what ? <code className="break-all font-mono text-xs">{main.what}</code> : "the largest thing on the page"}. The longest part of the wait was {longest}: {formatMs(took)} of {formatMs(steps.reduce((sum, s) => sum + s[1], 0))}.
    </p>
  );
}

export function Phone({ speed }: { speed: SpeedNumbers | null }) {
  if (!speed) return <Note>We couldn&apos;t time the page on a phone on this scan.</Note>;
  const rating = speedRating(speed.largestPaintMs);
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="Main content shown" value={formatMs(speed.largestPaintMs)} tone={rating?.tone} hint={rating?.text ?? (speed.unfinished ? "The page was still loading" : undefined)} className="p-4" />
        <StatCard label="Finished loading" value={speed.unfinished ? `Over ${PHONE_WAIT_SECONDS} s` : formatMs(speed.loadMs)} tone={speed.unfinished ? "danger" : undefined} hint={speed.unfinished ? "We stopped waiting" : "Everything the page waits for"} className="p-4" />
        <Smoothness speed={speed} />
      </div>
      <Note>Timed on one more visit, made to behave like an ordinary phone on a slow mobile connection. A newer phone or a faster connection will do better.</Note>
    </div>
  );
}

const SAVING: Record<SavingId, { title: string; how: string }> = {
  blocking: { title: "Files the page waits for before showing anything", how: "Load scripts with defer or async, and load only the styles the top of the page needs first." },
  uncompressed: { title: "Text files sent without compression", how: "Turn on gzip or Brotli on the web server or CDN. It usually makes these files much smaller." },
  "heavy-image": { title: "Very large images", how: "Save them as WebP or AVIF, and at a lower quality setting. Aim for under 200 KB each." },
  "oversized-image": { title: "Images much bigger than they are shown", how: "Resize them to the size they appear at, or offer several sizes with srcset." },
  "late-image": { title: "Images far down the page that load straight away", how: 'Add loading="lazy", so they load when someone scrolls near them.' },
  "short-cache": { title: "Files returning visitors download again", how: "Send a Cache-Control header with a long max-age, and change the file's name when its contents change." },
};

export function Savings({ savings }: { savings: NonNullable<SiteHealth["savings"]> | null }) {
  if (!savings) return <Note>We couldn&apos;t check this on this scan.</Note>;
  if (savings.length === 0) return <Note>None of the things we look for were slowing this page: files that hold it up, missing compression, large images and short caching.</Note>;
  return (
    <ul className="space-y-2">
      {savings.map((s) => (
        <li key={s.id} className="rounded-lg border border-cyberborder bg-cyberbg/50 p-3">
          <p className="text-sm font-medium text-cybertext">
            {SAVING[s.id].title} <span className="font-normal text-cybermuted">({plural(s.total, "file")})</span>
          </p>
          <p className="mt-1 text-xs text-cybermuted">{SAVING[s.id].how}</p>
          <ul className="mt-2 space-y-1 text-xs">
            {s.files.slice(0, FILES_SHOWN).map((f, i) => (
              <li key={i} className="flex justify-between gap-4">
                <span className="min-w-0 break-all font-mono text-cybertext">{f.host + f.path}</span>
                <span className="shrink-0 tabular-nums text-cybermuted">{formatBytes(f.bytes)}</span>
              </li>
            ))}
          </ul>
          {s.total > FILES_SHOWN && <p className="mt-1 text-xs text-cybermuted">and {s.total - FILES_SHOWN} more</p>}
        </li>
      ))}
    </ul>
  );
}

const KIND: Record<FileKind, string> = { page: "Page", style: "Styles", script: "Script", image: "Image", font: "Font", data: "Data", other: "Other" };

export function Timeline({ timeline }: { timeline: NonNullable<SiteHealth["timeline"]> | null }) {
  const [all, setAll] = useState(false);
  if (!timeline) return <Note>We couldn&apos;t time the files on this scan.</Note>;
  const files = all ? timeline.files : timeline.files.slice(0, TIMELINE_SHOWN);
  const end = Math.max(1, ...timeline.files.map((f) => f.startMs + f.ms));
  return (
    <div className="space-y-3">
      <Note>
        Each bar is one file, from when the browser asked for it until it had arrived. The whole width is {formatMs(end)}.
        {timeline.files.some((f) => f.blocking) && " Amber files held up the first thing shown."}
      </Note>
      <ol className="space-y-2 text-xs">
        {files.map((f, i) => (
          <li key={i} className="grid gap-x-4 gap-y-1 sm:grid-cols-2">
            <span className="flex min-w-0 justify-between gap-3">
              <span className="min-w-0 truncate font-mono text-cybertext" title={f.host + f.path}>
                {f.path === "/" ? f.host : f.path.split("/").filter(Boolean).at(-1)}
              </span>
              <span className="shrink-0 tabular-nums text-cybermuted">
                {KIND[f.kind]}
                {f.blocking && ", held up the page"} · {formatMs(f.ms)}
              </span>
            </span>
            <span className="relative block h-3 self-center rounded-sm bg-cyberbg" aria-hidden="true">
              <span className={cn("absolute inset-y-0 min-w-0.5 rounded-sm", f.blocking ? CHART_TONES.warning : CHART_TONES.plain)} style={{ left: `${(f.startMs / end) * 100}%`, width: `${(f.ms / end) * 100}%` }} />
            </span>
          </li>
        ))}
      </ol>
      {timeline.files.length > TIMELINE_SHOWN && (
        <Button size="sm" variant="ghost" aria-expanded={all} onClick={() => setAll((v) => !v)} className="print:hidden">
          {all ? "Show fewer files" : `Show ${timeline.files.length} files`}
        </Button>
      )}
      {timeline.total > timeline.files.length && <Note>Showing the first {timeline.files.length} of {timeline.total} files.</Note>}
    </div>
  );
}

export function NotThere({ missing, links }: { missing: SiteHealth["missing"]; links: ReturnType<typeof brokenLinks> }) {
  return (
    <div className="space-y-3 text-sm text-cybertext">
      {links ? (
        <p>
          {links.links.length === 0 ? "No broken links" : plural(links.links.length, "broken link")} on the {plural(links.pages, "page")} we read{links.complete ? "." : ", which wasn't the whole site."}
        </p>
      ) : (
        <Note>We couldn&apos;t check the links between your pages on this scan.</Note>
      )}
      {links && links.links.length > 0 && (
        <ul className="divide-y divide-cyberborder/60 text-xs">
          {links.links.slice(0, 20).map((l) => (
            <li key={l.url} className="py-2">
              <span className="break-all font-mono text-cybertext">{l.url}</span>
              <span className="mt-0.5 block break-all text-cybermuted">Linked from {l.linkedFrom}</span>
            </li>
          ))}
        </ul>
      )}
      {links && links.links.length > 20 && <Note>Showing 20 of {links.links.length}.</Note>}
      {!missing ? (
        <Note>We couldn&apos;t tell whether every file on the page was there.</Note>
      ) : missing.total === 0 ? (
        <p>Every image, style and script the page asked for was there.</p>
      ) : (
        <>
          <p>{plural(missing.total, "file")} on the page didn&apos;t load:</p>
          <ul className="divide-y divide-cyberborder/60 text-xs">
            {missing.files.map((f, i) => (
              <li key={i} className="flex justify-between gap-4 py-2">
                <span className="min-w-0 break-all font-mono text-cybertext">{f.host + f.path}</span>
                <span className="shrink-0 text-cybermuted">
                  {KIND[f.kind]}, error {f.status}
                </span>
              </li>
            ))}
          </ul>
          {missing.total > missing.files.length && <Note>Showing {missing.files.length} of {missing.total}.</Note>}
        </>
      )}
      <Note>Links to other websites aren&apos;t followed.</Note>
    </div>
  );
}

export function Basics({ basics }: { basics: NonNullable<SiteHealth["basics"]> | null }) {
  if (!basics) return <Note>We couldn&apos;t read these on this scan.</Note>;
  return (
    <div className="space-y-3">
      <ul className="grid gap-x-6 gap-y-2 text-sm text-cybertext sm:grid-cols-2">
        {basicChecks(basics).map((c) => (
          <li key={c.id} className="flex gap-2">
            {c.ok ? <Check className="mt-0.5 h-4 w-4 shrink-0 text-neon" aria-hidden="true" /> : <X className="mt-0.5 h-4 w-4 shrink-0 text-warning" aria-hidden="true" />}
            <span>
              <span className="sr-only">{c.ok ? "Good: " : "To fix: "}</span>
              {c.text}
            </span>
          </li>
        ))}
      </ul>
      <Note>These help a page show up well. They don&apos;t predict where it will rank.</Note>
    </div>
  );
}
