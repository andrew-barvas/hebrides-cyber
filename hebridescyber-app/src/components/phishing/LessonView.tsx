"use client";

// The lesson page (design §6.3, §6.7). Posts "loaded" once it has rendered in
// a real browser, which is what counts as a click. For a template with a
// landing form, the form comes first: its inputs have no names, their values
// are never read, and submitting posts only that it happened, then clears
// them. No field value ever leaves the browser. The wording is supportive
// throughout and never says "you failed".
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { LessonPage } from "@/lib/phishing/events";
import { Button } from "@/components/ui/button";

function post(token: string, event: "loaded" | "submitted") {
  const webdriver = typeof navigator !== "undefined" && Boolean((navigator as Navigator & { webdriver?: boolean }).webdriver);
  return fetch("/api/phishing/event", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token, event, webdriver }),
    keepalive: true,
  }).catch(() => undefined);
}

export function LessonView({ token, page }: { token: string; page: LessonPage }) {
  const [showForm, setShowForm] = useState(page.kind === "lesson" && page.landing === "form" && !page.reported);
  const posted = useRef(false);
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (page.kind !== "lesson" || page.preview || posted.current) return;
    posted.current = true;
    void post(token, "loaded");
  }, [page, token]);

  if (page.kind === "invalid") {
    return (
      <main className="mx-auto max-w-xl px-4 py-16">
        <h1 className="text-2xl font-bold">This link has expired</h1>
        <p className="mt-4 text-cybertext/80">
          If you were expecting a document or a message, check with the sender another way, using contact details you already have. If the email looked suspicious, report it to your IT contact.
        </p>
      </main>
    );
  }

  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    // Clear whatever was typed without ever reading it.
    formRef.current?.reset();
    if (page.kind === "lesson" && !page.preview) void post(token, "submitted");
    setShowForm(false);
  }

  if (showForm) {
    return (
      <main className="mx-auto max-w-sm px-4 py-16">
        <div className="rounded-xl border border-cyberborder bg-cyberpanel p-6">
          <h1 className="text-lg font-semibold">Sign in to continue</h1>
          <p className="mt-1 text-sm text-cybermuted">Sign in to view the shared item.</p>
          <form ref={formRef} onSubmit={submit} autoComplete="off" className="mt-5 space-y-3">
            <label className="block text-sm">
              <span className="text-cybermuted">Email</span>
              <input type="text" autoComplete="off" spellCheck={false} data-lpignore="true" className="mt-1 w-full rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-cybertext" />
            </label>
            <label className="block text-sm">
              <span className="text-cybermuted">Password</span>
              {/* A text input masked with CSS, so browsers don't offer to save a password. */}
              <input type="text" autoComplete="off" spellCheck={false} data-lpignore="true" style={{ WebkitTextSecurity: "disc" } as React.CSSProperties} className="mt-1 w-full rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-cybertext" />
            </label>
            <Button type="submit" className="w-full">
              Sign in
            </Button>
          </form>
        </div>
      </main>
    );
  }

  return (
    <main className="mx-auto max-w-2xl px-4 py-12">
      <p className="font-mono text-xs uppercase tracking-widest text-cybermuted">{page.preview ? "Preview: nothing is recorded" : "A practice email"}</p>
      <h1 className="mt-2 text-3xl font-bold">{page.reported ? "Well spotted" : "This was a practice phishing email"}</h1>
      <p className="mt-4 text-lg text-cybertext/90">{page.intro}</p>
      {page.landing === "form" && !page.reported && (
        <p className="mt-3 text-cybertext/80">Anything typed into the sign-in box was cleared straight away. It was never sent anywhere or stored.</p>
      )}

      <section className="mt-8 rounded-xl border border-cyberborder bg-cyberpanel p-6" aria-labelledby="clues-heading">
        <h2 id="clues-heading" className="text-lg font-semibold">
          The clues in this email
        </h2>
        <ul className="mt-3 list-disc space-y-2 pl-5 text-cybertext/90">
          {page.clues.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ul>
      </section>

      <section className="mt-6 rounded-xl border border-cyberborder bg-cyberpanel p-6" aria-labelledby="next-heading">
        <h2 id="next-heading" className="text-lg font-semibold">
          Next time
        </h2>
        <ul className="mt-3 list-disc space-y-2 pl-5 text-cybertext/90">
          <li>Pause before clicking a link or opening something you weren&apos;t expecting.</li>
          <li>Hover over a link (or press and hold on a phone) to see where it really goes.</li>
          <li>If something feels off, report it. A report that turns out to be nothing is still a good report.</li>
        </ul>
        <p className="mt-4 text-sm text-cybermuted">
          {page.companyName ? `${page.companyName} runs` : "Your organisation runs"} these practice emails to help everyone. Nobody is in trouble, and you don&apos;t need to do anything else.
        </p>
      </section>
    </main>
  );
}
