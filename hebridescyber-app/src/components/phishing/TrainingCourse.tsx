"use client";

// A short phishing awareness course and its quiz (design §6.8). Supportive
// throughout: not passing just shows why, and you can try again.
import { useState } from "react";
import type { clientCourse } from "@/lib/phishing/courses";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/alert";

type ClientCourse = ReturnType<typeof clientCourse>;
type Result = { score: number; passed: boolean; completed: boolean; explanations: Array<{ correct: boolean; explain: string }> };

const fmt = (iso: string) => new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" }).format(new Date(iso));

export function TrainingCourse({ token, course, done, waived, dueAt }: { token: string; course: ClientCourse | null; done: boolean; waived: boolean; dueAt: string | null }) {
  const [answers, setAnswers] = useState<Array<number | null>>(() => (course ? course.quiz.map(() => null) : []));
  const [result, setResult] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!course) {
    return (
      <main className="mx-auto max-w-xl px-4 py-16">
        <h1 className="text-2xl font-bold">This course link has expired</h1>
        <p className="mt-4 text-cybertext/80">If you think you still need to do it, ask whoever set it for you to send a new link.</p>
      </main>
    );
  }

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch("/api/training/complete", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ token, answers }) });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? "Something went wrong. Try again.");
      setResult(body as Result);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const finished = done || result?.completed;
  return (
    <main className="mx-auto max-w-2xl px-4 py-12">
      <p className="font-mono text-xs uppercase tracking-widest text-cybermuted">A short course · about {course.minutes} minutes</p>
      <h1 className="mt-2 text-3xl font-bold">{course.title}</h1>
      <p className="mt-3 text-lg text-cybertext/90">{course.summary}</p>
      {dueAt && !finished && !waived && <p className="mt-2 text-sm text-cybermuted">Please finish it by {fmt(dueAt)}.</p>}
      {waived && <Alert variant="info" className="mt-4">You don&apos;t need to do this one, but you&apos;re welcome to read it.</Alert>}

      {course.sections.map((s) => (
        <section key={s.heading} className="mt-8">
          <h2 className="text-xl font-semibold">{s.heading}</h2>
          {s.paragraphs.map((p) => (
            <p key={p} className="mt-3 text-cybertext/90">
              {p}
            </p>
          ))}
        </section>
      ))}

      <section className="mt-10 rounded-xl border border-cyberborder bg-cyberpanel p-6" aria-labelledby="quiz-heading">
        <h2 id="quiz-heading" className="text-lg font-semibold">
          A few quick questions
        </h2>
        {course.quiz.map((q, i) => (
          <fieldset key={q.question} className="mt-5">
            <legend className="font-medium">{q.question}</legend>
            <div className="mt-2 space-y-1">
              {q.options.map((o, j) => (
                <label key={o} className="flex items-start gap-2 text-sm">
                  <input type="radio" name={`q${i}`} checked={answers[i] === j} onChange={() => setAnswers(answers.map((a, k) => (k === i ? j : a)))} className="mt-1" />
                  <span>{o}</span>
                </label>
              ))}
            </div>
            {result && (
              <p className={`mt-2 text-sm ${result.explanations[i]?.correct ? "text-neon" : "text-warning"}`}>
                {result.explanations[i]?.correct ? "Right. " : "Not quite. "}
                {result.explanations[i]?.explain}
              </p>
            )}
          </fieldset>
        ))}
        {error && <Alert variant="danger" className="mt-4">{error}</Alert>}
        {finished ? (
          <Alert variant="success" className="mt-6" title="All done, thank you">
            {result ? `You scored ${result.score}%. ` : ""}Nothing more is needed from you.
          </Alert>
        ) : (
          <>
            {result && !result.passed && <p className="mt-4 text-sm text-cybertext/90">You scored {result.score}%. Have a look at the notes above and try again whenever you like.</p>}
            <Button type="button" className="mt-6" disabled={busy || answers.some((a) => a === null)} onClick={() => void submit()}>
              {result ? "Try again" : "Check my answers"}
            </Button>
          </>
        )}
      </section>
    </main>
  );
}
