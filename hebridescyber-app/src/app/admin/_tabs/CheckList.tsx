import type { LaunchCheck, LaunchStatus } from "@/lib/exploitReadiness";

const WORD: Record<LaunchStatus, string> = { done: "Done", todo: "To do", unknown: "Couldn't check", info: "For information" };
const TONE: Record<LaunchStatus, string> = { done: "text-neon", todo: "text-warning", unknown: "text-danger", info: "text-cybermuted" };

/** What is set up and what is left, one line each. */
export default function CheckList({ checks }: { checks: LaunchCheck[] }) {
  return (
    <ul className="divide-y divide-cyberborder">
      {checks.map((c) => (
        <li key={c.id} className="flex flex-wrap justify-between gap-2 py-2">
          <span className="min-w-0 flex-1 basis-64 break-words">
            {c.label}
            <span className="block text-cybermuted">{c.detail}</span>
          </span>
          <span className={TONE[c.status]}>{WORD[c.status]}</span>
        </li>
      ))}
    </ul>
  );
}
