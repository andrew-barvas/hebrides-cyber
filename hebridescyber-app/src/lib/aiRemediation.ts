// On-demand, per-finding AI-tailored remediation. Distinct from
// generateAiSummary (src/lib/scanners/index.ts), which runs automatically on
// every scan for a 2-3 sentence executive summary and has a non-AI fallback
// baked in. This is explicitly user-triggered (a "Get AI-tailored fix" button
// on one finding), so it deliberately has no silent fallback — if Azure
// OpenAI isn't configured or the call fails, the caller needs to know that
// plainly, rather than quietly receiving back the same static remediation
// text it already had with no indication anything ran.
import { aiMessages, callAi } from "./ai/call";
import { runsADownload } from "./ai/checkAnswer";
import type { Finding } from "./scanners";
import type { DetectedTech } from "./scanners/fingerprint";

export type AiRemediationResult =
  | { status: "ok"; guidance: string }
  | { status: "not_configured" }
  | { status: "error"; message: string };

export async function generateAiRemediation(
  finding: Pick<Finding, "title" | "detail" | "remediation">,
  technologies: DetectedTech[]
): Promise<AiRemediationResult> {
  const stackList =
    technologies.length > 0
      ? technologies.map((t) => `${t.name}${t.version ? ` ${t.version}` : ""} (${t.category})`).join(", ")
      : "not detected — give general guidance covering the most common platforms";

  const reply = await callAi(
    aiMessages({
      system:
        "You are a security engineer writing precise, actionable remediation steps for a single " +
        "vulnerability finding, tailored to the specific technology stack detected on the target " +
        "site. Reference exact file names, config locations, and commands for the detected " +
        "platform(s) — do not give generic multi-platform advice when the stack is known. Keep it " +
        "under 200 words. Markdown, with a fenced code block for any config or command snippet. Never " +
        "give a command that downloads something and runs it. No preamble — start directly with the fix.",
      task: "Give remediation steps specific to the exact stack listed.",
      outside:
        `Finding: ${finding.title}\n` +
        `Detail: ${finding.detail}\n` +
        (finding.remediation ? `Generic remediation already on file:\n${finding.remediation}\n\n` : "") +
        `Detected technology stack: ${stackList}`,
    }),
    { maxTokens: 400, temperature: 0.2, timeoutMs: 20_000 }
  );
  if (reply.status !== "ok") return reply;
  // Someone may paste this straight into a server.
  const problem = runsADownload(reply.content);
  if (problem) return { status: "error", message: `The answer was refused: ${problem}` };
  return { status: "ok", guidance: reply.content };
}
