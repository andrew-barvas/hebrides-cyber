// Proof that an account may connect a GitHub repository.
//
// Our GitHub App or bot token reaching a repository shows that *somebody* gave
// us access to it, not that the person connecting it did.
//
// The proof is a file on the repository's default branch naming the account.
// Only someone who can write to that branch can add it. The value isn't a
// secret: it says which account the repository's owner has allowed, so a copy
// of it in a fork allows nobody new.
import { createHash } from "node:crypto";

export const REPO_PROOF_PATH = ".github/hebridescyber.txt";

/** The line the file must contain for this account. */
export function repoProofLine(ownerId: string): string {
  return `hebridescyber-account=${createHash("sha256").update(`hebridescyber-repo:${ownerId}`).digest("hex").slice(0, 40)}`;
}

export type RepoProof = "ok" | "missing" | "error";

/** Whether the repository's default branch names this account. "error" when GitHub couldn't be asked: treat it as no. */
export async function checkRepoProof(githubRepo: string, ownerId: string, token: string, fetchImpl: typeof fetch = fetch): Promise<RepoProof> {
  try {
    const res = await fetchImpl(`https://api.github.com/repos/${githubRepo}/contents/${REPO_PROOF_PATH}`, {
      headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github.raw+json", "X-GitHub-Api-Version": "2022-11-28" },
      signal: AbortSignal.timeout(10_000),
    });
    if (res.status === 404) return "missing";
    if (!res.ok) return "error";
    const line = repoProofLine(ownerId);
    return (await res.text()).split(/\r?\n/).some((l) => l.trim() === line) ? "ok" : "missing";
  } catch {
    return "error";
  }
}

/** What to tell someone whose repository doesn't name their account yet. */
export function repoProofInstructions(githubRepo: string, ownerId: string): string {
  return `To show ${githubRepo} is yours, add a file called ${REPO_PROOF_PATH} to its default branch containing this line, then connect it again: ${repoProofLine(ownerId)}`;
}
