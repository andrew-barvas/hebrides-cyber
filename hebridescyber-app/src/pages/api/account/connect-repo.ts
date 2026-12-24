// POST/DELETE /api/account/connect-repo — customer-facing half of the
// dependency-manifest-scanning feature: lets an account owner tell us which
// GitHub repo to scan, verifying (once, at connect time) that the Hebrides
// Cyber bot can actually reach it before we ever write a row.
//
// Access check follows src/lib/githubApp.ts's resolveGithubAuth(): a repo
// with the GitHub App installed on it passes without ever touching
// GITHUB_PAT, so "install the App" is now the primary onboarding step and
// "add the bot account as a collaborator" (the PAT path) is the fallback
// for a deployment that hasn't set up the App yet. Same `owner/repo`
// validation regex as generate-fix-pr.ts either way.
//
// Writes go through supabaseAdmin (service role) because
// sql/migrations/009_repo_connections.sql deliberately ships with no
// insert/update/delete RLS policy: this route is the only place a row in
// repo_connections is allowed to be written, and only after the GitHub
// access check below returns 200. Reads don't need a route at all — the
// table's own owner-scoped SELECT policy lets the account page query
// repo_connections directly via the browser's session, the same way
// src/app/account/page.tsx already reads `subscriptions` directly.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { planGate } from "@/lib/planAccess";
import { resolveGithubAuth } from "@/lib/githubApp";
import { checkRepoProof, repoProofInstructions } from "@/lib/repoProof";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";
import { repoTargetHost, sameSite } from "@/lib/repoTargets";

const bodySchema = z.object({
  githubRepo: z.string().regex(/^[\w.-]+\/[\w.-]+$/, "githubRepo must look like 'owner/repo'"),
  // The monitored site this repository belongs to (migration 077). Required
  // to connect; repo checks only ever run on scans of this site.
  targetUrl: z.string().min(1).max(500).optional(),
});

const githubApi = "https://api.github.com";
const GITHUB_API_TIMEOUT_MS = 10_000;

function ghHeaders(token: string) {
  return {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  };
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST" && req.method !== "DELETE") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Repository connections can only be managed from a logged-in session, not with an API key." });
  }

  const parsed = parseBody(bodySchema, req.body, res);
  if (!parsed) return;
  const { githubRepo, targetUrl } = parsed;

  if (req.method === "DELETE") {
    const { error } = await supabaseAdmin
      .from("repo_connections")
      .delete()
      .eq("owner", caller.ownerId)
      .eq("github_repo", githubRepo);

    if (error) return respondInternalError(res, "account/connect-repo", error);
    return res.status(200).json({ ok: true });
  }

  // E-02 (docs/ENHANCEMENTS.md): "dependency monitoring" is advertised as a
  // Pro-and-up feature (docs/USER-GUIDE.md §3.7) but connecting a repo — the
  // gate for all of dependencyManifest.ts/secretScan.ts/dockerBaseImage.ts,
  // not just dependency scanning specifically — was enforced nowhere. Only
  // gates the connection (POST); DELETE stays available regardless of plan.
  const targetHost = targetUrl ? repoTargetHost(targetUrl) : null;
  if (!targetHost) return res.status(400).json({ error: "Choose which of your monitored sites this repository belongs to." });
  const { data: targets, error: targetsError } = await supabaseAdmin.from("monitored_targets").select("target_url").eq("owner", caller.ownerId);
  if (targetsError) return respondInternalError(res, "account/connect-repo", targetsError);
  const site = (targets ?? []).map((t) => repoTargetHost((t as { target_url: string }).target_url)).find((h) => sameSite(h, targetHost));
  if (!site) return res.status(400).json({ error: "That site isn't one of your monitored sites. Add it under Assets first." });

  const gate = await planGate(supabaseAdmin, caller.ownerId, "pro");
  if (gate === "error") return res.status(500).json({ error: "Could not check your plan — try again." });
  if (gate === "denied") {
    return res.status(403).json({ error: "Connecting a repository for dependency/secret scanning is a Pro-and-up feature." });
  }

  // POST — verify access can actually reach the repo before writing
  // anything. Cheap and real evidence that access exists, rather than
  // trusting the input string blindly. resolveGithubAuth tries the GitHub
  // App installation first; a repo with the App installed proves access
  // without needing GITHUB_PAT at all.
  const { token, via } = await resolveGithubAuth(githubRepo);
  if (!token) {
    return res.status(503).json({ error: "No GitHub access configured on this deployment (neither a GitHub App nor GITHUB_PAT) — see .env.example." });
  }

  let accessRes: Response;
  try {
    accessRes = await fetch(`${githubApi}/repos/${githubRepo}`, {
      headers: ghHeaders(token),
      signal: AbortSignal.timeout(GITHUB_API_TIMEOUT_MS),
    });
  } catch (err) {
    return res.status(502).json({ error: `Could not reach GitHub: ${(err as Error).message}` });
  }

  if (accessRes.status === 404) {
    return res.status(400).json({
      error:
        via === "app"
          ? `GitHub returned 404 for ${githubRepo} even though a GitHub App installation was found — the installation may not include this repo. Check the App's repository access settings.`
          : `GitHub returned 404 for ${githubRepo}. Either the repository doesn't exist, or you haven't installed the Hebrides Cyber GitHub App (or added the bot as a collaborator) yet.`,
    });
  }
  if (!accessRes.ok) {
    return res.status(400).json({ error: `GitHub returned ${accessRes.status} for ${githubRepo} — check the repo name and that access has been granted.` });
  }

  // Our token reaching the repository says nothing about who is asking.
  const proof = await checkRepoProof(githubRepo, caller.ownerId, token);
  if (proof === "error") return res.status(502).json({ error: "GitHub didn't answer when we checked the repository. Please try again." });
  if (proof === "missing") return res.status(403).json({ error: repoProofInstructions(githubRepo, caller.ownerId), code: "repo_proof_required" });

  // unique(owner, github_repo) makes this idempotent — reconnecting the same
  // repo (e.g. after the bot was re-added) never errors on a duplicate row.
  const { error } = await supabaseAdmin
    .from("repo_connections")
    .upsert({ owner: caller.ownerId, github_repo: githubRepo, target_host: site }, { onConflict: "owner,github_repo" });

  if (error) return respondInternalError(res, "account/connect-repo", error);
  return res.status(200).json({ ok: true, githubRepo, targetHost: site });
}
