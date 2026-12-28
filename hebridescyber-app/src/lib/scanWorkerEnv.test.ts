// The scan workers are the only place executeScan() runs, so every secret its
// post-scan notifiers read has to be in their step's env. RESEND_API_KEY was
// missing for months: every critical-finding, scan-complete, SLA and
// attack-surface email was silently skipped (email.ts returns
// "not configured" rather than throwing). CREDENTIALS_ENC_KEY is the same kind
// of secret: the workers decrypt stored customer credentials with it, and
// without it every encrypted credential is skipped as undecryptable. Without
// the M365 pair a customer can connect Microsoft 365 and have nothing checked.
import { describe, it, expect } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";

const WORKFLOWS = path.resolve(process.cwd(), "../.github/workflows");

/** The env block of the step named `name`, as written in the workflow. */
function stepText(file: string, name: string): string {
  const text = readFileSync(path.join(WORKFLOWS, file), "utf8");
  const start = text.indexOf(`- name: ${name}`);
  if (start < 0) throw new Error(`${file} has no step "${name}"`);
  const next = text.indexOf("\n      - name:", start + 1);
  return text.slice(start, next < 0 ? undefined : next);
}

// During a change of key (RUNBOOK 7.4) a job with only one of the two keys
// would skip customers' saved logins.
it("every job that gets the encryption key also gets the second one", () => {
  const files = readdirSync(WORKFLOWS).filter((f) => f.endsWith(".yml"));
  const count = (text: string, name: string) => text.split(`${name}: \${{ secrets.${name} }}`).length - 1;
  const withKey = files.map((f) => ({ f, text: readFileSync(path.join(WORKFLOWS, f), "utf8") })).filter(({ text }) => count(text, "CREDENTIALS_ENC_KEY") > 0);
  expect(withKey.length).toBeGreaterThanOrEqual(6);
  for (const { f, text } of withKey) expect([f, count(text, "CREDENTIALS_ENC_KEY_SECOND")]).toEqual([f, count(text, "CREDENTIALS_ENC_KEY")]);
});

describe.each(["scheduled-scans.yml", "on-demand-scan.yml"])("%s scan worker", (file) => {
  const step = stepText(file, "Work the scan job queue");

  it.each(["SUPABASE_URL", "SUPABASE_SERVICE_ROLE_KEY", "RESEND_API_KEY", "CREDENTIALS_ENC_KEY", "M365_CLIENT_ID", "M365_CLIENT_SECRET"])("passes %s from the secret store", (name) => {
    expect(step).toContain(`${name}: \${{ secrets.${name} }}`);
  });

  it("passes the site URL the alert links use", () => {
    expect(step).toContain("NEXT_PUBLIC_SITE_URL: ${{ vars.NEXT_PUBLIC_SITE_URL }}");
  });

  // The scan report's Threat Watch section (threatWatch/scanSnapshotLoad.ts)
  // reads this; without it every scan would store "off".
  it("passes the Threat Watch switch", () => {
    expect(step).toContain("THREAT_WATCH_ENABLED: ${{ vars.THREAT_WATCH_ENABLED }}");
  });

  it("runs the queue worker", () => {
    expect(step).toContain("run: npm run queue:run-worker");
  });
});
