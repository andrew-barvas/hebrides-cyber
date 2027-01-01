// Answers the owner's set-up steps that the site can check for itself, from what
// is really there. Read-only. What it couldn't look at is "unknown", never done.
// It can't see GitHub's own secrets and variables, or other companies' dashboards.
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadCleanDays } from "./assetRegister/compareStore";
import { readsRegister } from "./assetRegister/readSwitch";
import { isCredentialEncryptionConfigured } from "./credentialEncryption";
import type { LaunchCheck, LaunchStatus } from "./exploitReadiness";
import { OWN_GITHUB_REPO } from "./onDemandScanTrigger";
import { trialsOffered } from "./trial";

type Answer = { status: LaunchStatus; detail: string };
type Options = {
  env?: Record<string, string | undefined>;
  /** Built into the pages, so these are what the live build was given. */
  built?: { browserErrors?: string; statusPage?: string };
  now?: Date;
  fetcher?: typeof fetch;
};

const REPOS_PER_PAGE = 100;
/** The busiest job is due every ten minutes. */
const CLOCK_QUIET_MS = 60 * 60_000;
/** A few clean nights, as the owner's step asks. */
const CLEAN_NIGHTS = 3;

const done = (detail: string): Answer => ({ status: "done", detail });
const todo = (detail: string): Answer => ({ status: "todo", detail });
const is = (on: boolean, yes: string, no: string): Answer => (on ? done(yes) : todo(no));

async function buckets(db: SupabaseClient): Promise<Answer> {
  const { data, error } = await db.storage.listBuckets();
  if (error) throw new Error(error.message);
  const open = data.filter((b) => b.public).map((b) => b.name);
  return is(open.length === 0, `${data.length} checked, all private.`, `Make these private in Supabase, under Storage: ${open.join(", ")}.`);
}

async function admins(db: SupabaseClient): Promise<Answer> {
  const { data, error } = await db.from("users").select("id").eq("is_admin", true);
  if (error) throw new Error(error.message);
  if (!data?.length) throw new Error("no admins were read");
  const without = await Promise.all(
    (data as { id: string }[]).map(async ({ id }) => {
      const found = await db.auth.admin.getUserById(id);
      if (found.error) throw new Error(found.error.message);
      return !found.data.user.factors?.some((f) => f.status === "verified");
    }),
  );
  const count = without.filter(Boolean).length;
  return is(count === 0, `${data.length} of ${data.length} have an authenticator app.`, `${count} of ${data.length} still need an authenticator app: Account, Two-factor.`);
}

async function github(env: NonNullable<Options["env"]>, fetcher: typeof fetch): Promise<Answer> {
  if (!env.GITHUB_PAT) return todo("Set GITHUB_PAT. Without it, scans wait for the timetable.");
  const res = await fetcher(`https://api.github.com/user/repos?per_page=${REPOS_PER_PAGE}`, {
    headers: { Authorization: `Bearer ${env.GITHUB_PAT}`, Accept: "application/vnd.github+json", "User-Agent": "site-setup" },
    signal: AbortSignal.timeout(8_000),
  });
  if (res.status === 401) return todo("GitHub refused GITHUB_PAT. It may have expired: make a new one and replace it in Azure.");
  if (!res.ok) throw new Error(`GitHub answered ${res.status}`);
  const repos = ((await res.json()) as { full_name: string }[]).map((r) => r.full_name);
  const others = repos.filter((r) => r !== OWN_GITHUB_REPO);
  if (others.length > 0) return todo(`It also lists ${others.slice(0, 10).join(", ")}${others.length > 10 ? ` and ${others.length - 10} more` : ""}. Limit the token to ${OWN_GITHUB_REPO}.`);
  if (repos.length >= REPOS_PER_PAGE) throw new Error("more repositories than one page");
  return done("It lists no other repository.");
}

async function clock(db: SupabaseClient, env: NonNullable<Options["env"]>, now: Date): Promise<Answer> {
  if (!env.JOB_CLOCK_SECRET) return todo("Off, so scheduled jobs start late. Set JOB_CLOCK_SECRET, then follow RUNBOOK.md, Job clock.");
  const { data, error } = await db.from("job_clock").select("started_at").not("started_at", "is", null).order("started_at", { ascending: false }).limit(1);
  if (error) throw new Error(error.message);
  const last = (data as { started_at: string }[])[0]?.started_at;
  if (!last) return todo("JOB_CLOCK_SECRET is set, but the clock has started nothing. Run the script in RUNBOOK.md, Job clock.");
  return is(now.getTime() - Date.parse(last) < CLOCK_QUIET_MS, "Running.", `It has stopped: it last started a job at ${last}.`);
}

async function assetList(db: SupabaseClient, env: NonNullable<Options["env"]>): Promise<Answer> {
  const nights = Math.min(...(await Promise.all([loadCleanDays(db, "threat_watch"), loadCleanDays(db, "estate_map")])));
  const agreed = `The old and new lists have agreed for ${nights} nights running.`;
  if (readsRegister("estate_map", env)) return done(`The estate map reads it. ${agreed}`);
  if (nights < CLEAN_NIGHTS) return { status: "info", detail: `${agreed} Wait for ${CLEAN_NIGHTS} before switching over.` };
  return todo(`${agreed} Set ONE_ASSET_LIST to threat_watch in GitHub's variables, then to estate_map in Azure.`);
}

export async function siteSetup(db: SupabaseClient, options: Options = {}): Promise<LaunchCheck[]> {
  const { env = process.env, now = new Date(), fetcher = fetch } = options;
  const built = options.built ?? { browserErrors: process.env.NEXT_PUBLIC_SENTRY_DSN, statusPage: process.env.NEXT_PUBLIC_STATUS_PAGE_URL };
  const check = async (id: string, label: string, look: () => Answer | Promise<Answer>): Promise<LaunchCheck> => {
    try {
      return { id, label, ...(await look()) };
    } catch (err) {
      console.error(`[site-setup] ${id}:`, (err as Error).message);
      return { id, label, status: "unknown", detail: "Couldn't check just now." };
    }
  };
  return Promise.all([
    check("sealed", "Stored passwords and keys are sealed", () => is(isCredentialEncryptionConfigured(), "The site has its key.", "Set CREDENTIALS_ENC_KEY.")),
    check("email", "Emails can be sent", () => is(Boolean(env.RESEND_API_KEY), "The site has its key.", "Set RESEND_API_KEY.")),
    check("inbox", "Where customers' messages go", () => ({ status: "info", detail: env.CONTACT_EMAIL ? "CONTACT_EMAIL is set." : "CONTACT_EMAIL isn't set, so they go to our usual address." })),
    check("errors", "Errors on the site reach Sentry", () => is(Boolean(env.SENTRY_DSN), "Set. Send a test error below to prove it.", "Set SENTRY_DSN in Azure.")),
    check("browser_errors", "Errors in people's browsers reach Sentry", () => is(Boolean(built.browserErrors), "This build has it.", "Add the GitHub secret NEXT_PUBLIC_SENTRY_DSN, then deploy.")),
    check("status_page", "Public status page", () => is(Boolean(built.statusPage), "Linked from the footer.", "Make one, add the GitHub secret NEXT_PUBLIC_STATUS_PAGE_URL, then deploy.")),
    check("buckets", "Stored files are private", () => buckets(db)),
    check("admins", "Every admin has two-step sign-in", () => admins(db)),
    check("github", "The site's GitHub token reaches only our repository", () => github(env, fetcher)),
    check("clock", "Scheduled jobs start on time", () => clock(db, env, now)),
    check("asset_list", "One asset list for every product", () => assetList(db, env)),
    check("trials", "Free trial of Pro", () => ({ status: "info", detail: trialsOffered(env) ? "On." : "Off. Set TRIALS_ENABLED=true to offer it." })),
  ]);
}
