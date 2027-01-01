// Tells someone when their account is signed in to from a browser we don't
// recognise (migration 198). Our site keeps a random value in each browser
// (browserMark.ts) and sends it once a sign-in. A sign-in that never sends one,
// because it was made without opening our site, is found by the hourly sweep.
//
// The first browser we see for someone is taken as theirs: there is nothing to
// compare it with.
import { createHash } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import { isMissingSchemaError } from "./dbErrors";
import { deviceName } from "./deviceName";
import { escapeHtml, sendEmail } from "./email";
import { recordNotice } from "./notices";
import { forPublicLog } from "./publicLog";

export const SIGN_IN_CHECK_RETENTION_DAYS = 365;
const SITE = "https://www.hebridescyber.co.uk";
const TITLE = "New sign-in to your account";

/** Different for each person, so two accounts used in one browser can't be linked by it. */
export const browserHash = (userId: string, mark: string): string => createHash("sha256").update(`${userId}:${mark}`).digest("hex");

type SignIn = { session: string; userId: string; signedIn: Date; userAgent: string | null; /** Held at the person's second step. */ stopped?: boolean };

/** "known" and "first" say nothing to the person; "told" emailed them; "done" was dealt with before. Throws when it can't tell or can't send, and then the next look tries again. */
export async function checkSignIn(db: SupabaseClient, signIn: SignIn, mark: string | null, siteUrl = SITE): Promise<"known" | "first" | "told" | "done"> {
  const { session, userId } = signIn;
  const hash = mark && browserHash(userId, mark);
  const seen = () => db.from("sign_in_checks").select("session_id").eq("user_id", userId).limit(1);
  const [any, same] = await Promise.all([seen(), hash ? seen().eq("browser_hash", hash) : null]);
  if (any.error ?? same?.error) throw new Error(`could not read earlier sign-ins: ${(any.error ?? same?.error)!.message}`);

  // Claimed before sending, so two tabs or the sweep can't both send it.
  const claim = await db.from("sign_in_checks").insert({ session_id: session, user_id: userId, browser_hash: hash });
  if (claim.error?.code === "23505") {
    // The sweep got there first: they have been told, so it's a browser we know from now on.
    if (hash) {
      const late = await db.from("sign_in_checks").update({ browser_hash: hash }).eq("session_id", session).eq("user_id", userId).is("browser_hash", null);
      if (late.error) throw new Error(`could not save a browser: ${late.error.message}`);
    }
    return "done";
  }
  if (claim.error) throw new Error(`could not save a sign-in: ${claim.error.message}`);
  if (!any.data?.length) return "first";
  if (same?.data?.length) return "known";

  let sent = false;
  try {
    const user = await db.from("users").select("email").eq("id", userId).maybeSingle();
    if (user.error) throw new Error(`could not read an email address: ${user.error.message}`);
    const to = (user.data as { email: string | null } | null)?.email;
    if (!to) throw new Error("someone who signed in has no email address");
    sent = (await sendEmail({ to, subject: TITLE, html: emailHtml(signIn, mark !== null, siteUrl) })).ok;
  } finally {
    if (!sent) {
      const undo = await db.from("sign_in_checks").delete().eq("session_id", session).eq("user_id", userId);
      if (undo.error) console.error("[sign-in] an email that wasn't sent is marked as sent:", forPublicLog(undo.error.message));
    }
  }
  if (!sent) throw new Error("an email about a new sign-in wasn't accepted");
  const device = deviceName(signIn.userAgent);
  await recordNotice(db, { owner: userId, kind: "new-sign-in", title: device ? `${TITLE}: ${device}` : TITLE, path: "/account" });
  await logAuditEvent(db, { actorId: userId, ownerId: userId, action: "session.new_browser", resourceType: "user", resourceId: userId, metadata: { device: device ?? "not known" } });
  return "told";
}

/** The sign-ins that never opened our site. Its errors name nobody: the job's log is public. */
export async function sweepSignIns(db: SupabaseClient, siteUrl = SITE): Promise<{ told: number; errors: string[] }> {
  const out = { told: 0, errors: [] as string[] };
  const { data, error } = await db.rpc("unchecked_sign_ins");
  if (error) {
    // PGRST202: no such function, which is how rpc() reports a migration not yet applied.
    if (isMissingSchemaError(error) || error.code === "PGRST202") return out; // before migration 198
    throw new Error(`Could not look for new sign-ins: ${error.message}`);
  }
  for (const s of (data ?? []) as Array<{ session_id: string; user_id: string; signed_in: string; user_agent: string | null; stopped: boolean }>) {
    try {
      const done = await checkSignIn(db, { session: s.session_id, userId: s.user_id, signedIn: new Date(s.signed_in), userAgent: s.user_agent, stopped: s.stopped }, null, siteUrl);
      if (done === "told") out.told++;
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;
}

export async function deleteOldSignInChecks(db: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const cutoff = new Date(now.getTime() - SIGN_IN_CHECK_RETENTION_DAYS * 86_400_000).toISOString();
  const { count, error } = await db.from("sign_in_checks").delete({ count: "exact" }).lt("seen_at", cutoff);
  if (error) return { deleted: 0, error: isMissingSchemaError(error) ? null : error.message };
  return { deleted: count ?? 0, error: null };
}

function emailHtml({ signedIn, userAgent, stopped }: SignIn, openedSite: boolean, siteUrl: string): string {
  const when = signedIn.toLocaleString("en-GB", { day: "numeric", month: "long", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "Europe/London", timeZoneName: "short" });
  const account = `${escapeHtml(siteUrl)}/account`;
  return `<div style="font-family:Arial,Helvetica,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="font-size:20px;">${TITLE}</h2>
      <p>Someone signed in to your Hebrides Cyber account from a browser we haven't seen you use before.</p>
      <p><strong>When:</strong> ${when}<br /><strong>Browser:</strong> ${escapeHtml(deviceName(userAgent) ?? "We couldn't tell")}</p>
      ${openedSite ? "" : "<p>It hasn't opened our website, which is unusual unless you closed the page straight away.</p>"}
      ${stopped ? "<p>It hasn't passed your two-factor check, so it can't open your account. Whoever it is did get past the first step, though.</p>" : ""}
      <p><strong>If this was you,</strong> there's nothing to do. You'll also see this after clearing your browser's data or using a private window.</p>
      <p><strong>If it wasn't,</strong> <a href="${account}">sign it out on your account page</a>, then change your password and turn on two-factor sign-in.</p>
    </div>`;
}
