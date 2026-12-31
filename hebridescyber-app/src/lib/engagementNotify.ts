// Emails about an engagement: to our own inbox when a customer needs something,
// and to the customer when there is something for them. An email never carries a
// finding, a system's name or a credential, only what happened and a link to
// sign in and read it. A failed email never fails the action it is about: the
// record is on the engagement page either way.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml, sendEmail } from "./email";
import { recordNotice } from "./notices";

const site = () => (process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk").replace(/\/$/, "");

function body(lines: string[], link: { href: string; text: string }): string {
  return `${lines.map((l) => `<p>${escapeHtml(l)}</p>`).join("")}<p><a href="${escapeHtml(link.href)}">${escapeHtml(link.text)}</a></p>`;
}

async function send(to: string, subject: string, html: string): Promise<boolean> {
  const sent = await sendEmail({ to, subject, html }).catch((e: Error) => ({ ok: false, error: e.message }));
  if (!sent.ok && sent.error !== "RESEND_API_KEY not configured") console.error("[engagement-notify] email failed:", sent.error);
  return sent.ok;
}

export async function notifyTeam(reference: string, what: string): Promise<boolean> {
  return send(process.env.CONTACT_EMAIL || "admin@hebridescyber.co.uk", `Engagement ${reference}: ${what}`, body([`${what}.`], { href: `${site()}/admin`, text: "Open the Engagements tab" }));
}

export const engagementUrl = (id: string) => `${site()}/dashboard/engagements/${id}`;

export async function notifyCustomer(admin: SupabaseClient, engagement: { id: string; owner: string; reference: string }, what: string, detail: string): Promise<boolean> {
  const title = `Engagement ${engagement.reference}: ${what}`;
  const path = `/dashboard/engagements/${engagement.id}` as const;
  await recordNotice(admin, { owner: engagement.owner, kind: "engagement", title, path });
  return notifyOwner(admin, engagement.owner, title, detail, path);
}

/** Everyone with a sign-in to this engagement now (migration 172). One failed email doesn't stop the others. */
export async function notifyTesters(admin: SupabaseClient, engagement: { id: string; reference: string }, what: string, detail: string, now = new Date()): Promise<void> {
  const live = await admin.from("engagement_tester_access").select("tester_id").eq("engagement_id", engagement.id).is("removed_at", null).gt("ends_at", now.toISOString());
  if (live.error) return console.error("[engagement-notify] could not read the testers:", live.error.message);
  const ids = ((live.data ?? []) as Array<{ tester_id: string | null }>).flatMap((r) => (r.tester_id ? [r.tester_id] : []));
  await Promise.all(ids.map((id) => notifyOwner(admin, id, `Engagement ${engagement.reference}: ${what}`, detail, "/testing", "Open the test")));
}

/** An email to an account's owner, with a link to a page of ours. */
export async function notifyOwner(admin: SupabaseClient, owner: string, subject: string, detail: string, path: string, linkText = "Open your engagement"): Promise<boolean> {
  const { data, error } = await admin.from("users").select("email").eq("id", owner).maybeSingle();
  if (error) console.error("[engagement-notify] could not read the customer's address:", error.message);
  const email = (data as { email: string | null } | null)?.email;
  if (!email) return false;
  return send(email, subject, body([detail], { href: `${site()}${path}`, text: linkText }));
}
