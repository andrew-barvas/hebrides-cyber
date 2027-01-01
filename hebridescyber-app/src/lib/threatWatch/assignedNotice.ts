// Tells someone that exposures were given to them, as findings/assign.ts does
// for findings. Only how many, and a link: the threat and the asset stay behind
// sign-in and the team's own rules.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml, sendEmail } from "../email";
import { recordNotice } from "../notices";
import { forPublicLog } from "../publicLog";

/** Never throws: the assignment stands whether or not the message goes. */
export async function tellAssignee(supabase: SupabaseClient, args: { ownerId: string; actorId: string; assigneeId: string; count: number }): Promise<void> {
  const { ownerId, actorId, assigneeId, count } = args;
  if (count === 0 || assigneeId === actorId) return;
  try {
    const title = `${count} threat exposure${count === 1 ? "" : "s"} assigned to you`;
    const path = `/dashboard/threats/exposures?${new URLSearchParams({ account: ownerId, assignee: assigneeId })}` as const;
    await recordNotice(supabase, { owner: ownerId, people: [assigneeId], kind: "assigned", title, path });
    const { data, error } = await supabase.from("users").select("email").eq("id", assigneeId).maybeSingle();
    if (error) throw new Error(error.message);
    const to = (data as { email: string | null } | null)?.email;
    if (!to) return;
    const siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
    const sent = await sendEmail({
      to,
      subject: title,
      html: `<p>You've been asked to fix ${count === 1 ? "something a tracked threat affects" : `${count} things that tracked threats affect`}.</p><p><a href="${escapeHtml(`${siteUrl}${path}`)}">See what's assigned to you</a></p>`,
    });
    if (!sent.ok) throw new Error(sent.error ?? "the email provider refused it");
  } catch (err) {
    console.error("[threatWatch] an assignment message wasn't sent:", forPublicLog((err as Error).message));
  }
}
