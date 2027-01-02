// GET /api/engagements/<id>/calendar → text/calendar: the test's dates still to
// come, to add to a calendar (src/lib/engagementCalendar.ts). 409 when there are
// none. The engagement's owner and admins, session only. Reads only.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { engagementCalendar } from "@/lib/engagementCalendar";
import { loadFixDates } from "@/lib/engagementFixDates";
import { retestTerms } from "@/lib/engagementRetestRules";
import { loadTestingWindows, sendEngagementFailure } from "@/lib/engagements";

const ROUTE = "engagements/[id]/calendar";
const FAILED = { publicMessage: "Could not make the calendar file" };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { engagement } = access;
  const now = new Date();

  const [windows, fixDates, terms, report, retests] = await Promise.all([
    loadTestingWindows(supabaseAdmin, engagement.id),
    loadFixDates(supabaseAdmin, engagement, now),
    supabaseAdmin.from("engagements").select("retests_included, retest_days").eq("id", engagement.id).maybeSingle(),
    supabaseAdmin.from("engagement_reports").select("status, published_at").eq("engagement_id", engagement.id).maybeSingle(),
    supabaseAdmin.from("engagement_retests").select("status").eq("engagement_id", engagement.id),
  ]);
  // A date left out because a read failed would look like a date that doesn't exist.
  if (windows.status !== "ok") return sendEngagementFailure(res, ROUTE, windows);
  if (!fixDates.ok) return respondInternalError(res, ROUTE, fixDates.error, FAILED);
  const failed = terms.error ?? report.error ?? retests.error;
  if (failed || !terms.data) return respondInternalError(res, ROUTE, failed ?? { message: "no engagement row" }, FAILED);

  const { retests_included, retest_days } = terms.data as { retests_included: number; retest_days: number };
  const published = report.data as { status: string; published_at: string | null } | null;
  const retest = retestTerms({
    state: engagement.state,
    included: retests_included,
    days: retest_days,
    publishedAt: published && published.status !== "draft" ? published.published_at : null,
    statuses: ((retests.data ?? []) as Array<{ status: string }>).map((r) => r.status),
    now,
  });
  const file = engagementCalendar(
    {
      engagement,
      windows: windows.data,
      retestBy: retest.left > 0 && !retest.problem ? retest.askBefore : null,
      fixDates: fixDates.data.flatMap((f) => (f.agreed && !f.fixed ? [f.agreed.dueOn] : [])),
      siteUrl: process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk",
    },
    now,
  );
  if (!file) return res.status(409).json({ error: "This test has no dates still to come." });
  res.setHeader("Content-Type", "text/calendar; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="penetration-test-${engagement.reference.replace(/[^A-Za-z0-9._-]+/g, "-").slice(0, 60)}.ics"`);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).send(file);
}
