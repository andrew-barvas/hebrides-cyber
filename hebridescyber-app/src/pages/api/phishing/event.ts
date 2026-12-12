// /api/phishing/event — the lesson page's post-back (design §6.3).
//   POST { token, event: "loaded" | "submitted", webdriver } → 204
//
// Sent by the lesson page's script once it has rendered in a real browser, so
// link scanners that only fetch the page never count as clicks. "submitted"
// carries no field values: the schema has nowhere to put one, and anything
// extra in the body is ignored. Answers 204 whatever the outcome, so the
// endpoint doesn't confirm which tokens are real. Public, rate-limited per IP.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { readPhishingConfig } from "@/lib/phishing/config";
import { handleLessonEvent } from "@/lib/phishing/events";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";

const schema = z.object({
  token: z.string().min(10).max(200),
  event: z.enum(["loaded", "submitted"]),
  webdriver: z.boolean().default(false),
});

const POLICY = { max: 60, windowSeconds: 3600 };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  res.setHeader("Cache-Control", "no-store");
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid request" });
  const limit = await checkRateLimit(getClientIp(req), "phishing-event", POLICY);
  if (!limit.allowed) return res.status(204).end();
  try {
    const out = await handleLessonEvent(
      supabaseAdmin,
      { token: parsed.data.token, event: parsed.data.event, ua: req.headers["user-agent"] ?? null, webdriver: parsed.data.webdriver },
      readPhishingConfig(),
    );
    if (out.status === "error") console.error("[phishing-event] could not record an event");
  } catch (err) {
    console.error("[phishing-event] failed:", (err as Error).message);
  }
  return res.status(204).end();
}
