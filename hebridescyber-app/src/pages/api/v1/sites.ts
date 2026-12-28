// /api/v1/sites: the account's monitored sites, for the owner of the key.
//
//   GET   sites:read   every site, whether its proof of ownership is current
//                      and whether it's paused.
//   POST  sites:write  { target_url } starts monitoring one. The same rules as
//                      proving a site in the dashboard (startMonitoring.ts):
//                      only a site this account has a current proof for, never
//                      past the plan's limit. A key can't prove a site, so a
//                      leaked one can't point the scanner somewhere new.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { loadApiSites } from "@/lib/apiSites";
import { refusalText } from "@/lib/assetRegister/ownershipStore";
import { respondInternalError } from "@/lib/apiError";
import { checkRateLimit } from "@/lib/rateLimit";
import { siteAddress } from "@/lib/siteList";
import { startMonitoring, twinOf, type MonitoringResult } from "@/lib/startMonitoring";
import { parseBody } from "@/lib/validate";

const ROUTE = "v1/sites";
const addSchema = z.object({ target_url: z.string().min(1, "target_url is required").max(300) });

/** The hostname, or null for anything but an https site with nothing after its name. */
function siteHost(raw: string): string | null {
  const address = siteAddress(raw);
  if (!address?.startsWith("https://")) return null;
  const url = new URL(/^https:\/\//i.test(raw.trim()) ? raw.trim() : `https://${raw.trim()}`);
  return url.port || url.pathname !== "/" || url.search || url.hash ? null : url.hostname;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireApiScope(req, res, req.method === "POST" ? "sites:write" : "sites:read");
  if (!caller) return;
  const { ownerId } = caller;

  const limit = await checkRateLimit(ownerId, "api-sites", { max: 120, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded", retry_after_seconds: limit.retryAfterSeconds });
  }
  res.setHeader("Cache-Control", "private, no-store");

  if (req.method === "GET") {
    try {
      const sites = await loadApiSites(supabaseAdmin, ownerId);
      return res.status(200).json({ sites, count: sites.length });
    } catch (err) {
      return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not load your sites. Try again." });
    }
  }

  const body = parseBody(addSchema, req.body, res);
  if (!body) return;
  const host = siteHost(body.target_url);
  if (!host) return res.status(400).json({ error: "target_url must be a site's https address with nothing after its name, such as https://www.example.com" });

  let result: MonitoringResult;
  try {
    result = await startMonitoring(supabaseAdmin, ownerId, { via: "api", domain: host });
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not add the site. Try again." });
  }
  if (result.status === "no_plan") return res.status(403).json({ error: "You need an active plan to monitor a site.", code: "plan_required" });
  if (result.status === "not_proved") return res.status(403).json({ error: await refusalText(supabaseAdmin, ownerId, `https://${host}`, `Prove you control ${host} in the dashboard first. A key can't do that.`), code: "not_verified" });
  if (result.status === "by_arrangement") return res.status(409).json({ error: "Your Lookout plan's sites are agreed with you, so ask us to add this one.", code: "by_arrangement" });
  if (result.status === "at_limit") return res.status(409).json({ error: `Your plan covers ${result.limit} site${result.limit === 1 ? "" : "s"}, and that many are already being scanned. Remove one or change plan first.`, code: "site_limit" });

  try {
    // www.example.com covers example.com and the other way round, so the site may be listed under its twin.
    const sites = await loadApiSites(supabaseAdmin, ownerId);
    const site = sites.find((s) => s.host === host) ?? sites.find((s) => s.host === twinOf(host));
    if (!site) throw new Error("the site isn't on the list after being added");
    if (result.added.length === 0) return res.status(200).json({ added: false, site });
    return res.status(201).json({ added: true, site });
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "The site was saved, but we couldn't read it back. List your sites to see it." });
  }
}
