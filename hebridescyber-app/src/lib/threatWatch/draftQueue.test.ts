// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { expect, it } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { draftDue, draftQueueEmail, loadDraftQueue } from "./draftQueue";

const now = new Date("2026-12-25T12:00:00Z");
const hoursAgo = (h: number) => new Date(now.getTime() - h * 3_600_000).toISOString();

it("gives an exploited flaw a day, a very high score three days and anything else two weeks", () => {
  const due = (o: { exploited: boolean; score: number | null }, hours: number) => draftDue({ ...o, created_at: hoursAgo(hours) }, now);
  expect(due({ exploited: true, score: null }, 5)).toEqual({ waitingDays: 0, daysLeft: 1 });
  expect(due({ exploited: true, score: 10 }, 49)).toEqual({ waitingDays: 2, daysLeft: -1 });
  expect(due({ exploited: false, score: 9 }, 72)).toEqual({ waitingDays: 3, daysLeft: 0 });
  expect(due({ exploited: false, score: 8.9 }, 72)).toEqual({ waitingDays: 3, daysLeft: 11 });
  expect(due({ exploited: false, score: null }, 24)).toEqual({ waitingDays: 1, daysLeft: 13 });
});

const threat = (id: string, over: object) => ({ id, slug: id, name: `Flaw ${id}`, status: "draft", created_at: hoursAgo(72), threat_cves: [], ...over });
const db = () =>
  fakeDb({
    threats: [
      threat("quiet", {}),
      threat("listed", { threat_cves: [{ cve_id: "CVE-2026-1111", kev_date_added: "2026-12-22" }] }),
      threat("vendor-says", { threat_cves: [{ cve_id: "CVE-2026-2222", kev_date_added: null }], created_at: hoursAgo(30) }),
      threat("done", { status: "published" }),
    ],
    threat_advisory_facts: [{ id: "f1", cve_id: "CVE-2026-2222", feed: "msrc", score: 7, exploited: true }],
  });

it("lists every draft, the most overdue first", async () => {
  const queue = await loadDraftQueue(db() as unknown as SupabaseClient, now);
  expect(queue.map((d) => [d.slug, d.exploited, d.daysLeft])).toEqual([["listed", true, -2], ["vendor-says", true, 0], ["quiet", false, 11]]);
});

it.each(["threats", "threat_advisory_facts"])("throws when %s can't be read, never an empty queue", async (table) => {
  const d = db();
  d.failing[table] = { message: "down" };
  await expect(loadDraftQueue(d as unknown as SupabaseClient, now)).rejects.toThrow();
});

it("emails about drafts that are due, and says nothing when none are", async () => {
  const queue = await loadDraftQueue(db() as unknown as SupabaseClient, now);
  const mail = draftQueueEmail(queue.map((d) => ({ ...d, name: `${d.name} <b>` })), "https://x.test/admin")!;
  expect(mail.subject).toBe("2 Threat Watch drafts to review, 1 late");
  expect(mail.html).toContain("Flaw listed &lt;b&gt;");
  expect(mail.html).toContain("2 days late");
  expect(mail.html).not.toContain("Flaw quiet");
  expect(draftQueueEmail(queue.filter((d) => d.daysLeft > 0), "https://x.test/admin")).toBeNull();
  // One being exploited can't wait for its deadline to be mentioned.
  const fresh = { slug: "new", name: "New", exploited: true, score: null, waitingDays: 0, daysLeft: 1 };
  expect(draftQueueEmail([fresh], "https://x.test/admin")).toMatchObject({ subject: "1 Threat Watch draft to review", html: expect.stringContaining("New: due in 1 day, being exploited") });
});
