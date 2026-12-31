import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { customerDomainsIn, guardBlogPost, loadCustomerDomains, saveGuardedBlogPost, type BlogPostDraft } from "./blogPublishGuard";

// A seeded customer: the post must never name it in public.
const CUSTOMER = "harbour-bakery.co.uk";
const DOMAINS = new Set([CUSTOMER, "acme.com"]);

const post = (over: Partial<BlogPostDraft> = {}): BlogPostDraft => ({
  slug: "cyber-brief-2026-12-18",
  title: "Cyber Security Brief — 2026-12-18",
  excerpt: "Today's brief: a new Fortinet flaw, plus more from the last few days.",
  aiWritten: false,
  body: "CISA added CVE-2026-1234 to KEV (see https://www.cisa.gov/known-exploited-vulnerabilities-catalog).\n\nMost common issues:\n1. Missing HSTS header (seen 4x)",
  ...over,
});

describe("customerDomainsIn", () => {
  it("finds a domain on its own, under www., in a URL and at the end of a sentence", () => {
    expect(customerDomainsIn("We looked at harbour-bakery.co.uk today", DOMAINS)).toEqual([CUSTOMER]);
    expect(customerDomainsIn("See WWW.HARBOUR-BAKERY.CO.UK for details", DOMAINS)).toEqual([CUSTOMER]);
    expect(customerDomainsIn("https://shop.acme.com/login was slow", DOMAINS)).toEqual(["acme.com"]);
    expect(customerDomainsIn("One site was acme.com.", DOMAINS)).toEqual(["acme.com"]);
  });

  it("doesn't match a longer name that merely contains it", () => {
    expect(customerDomainsIn("notacme.com and acme.com.au and acme.community", DOMAINS)).toEqual([]);
  });
});

describe("guardBlogPost", () => {
  it("passes a post that names no customer, scrubbing the issue list as before", () => {
    const decision = guardBlogPost(post({ body: `${post().body}\n2. [ZAP] Cookie without Secure flag (seen 2x)` }), DOMAINS);
    expect(decision.holdReasons).toEqual([]);
    expect(decision.scrubbed).toBe(1);
    expect(decision.post.body).toContain("1. Cookie without Secure flag (seen 2x)");
    expect(decision.post.body).not.toContain("[ZAP]");
  });

  it("removes an issue line naming a customer silently, so it doesn't hold the post", () => {
    const decision = guardBlogPost(post({ body: `${post().body}\n2. Subdomain: www.${CUSTOMER} (seen 1x)` }), DOMAINS);
    expect(decision.holdReasons).toEqual([]);
    expect(decision.post.body).not.toContain(CUSTOMER);
  });

  it.each(["title", "excerpt", "body"] as const)("holds a post whose %s names a customer domain anywhere else", (field) => {
    const decision = guardBlogPost(post({ [field]: `${post()[field]} One reader, ${CUSTOMER}, fixed theirs.` }), DOMAINS);
    expect(decision.holdReasons).toEqual([`the ${field} names a customer domain (${CUSTOMER})`]);
  });

  it("holds every AI-written post for a person to approve, even a clean one", () => {
    expect(guardBlogPost(post({ aiWritten: true }), DOMAINS).holdReasons).toEqual(["it was written by AI, so a person must check and approve it first"]);
  });

  it("gives every reason when an AI-written post also names a customer", () => {
    expect(guardBlogPost(post({ aiWritten: true, title: `About ${CUSTOMER}` }), DOMAINS).holdReasons).toHaveLength(2);
    expect(guardBlogPost(post({ aiWritten: true }), null).holdReasons).toHaveLength(2);
  });

  it("holds every post when the customer domains couldn't be read", () => {
    expect(guardBlogPost(post(), null).holdReasons).toHaveLength(1);
  });
});

/** A verifications reader answering pages in turn, and a blog_posts upsert recorder. */
function fakeDb(
  pages: ({ data: { domain: string | null }[] | null; error: unknown } | Error)[],
  upsertError: unknown = null,
  existing: { data: { status: string } | null; error: unknown } = { data: null, error: null },
) {
  const upserts: Record<string, unknown>[] = [];
  const ranges: [number, number][] = [];
  const db = {
    from: (table: string) => {
      if (table === "blog_posts") {
        return {
          select: () => ({ eq: () => ({ maybeSingle: async () => existing }) }),
          upsert: async (row: Record<string, unknown>) => {
            upserts.push(row);
            return { error: upsertError };
          },
        };
      }
      const b: Record<string, unknown> = {};
      b.select = () => b;
      b.not = () => b;
      b.order = () => b;
      b.range = async (from: number, to: number) => {
        ranges.push([from, to]);
        const page = pages.shift() ?? { data: [], error: null };
        if (page instanceof Error) throw page;
        return page;
      };
      return b;
    },
  } as unknown as SupabaseClient;
  return { db, upserts, ranges };
}

describe("loadCustomerDomains", () => {
  it("reads every page, lower-cased without www.", async () => {
    const full = Array.from({ length: 1000 }, (_, i) => ({ domain: `site${i}.example` }));
    const { db, ranges } = fakeDb([{ data: full, error: null }, { data: [{ domain: "WWW.Harbour-Bakery.co.uk" }, { domain: null }], error: null }]);
    const domains = await loadCustomerDomains(db);
    expect(domains?.size).toBe(1001);
    expect(domains?.has(CUSTOMER)).toBe(true);
    expect(ranges).toEqual([[0, 999], [1000, 1999]]);
  });

  it("leaves out our own site, which every brief may link to", async () => {
    const { db } = fakeDb([{ data: [{ domain: "www.hebridescyber.co.uk" }, { domain: "hebridescyber.co.uk" }, { domain: CUSTOMER }], error: null }]);
    const domains = await loadCustomerDomains(db);
    expect([...(domains ?? [])]).toEqual([CUSTOMER]);
    const body = "New advisory: https://www.hebridescyber.co.uk/threats/example-flaw";
    expect(guardBlogPost(post({ body }), domains).holdReasons).toEqual([]);
  });

  it("is null on an error answer or a throw", async () => {
    await expect(loadCustomerDomains(fakeDb([{ data: null, error: { message: "boom" } }]).db)).resolves.toBeNull();
    await expect(loadCustomerDomains(fakeDb([new Error("network")]).db)).resolves.toBeNull();
  });
});

describe("saveGuardedBlogPost", () => {
  const send = vi.fn();

  beforeEach(() => {
    send.mockReset();
    send.mockResolvedValue({ ok: true });
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("publishes a clean post at the given time and emails nobody", async () => {
    const { db, upserts } = fakeDb([{ data: [{ domain: CUSTOMER }], error: null }]);
    const result = await saveGuardedBlogPost(db, post(), "2026-12-18T07:00:00.000Z", "daily brief", send);
    expect(result).toMatchObject({ ok: true, published: true });
    expect(upserts[0]).toMatchObject({ made_by: "template", slug: "cyber-brief-2026-12-18", status: "published", published_at: "2026-12-18T07:00:00.000Z" });
    expect(send).not.toHaveBeenCalled();
  });

  it("saves a post naming a seeded customer as a draft, never published, and emails the owner", async () => {
    vi.stubEnv("ALERT_EMAIL", "owner@example.com");
    const { db, upserts } = fakeDb([{ data: [{ domain: CUSTOMER }], error: null }]);
    const result = await saveGuardedBlogPost(db, post({ body: `Thanks to ${CUSTOMER} for the tip.` }), "2026-12-18T07:00:00.000Z", "daily brief", send);
    expect(result).toMatchObject({ ok: true, published: false });
    expect(upserts[0]).toMatchObject({ status: "draft", published_at: null });
    expect(send).toHaveBeenCalledWith(expect.objectContaining({ to: "owner@example.com", subject: expect.stringContaining("Held for review") }));
    expect(send.mock.calls[0][0].html).toContain(CUSTOMER);
  });

  it("saves a clean AI-written post as a draft and asks the owner to approve it", async () => {
    vi.stubEnv("ALERT_EMAIL", "owner@example.com");
    const { db, upserts } = fakeDb([{ data: [{ domain: CUSTOMER }], error: null }]);
    const result = await saveGuardedBlogPost(db, post({ aiWritten: true }), "2026-12-18T07:00:00.000Z", "daily brief", send);
    expect(result).toMatchObject({ ok: true, published: false });
    expect(upserts[0]).toMatchObject({ made_by: "ai", status: "draft", published_at: null });
    expect(send.mock.calls[0][0].html).toContain("written by AI");
  });

  it("never sends the AI marker to the database, which has no column for it", async () => {
    const { db, upserts } = fakeDb([{ data: [], error: null }]);
    await saveGuardedBlogPost(db, post(), "2026-12-18T07:00:00.000Z", "daily brief", send);
    expect(upserts[0]).not.toHaveProperty("aiWritten");
  });

  it.each(["published", "scheduled"])("leaves a %s post alone when a later run writes an AI version of it", async (status) => {
    const { db, upserts } = fakeDb([{ data: [], error: null }], null, { data: { status }, error: null });
    const result = await saveGuardedBlogPost(db, post({ aiWritten: true }), "2026-12-18T07:00:00.000Z", "weekly newsletter", send);
    expect(result).toMatchObject({ ok: false, error: expect.stringContaining("already " + status) });
    expect(upserts).toEqual([]);
    expect(send).not.toHaveBeenCalled();
  });

  it("saves nothing when it can't tell whether an AI version would replace an approved post", async () => {
    const { db, upserts } = fakeDb([{ data: [], error: null }], null, { data: null, error: { message: "db down" } });
    expect(await saveGuardedBlogPost(db, post({ aiWritten: true }), "2026-12-18T07:00:00.000Z", "weekly newsletter", send)).toEqual({ ok: false, error: "db down" });
    expect(upserts).toEqual([]);
  });

  it("holds the post when the domains can't be read", async () => {
    const { db, upserts } = fakeDb([{ data: null, error: { message: "boom" } }]);
    const result = await saveGuardedBlogPost(db, post(), "2026-12-18T07:00:00.000Z", "weekly newsletter", send);
    expect(result).toMatchObject({ ok: true, published: false });
    expect(upserts[0]).toMatchObject({ status: "draft" });
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("reports a failed save, and still holds when the email can't be sent", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const failed = fakeDb([{ data: [], error: null }], { message: "db down" });
    expect(await saveGuardedBlogPost(failed.db, post(), "2026-12-18T07:00:00.000Z", "daily brief", send)).toEqual({ ok: false, error: "db down" });

    send.mockResolvedValue({ ok: false, error: "RESEND_API_KEY not configured" });
    const held = fakeDb([{ data: [{ domain: CUSTOMER }], error: null }]);
    const result = await saveGuardedBlogPost(held.db, post({ title: `About ${CUSTOMER}` }), "2026-12-18T07:00:00.000Z", "daily brief", send);
    expect(result).toMatchObject({ ok: true, published: false });
    expect(errors).toHaveBeenCalledWith(expect.stringContaining("Couldn't email the hold notice"));
    errors.mockRestore();
  });
});
