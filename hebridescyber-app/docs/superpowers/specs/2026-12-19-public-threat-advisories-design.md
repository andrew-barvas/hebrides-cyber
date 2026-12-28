# Public threat advisories: design

Status: design, approved in conversation 2026-12-19. Owner: Threat Watch.

## Intent

When a big CVE breaks, Hebrides Cyber should be the place a UK small business
finds a plain-English explanation of it: what it is, whether it could affect
them, how to fix it, and what to check after patching. Today Threat Watch
already drafts new threats within hours, from Microsoft, Oracle and NCSC
advisories and from CISA's KEV list. After the owner publishes a threat,
though, only signed-in paying customers can see it. Nothing public says
anything about a specific threat. The only public output is the daily blog
brief, which summarises other outlets' news.

The aim is to be found, cited and searched for, and to turn that attention
into sign-ups. Being earlier than the big news sites is not the aim. Being
the first plain-English UK SME advisory that comes with a way to check your
own exposure is.

## Goals

- Every published Threat Watch threat has a public page at
  `/threats/<slug>`, and there is a public list at `/threats`.
- **Always public** (owner decision): publishing a threat in the admin
  Threats tab puts it on the public site. There is no separate switch. Every
  threat already published when this ships becomes public at once; the owner
  accepted this for NemesIIS and the starter threats.
- The page updates whenever the owner re-publishes, and shows "Updated
  <date>".
- New advisories reach people through what already exists: the sitemap, the
  site RSS feed (`/feed.xml`), and the next daily blog brief.
- Each page ends with an honest call to action that leads to sign-up.

## Non-goals

- No per-threat "make public" switch, and no embargo or scheduled publishing.
- No separate blog post per threat (approach C, rejected).
- No new free scan or "test this site for this CVE" tool.
- No change to how threats are drafted, curated or matched.
- No comments, social sharing automation or email blasts.

## Anti-goals: shipping any of these would be a failure, even if the pages work

1. **Leaking detection logic or customer data.** Match rules, presence rules,
   safe-check keys, exposure counts, which or how many customers are
   affected, curator change notes and draft text must never reach a public
   page, the feed or the sitemap.
2. **Showing a draft.** Only the published snapshot is ever shown, never the
   working draft rows a curator may be editing (the same rule the customer
   board follows).
3. **Offensive guidance.** No exploit links, proof-of-concept code, payloads
   or "how to test" steps. Sources keep the existing exploit-link filter.
   The text is defensive only.
4. **Overclaiming the call to action.** The free website check reads
   encryption, headers and DNS only. It cannot tell anyone whether they are
   affected by a specific CVE, so the page must never imply that it can.
5. **A probe for other people's sites.** Nothing on the page lets a visitor
   test an arbitrary site for the specific vulnerability.
6. **A new bill.** Until launch or funding, nothing here may add a cost: no
   new paid service, no extra Azure or Supabase tier, no AI call where
   templated text does the job, and no usage that would push a free tier
   over its limit (Supabase egress, Resend's daily email cap). The owner said
   on 2026-12-19 to be mindful of costs, but not to drop functionality for
   it. GitHub Actions are free here (public repo), so a workflow is fine if
   one is needed.

## Constraints

- **Hosting:** Azure Static Web Apps Free and Supabase Free. Every page renders
  dynamically because of the per-request CSP nonce (CLAUDE.md rule 28), so
  each view costs one small database read.
- **Feature flag:** the pages follow `THREAT_WATCH_ENABLED`, as the rest of
  Threat Watch does. They also get their own kill switch,
  `threat_watch.public_pages`, added to `THREAT_SWITCHES` in
  `src/lib/threatWatch/config.ts`, so the owner can take them down without
  touching the customer board. When either is off, `/threats` and every
  `/threats/<slug>` return 404, and nothing is added to the feed or sitemap.
- **URLs:** `www` URLs only (rule 27). The slug is the existing `threats.slug`.
- **Data access:** the existing RLS lets only signed-in users read published
  threats. Public reads go server-side through the service role, with an
  explicit column whitelist. No anon RLS policy is added, so the anon key
  still cannot read `threats`, `threat_match_rules` or `threat_safe_checks`.
- **Copy rules:** every claim must match a built feature (OT-14). Don't
  mention Stornoway or the Isle of Lewis.
- **The usual project rules:**
  - `respondInternalError` for any new API route (rule 31);
  - a unit test for each new route and library;
  - CRLF line endings;
  - e2e tests never use real Supabase credentials.

## Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | Dedicated `/threats` and `/threats/<slug>` pages, drawn from the published snapshot. New advisories are added to the sitemap and the RSS feed, and the daily brief links to them. | Two new pages. One authoritative, always-current page per threat, with a layout made for a threat. |
| B | Publishing a threat writes a blog post | Least new code. But a later edit to the threat never reaches the post, the advisory sits among AI-written briefs, and there is no structured layout. |
| C | Both an advisory page and a separate short blog post | Most to maintain, and two near-identical pages compete in search. |

The owner chose A.

## The design

### Advisory page: `/threats/<slug>`

Content comes from the published snapshot, which `toCard()` in
`src/lib/threatWatch/board.ts` builds into the `ThreatCard` shape, plus the
live CVE intel. The existing loaders (`loadBoard`, `loadPublishedThreat`)
return published threats only, so the public page needs its own loader that
also reads retired threats and `retired_at`. In order:

1. **Header:**
   - a severity badge;
   - "Known exploited (CISA, <date>)" when any CVE is on KEV;
   - "Used in ransomware" when KEV says so;
   - the threat name;
   - the CVE ids, linked to NVD;
   - "Disclosed <date>", "First published <date>" and "Updated <date>", the
     last only when the version is newer than the first.
2. **What's happening:** `summary`.
3. **Who's affected:** `affectedText`.
4. **How to fix it:** `fixText` and the fix guidance steps, with their vendor
   links.
5. **If you can't patch yet:** `mitigationText`, shown only when set.
6. **After patching:** the "patched isn't clean" after-patch steps.
7. **Likelihood:** the EPSS score in plain words, for example "Exploitation
   in the next 30 days: high (top 3% of CVEs)", plus whether public exploit
   code has been seen, as yes/no only. Never link to the exploit itself.
8. **Sources:** the snapshot's sources (vendor, CISA, NCSC, NVD).
9. **Call to action**, worded from the card's `checks`, the kinds of asset
   this threat can be checked on:
   - **When it can be checked:** "Is your business affected? Threat Watch
     checks your own verified websites [and devices] every day and alerts you
     if you're exposed." Buttons: "Start monitoring" → `/signup`, and a
     secondary "Free website health check" → `/check`. Under the secondary
     button: "A general check of encryption and settings. It does not test
     for this vulnerability."
   - **When `checks` is empty:** "We can't check for this one automatically
     yet. Follow the fix steps above, and sign up to be alerted about threats
     we can check."
   - **Signed in, published threat:** replace the box with "See whether
     you're affected" → `/dashboard/threats/<slug>`. On a retired page the
     dashboard page doesn't exist, so a signed-in visitor sees no box. Whether the account's plan can open that
     page is left to that page's existing gate.

**Retired threats** keep their page, with a banner: "No longer tracked
since <date>. This advice may be out of date." Retired threats appear at
the end of the list and are left out of the feed. A slug that was never
published returns 404, and so does a draft.

**Metadata:**
- the title is `<name>: what it is and how to fix it | Hebrides Cyber`;
- the description is the summary's first sentence;
- the page is indexed;
- an `Article` JSON-LD block carries `datePublished` and `dateModified`;
- the canonical URL is `https://www.hebridescyber.co.uk/threats/<slug>`.

**Never leaves the server:**
- the snapshot's `rules`, `safeChecks` and `changeNote`;
- `threat_match_rules` and `threat_safe_checks`;
- exposure data;
- `threat_versions.change_note`;
- `created_by` and `published_by`.

The loader reads the snapshot server-side, because `toCard` needs its `rules`
to work out `checks`. It then maps it straight to a public data shape with an
explicit list of fields; the kinds of asset in `checks` are fine to show.
Only that shape goes into the page, the cache, the feed and the sitemap. A
test proves the serialised page data contains none of the excluded fields.
Builder's call after the check: the other reading, which never selects these
fields at the database, would need a migration and a change to the publish
path for no real gain.

### List page: `/threats`

- Published threats, newest first by the latest version's publish date.
- Each row shows a severity badge, the name, a one-line summary, the date and
  a KEV marker.
- Retired threats come after, under "No longer tracked".
- One page of up to 100 threats, matching `loadBoard`'s limit, with no
  filters for now.
- An intro line says what these are, and a link to `/feed.xml`.
- Add "Threats" to the site header and footer, next to "Blog".

### Feed, sitemap and daily brief

- **`/feed.xml`:** add one item per threat published (first version) in the
  last 30 days, linking to its page. The title is "Advisory: <name>" and the
  description is the summary. Re-publishes don't add a new item.
- **Sitemap:** `/threats`, plus every published and retired threat page, with
  `lastModified` set to the latest version's date.
- **Daily brief:** `generateDailyBlogPost` (`src/lib/newsletter.ts`) gets a
  "New from Hebrides Cyber" section. The brief for date D lists threats first
  published on D−1 (a full UTC day), each as its name, a one-line summary and
  a link. A full past day is used because a day's brief is written by its
  first run, before later publishes. It also means catch-up briefs never
  overlap and never leave a gap. The section is plain templated text, not
  passed to the AI, so it costs nothing and can't be reworded wrongly. When
  there's nothing new, the section is left out.

  The brief runs in GitHub Actions, which can't see the Azure app setting.
  `daily-blog.yml` therefore passes `THREAT_WATCH_ENABLED` from the
  repository variable, as `emerging-threats.yml` does. The section appears
  only when that variable is "true" and `threat_watch.public_pages` is on, so
  a permanent blog post never links to a page that returns 404.
- **Feed and sitemap access:** `feed.xml/route.ts` and `sitemap.ts` read
  with the anon client today, which RLS blocks from `threats`. Their threat
  part uses `supabaseAdmin`, through the same public loader.

### Admin Threats tab

- **A banner in the editor:** "Publishing makes this public at
  www.hebridescyber.co.uk/threats/<slug>. Write it for anyone to read."
- **Publish confirmation:** Publish currently fires on one click. Add a
  confirm step that names the public URL.
- **After publishing:** a "View public page" link.
- **Automatic drafts:** they still need the owner's edit and Publish, as now.

### Caching and cost

- An uncached view costs about four small reads: `threats`,
  `threat_versions`, `threat_cves` and the kill-switch row. A short
  in-process cache of about 5 minutes for the list and each page keeps reads down under a spike. The page
  shows "Updated <date>", so a few minutes' staleness after a re-publish is
  acceptable.
- No new workflow: the daily brief and the feed already run, and the sitemap
  and pages render on request.

## Owner-side notes (not build work)

- Customers on Basic get the threat board as a plan feature. Once advisories
  are public, the paid value is "am I affected?", the alerts and fix
  tracking. No public pricing copy mentions the board today, so nothing on
  the site needs changing. Update the §14 table in `THREAT-WATCH.md` and the
  private plan docs to match.
- The privacy notice needs nothing new: no personal data is shown.

## Left to the builder

- The component structure and styling, using the existing UI primitives
  and theme tokens. The pages follow the blog page's layout.
- How the in-process cache is built, and its exact time-to-live (2–10
  minutes).
- The exact EPSS wording bands, as long as they are plain English and match
  the numbers.
- Whether the public loader is a new function in `board.ts` or a sibling
  file, as long as it reuses `toCard` and never selects excluded columns.
- The e2e coverage: at least a signed-out view of a mocked published threat,
  a 404 for a draft, and the feature-flag 404.
