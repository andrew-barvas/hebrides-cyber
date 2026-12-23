# Public Threat Advisories Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every published Threat Watch threat gets a public page at
`/threats/<slug>` and a place on a public list at `/threats`, and appears in
the RSS feed, the sitemap and the next daily brief.

**Architecture:**
- A server-side loader, `publicAdvisories.ts`, reads published and retired
  threats through the service role. It reuses `board.ts`'s snapshot-to-card
  path and maps each card to a whitelisted public shape. It is gated by
  `THREAT_WATCH_ENABLED` and a new `threat_watch.public_pages` kill switch,
  and cached in process for 5 minutes.
- The pages are App Router server components.
- The feed, the sitemap and the daily brief read the same loader.
- No migration and no new workflow.

**Tech Stack:** Next.js 16 App Router (server components, `generateMetadata`),
Supabase service role (`supabaseAdmin`), Vitest + Testing Library,
Playwright.

**Spec:** `docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md`

## Global Constraints

- **Feature flag:** pages, feed items, sitemap entries and the brief section
  exist only when `THREAT_WATCH_ENABLED === "true"` and the
  `threat_watch.public_pages` switch is not off. An unreadable switch table
  counts as off (fail closed). When off, `/threats` and `/threats/<slug>`
  call `notFound()`.
- **What never leaves the server:**
  - the snapshot's `rules`, `safeChecks` and `changeNote`;
  - `threat_match_rules` and `threat_safe_checks`;
  - exposure data and `yourStatus`;
  - `threat_versions.change_note`;
  - `created_by` and `published_by`.
- **Statuses shown:** only `published` and `retired` threats appear, and only
  from the published snapshot (`current_version`), never draft rows.
- **Copy:** no exploit links, proof-of-concept code or "how to test" text.
  Every claim must match a built feature (OT-14). Don't mention Stornoway or
  the Isle of Lewis.
- **URLs:** generate them with
  `process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk"`
  (CLAUDE.md rule 27).
- **No new bills:**
  - no new paid service;
  - no AI call (the brief section is templated);
  - no Azure or Supabase tier change.
- **CSP:** any inline `<script>` (the JSON-LD) takes its nonce from
  `(await headers()).get("x-nonce")` (CLAUDE.md rule 28).
- **Project rules:**
  - CRLF line endings in every file;
  - the four-command gate (lint, `tsc --noEmit`, `test:unit:coverage`,
    `npm test`), checking exit codes;
  - coverage thresholds only go up.
- **Exact copy, from the spec:**
  - CTA heading: `Is your business affected?`
  - CTA (checkable): `Threat Watch checks your own verified <phrase> every day and alerts you if you're exposed.`
  - Buttons: `Start monitoring` → `/signup`, and `Free website health check` → `/check`
  - Under the free check: `A general check of encryption and settings. It does not test for this vulnerability.`
  - CTA (nothing checkable): `We can't check for this one automatically yet. Follow the fix steps above, and sign up to be alerted about threats we can check.`
  - Signed in: `See whether you're affected` → `/dashboard/threats/<slug>`
  - Retired banner: `No longer tracked since <date>. This advice may be out of date.`
  - Admin banner: `Publishing makes this public at www.hebridescyber.co.uk/threats/<slug>. Write it for anyone to read.`
  - Brief heading: `New from Hebrides Cyber`
  - Feed item title: `Advisory: <name>`
  - Page title: `<name>: what it is and how to fix it | Hebrides Cyber`

## Review Focus

1. **A threat re-published with a new version, or retired soon after
   publishing.** A re-publish must not announce it again: announcements are
   keyed on first publish (`threats.published_at`), not the version date. A
   retired threat is never announced. Pinned in Task 1
   (`listAdvisoriesFirstPublishedBetween` test) and Task 5.
2. **A snapshot with an empty `cves`, `guidance` or `sources`.** The page
   must render with those sections left out, not empty headings or a crash.
   Pinned in Task 2's page test.
3. **A summary with no full stop, or over 300 characters.** The meta
   description, list line and brief line must still be one sensible
   sentence of at most 200 characters. Pinned in Task 2 (`firstSentence`).
4. **Markdown or HTML in curator text** (`<`, `&`, `*`). Text renders as
   plain text, never as HTML, in the page, the feed (escaped) and the brief.
   Pinned in Task 2's page test and Task 4's feed test.
5. **A slug of a draft, or a nonsense slug with odd characters.** Either
   gives 404 without a database error. The loader rejects any slug that
   doesn't match `^[a-z0-9][a-z0-9-]{1,79}$` before querying. Pinned in
   Task 1.

---

### Task 1: Public advisory loader, kill switch and cache

**Files:**
- Modify: `src/lib/threatWatch/config.ts` (add the switch)
- Modify: `src/lib/threatWatch/board.ts` (export `cardsFor`; widen its row type)
- Create: `src/lib/threatWatch/publicAdvisories.ts`
- Test: `src/lib/threatWatch/publicAdvisories.test.ts`; extend `src/lib/threatWatch/config.test.ts` if it lists switches

**Interfaces:**
- Consumes: `cardsFor`, `toCard` and `ThreatCard` (`board.ts`);
  `readThreatSwitches` and `threatWatchEnabled` (`config.ts`).
- Produces:
  ```ts
  export const PUBLIC_PAGES_SWITCH = "threat_watch.public_pages";
  export type PublicAdvisory = Omit<ThreatCard, "yourStatus" | "blogPath"> & {
    status: "published" | "retired";
    retiredAt: string | null;
  };
  export function toPublicAdvisory(card: ThreatCard, status: "published" | "retired", retiredAt: string | null): PublicAdvisory;
  export async function publicAdvisoriesEnabled(supabase: SupabaseClient, env?: Record<string, string | undefined>): Promise<boolean>;
  export type AdvisoriesResult<T> = { ok: true; value: T } | { ok: false; error: string };
  export async function listPublicAdvisories(supabase: SupabaseClient): Promise<AdvisoriesResult<PublicAdvisory[]>>;
  export async function loadPublicAdvisory(supabase: SupabaseClient, slug: string): Promise<AdvisoriesResult<PublicAdvisory | null>>;
  export type AdvisoryLink = { slug: string; name: string; summary: string; firstPublishedAt: string };
  export async function listAdvisoriesFirstPublishedBetween(supabase: SupabaseClient, fromIso: string, toIso: string): Promise<AdvisoriesResult<AdvisoryLink[]>>;
  export function clearAdvisoryCache(): void; // tests only
  ```

- [ ] **Step 1: Write the failing tests** in `publicAdvisories.test.ts`,
  using `fakeSupabase` from `../kitWatch/testFixtures`, as `board.test.ts`
  does. The tests:
  - `toPublicAdvisory never carries detection logic, owner status or authors`:
    build a card through `toCard` from a snapshot that has `rules`,
    `safeChecks` and `changeNote`, and a card with `yourStatus` set. Expect
    `JSON.stringify(toPublicAdvisory(card, "published", null))` to contain
    none of `"rules"`, `"safeChecks"`, `"changeNote"`, `"yourStatus"`,
    `"created_by"`, `"published_by"` or `"blogPath"`, while
    `checks` equals `["web_host"]`.
  - `publicAdvisoriesEnabled is false unless the env flag is "true" and the switch is on`:
    - env `{}` → false;
    - env `{ THREAT_WATCH_ENABLED: "true" }` with no switch rows → true;
    - with `{ tool_name: "threat_watch.public_pages", disabled: true }` → false;
    - when the switch read errors → false.
  - `listPublicAdvisories asks only for published and retired threats`:
    assert the `threats` query calls `.in("status", ["published", "retired"])`.
    Published threats come first, by `versionPublishedAt` descending, then
    retired ones, by `retiredAt` descending. A retired threat carries
    `retiredAt`.
  - `loadPublicAdvisory returns null for a malformed slug without querying`:
    for `"../x"` and `"A"`, the result is `{ ok: true, value: null }` and
    `from` was never called.
  - `loadPublicAdvisory returns null for a draft`: the fake returns no row
    for a status filter that excludes drafts, so the result is null.
  - `listAdvisoriesFirstPublishedBetween keys on first publish, not version date`:
    - a threat whose `published_at` is in the window and whose current
      version is newer is included once;
    - a threat first published before the window but re-published inside it
      is excluded;
    - a retired threat is excluded, even if first published in the window:
      the spec keeps retired threats out of the feed, and a brief shouldn't
      announce one either;
    - `summary` is the snapshot summary.
  - `results are cached for five minutes`: use `vi.useFakeTimers()`. Two
    calls within 4 minutes make one query; a call after 6 minutes makes a
    second query. An `ok: false` result is not cached.

- [ ] **Step 2: Run** `npx vitest run src/lib/threatWatch/publicAdvisories.test.ts`.
  Expected: FAIL (the module is not found).

- [ ] **Step 3: Implement.**
  - **In `config.ts`:** add `"threat_watch.public_pages"` to
    `THREAT_SWITCHES`, with the label `Public advisory pages` and the help
    text `Off: /threats and every advisory page return 404, and advisories leave the RSS feed, sitemap and daily brief.`
  - **In `board.ts`:** export `cardsFor`, and change `PublishedRow` to allow
    the extra `status` and `retired_at` fields (`cardsFor` passes them
    through untouched).
  - **In `publicAdvisories.ts`:**
    - select `id, slug, published_at, current_version, status, retired_at`;
    - pass `ownerId` `null` to `cardsFor`, so `yourStatus` is never loaded;
    - `toPublicAdvisory` copies fields by name, never with a spread of the
      card;
    - the cache is a module-level `Map<string, { at: number; value }>` with a
      `CACHE_TTL_MS = 5 * 60_000` constant, keyed `list`, `slug:<slug>` and
      `between:<from>:<to>`.

- [ ] **Step 4: Run** the test file again, plus `npx vitest run src/lib/threatWatch`.
  Expected: PASS, and `board.test.ts` stays green.

- [ ] **Step 5: Commit** with `feat(threat-watch): public advisory loader, kill switch and cache`.

### Task 2: The advisory page `/threats/[slug]`

**Files:**
- Create: `src/lib/threatWatch/advisoryText.ts`, plus `advisoryText.test.ts`
- Create: `src/components/threatWatch/AdvisoryCta.tsx` (client component), plus `AdvisoryCta.test.tsx`
- Create: `src/app/threats/[slug]/page.tsx`, plus `page.test.tsx`

**Interfaces:**
- Consumes: `publicAdvisoriesEnabled`, `loadPublicAdvisory` and
  `PublicAdvisory` (Task 1); `supabaseAdmin`.
- Produces:
  ```ts
  // advisoryText.ts
  export function firstSentence(text: string, max = 200): string;
  export function epssWording(epss: number | null, percentile: number | null): string | null;
  export function checksPhrase(checks: AssetKind[]): string | null;
  export function advisoryUrl(slug: string): string; // absolute www URL
  // AdvisoryCta.tsx
  export default function AdvisoryCta(props: { slug: string; checks: AssetKind[]; retired: boolean }): JSX.Element | null;
  ```

- [ ] **Step 1: Write the failing tests.**
  - **`advisoryText.test.ts`:**
    - `firstSentence("A. B.")` → `"A."`.
    - A 300-character summary with no full stop is cut at a word boundary to
      ≤ 200 characters and ends with `…`.
    - Whitespace and newlines collapse to single spaces.
    - `epssWording`:
      - percentile 0.97 → `"Exploitation in the next 30 days: high (top 3% of CVEs)"`;
      - 0.85 → `"… elevated (top 15% of CVEs)"`;
      - 0.4 → `"… low"`;
      - null → null.
      - Bands: ≥ 0.95 high, ≥ 0.80 elevated, otherwise low (no "top %"
        shown); top % = `Math.max(1, Math.round((1 - p) * 100))`.
    - `checksPhrase`:
      - `["web_host","service"]` → `"websites and internet-facing services"`;
      - `["device"]` → `"devices"`;
      - `["web_host","device"]` → `"websites and devices"`;
      - `["kit_item"]` → `"declared office kit"`;
      - `[]` → null;
      - join with `", "` and a final `" and "`, and drop the duplicate
        phrase when both `web_host` and `service` are present.
  - **`AdvisoryCta.test.tsx`:** mock `@/lib/supabaseClient`'s
    `supabase.auth.getSession`.
    - Signed out, with checks: shows the exact checkable copy with the
      phrase, both buttons with their hrefs, and the disclaimer line.
    - Signed out, `checks: []`: shows the exact "can't check" copy and the
      `/signup` button, but no free-check button.
    - Signed in, published: shows only the `See whether you're affected`
      link to `/dashboard/threats/<slug>`.
    - Signed in, retired: renders nothing.
  - **`page.test.tsx`:** mock `@/lib/threatWatch/publicAdvisories`.
    - It renders, in order, the headings `What's happening`, `Who's affected`,
      `How to fix it`, `If you can't patch yet` (only when `mitigationText` is
      set), `After patching`, `Likelihood` and `Sources`.
    - Sections with empty data are left out.
    - The KEV line `Known exploited (CISA, <date>)` and `Used in ransomware`
      show when set.
    - A retired advisory shows the exact retired banner.
    - Curator text `<b>x</b> & *y*` appears as literal text: no `<b>`
      element, and the text content contains `<b>x</b>`.
    - It calls `notFound` when the advisory is disabled or null. Mock
      `next/navigation`'s `notFound` to throw, and assert it threw.
    - When the loader returns `ok: false`, the page throws an `Error`, not
      `notFound`.
    - `generateMetadata`:
      - the title is the exact page title;
      - the description is `firstSentence(summary)`;
      - `alternates.canonical` is `https://www.hebridescyber.co.uk/threats/<slug>`.
    - The JSON-LD script has `type="application/ld+json"`, the nonce from the
      mocked `headers()`, and `datePublished` and `dateModified`.
    - `Updated <date>` appears only when `versionPublishedAt` is later than
      `publishedAt`.

- [ ] **Step 2: Run** `npx vitest run src/lib/threatWatch/advisoryText.test.ts src/components/threatWatch/AdvisoryCta.test.tsx src/app/threats`.
  Expected: FAIL (the modules are not found).

- [ ] **Step 3: Implement.**
  - **The page:** `export const dynamic = "force-dynamic"`.
    - Build it from the existing UI primitives in `src/components/ui/`, with
      theme tokens only (no `text-white`), following `src/app/blog/[slug]/page.tsx`'s
      layout.
    - Dates are formatted `d MMM yyyy`, in UTC, en-GB.
    - CVE ids link to `https://nvd.nist.gov/vuln/detail/<CVE>`.
    - Guidance links and sources render as `rel="noopener noreferrer nofollow"`.
    - Public-exploit status shows as `Public exploit code seen: yes|no`, with
      no link, and is hidden while `"unknown"`.
  - **`AdvisoryCta`:** server-render the signed-out version by default, and
    swap it once `getSession()` resolves with a session.

- [ ] **Step 4: Run** the same command. Expected: PASS.

- [ ] **Step 5: Commit** with `feat(threat-watch): public advisory page`.

### Task 3: The list page `/threats`, navigation and sitemap

**Files:**
- Create: `src/app/threats/page.tsx`, plus `page.test.tsx`
- Modify: `src/components/Header.tsx`, `src/components/Footer.tsx`, and their tests if they list links
- Modify: `src/app/sitemap.ts`; Test: `src/app/sitemap.test.ts` (create if absent)

**Interfaces:**
- Consumes: `listPublicAdvisories` and `publicAdvisoriesEnabled` (Task 1);
  `firstSentence` and `advisoryUrl` (Task 2).

- [ ] **Step 1: Write the failing tests.**
  - **The list page:**
    - Published rows come first, then a `No longer tracked` heading with the
      retired rows.
    - Each row links to `/threats/<slug>` and shows a severity badge and
      `firstSentence(summary)`.
    - A KEV marker shows when any CVE has `kevDateAdded`.
    - There is a link to `/feed.xml`.
    - It calls `notFound()` when disabled, and throws when the loader
      returns `ok: false`.
    - Metadata: the title is `Threat advisories | Hebrides Cyber`, and the
      canonical URL is `…/threats`.
  - **Header and footer:** each has a `Threats` link to `/threats` next to
    `Blog`.
  - **The sitemap:**
    - When enabled, it contains `…/threats` plus one URL per published and
      retired advisory, with `lastModified` equal to `versionPublishedAt`.
    - When disabled, or when the loader fails, it contains neither, and the
      static and blog entries are unchanged.
    - The advisory part uses `supabaseAdmin`; blog posts keep the anon
      client.

- [ ] **Step 2: Run** `npx vitest run src/app/threats src/app/sitemap.test.ts src/components/Header.test.tsx src/components/Footer.test.tsx`.
  Expected: FAIL.

- [ ] **Step 3: Implement.** Use `force-dynamic` on the page. The list
  page's intro line is
  `Plain-English advisories on the vulnerabilities that matter to UK businesses, with what to do about each.`
  Add `/threats` to the sitemap only through the advisory branch, not to
  `STATIC_PAGES`.

- [ ] **Step 4: Run** the same command. Expected: PASS.

- [ ] **Step 5: Commit** with `feat(threat-watch): public advisory list, nav links and sitemap`.

### Task 4: Advisories in the RSS feed

**Files:**
- Modify: `src/app/feed.xml/route.ts`; Test: `src/app/feed.xml/route.test.ts`

**Interfaces:**
- Consumes: `listAdvisoriesFirstPublishedBetween` and
  `publicAdvisoriesEnabled` (Task 1); `advisoryUrl` (Task 2).
- Produces:
  ```ts
  export type FeedAdvisory = { slug: string; name: string; summary: string; firstPublishedAt: string };
  export function buildFeedXml(posts: FeedPost[], now: Date, advisories?: FeedAdvisory[]): string;
  ```

- [ ] **Step 1: Write the failing tests.**
  - An advisory becomes an `<item>` with the title `Advisory: <name>`, a
    `/threats/<slug>` link and guid, a description from `firstSentence`, and
    a `pubDate` set to first publish.
  - Items from posts and advisories merge newest first, capped at
    `MAX_ITEMS`.
  - A name with `<&>` is escaped.
  - Existing post-only calls produce byte-identical XML when there are no
    advisories.
  - `GET` asks for advisories first published in the 30 days up to now,
    and only when enabled. When disabled or failed, the feed lists posts
    only.

- [ ] **Step 2: Run** `npx vitest run src/app/feed.xml`. Expected: FAIL.

- [ ] **Step 3: Implement.** The advisory part reads through
  `supabaseAdmin`.

- [ ] **Step 4: Run** the same command. Expected: PASS.

- [ ] **Step 5: Commit** with `feat(threat-watch): advisories in the RSS feed`.

### Task 5: The "New from Hebrides Cyber" section in the daily brief

**Files:**
- Modify: `src/lib/newsletter.ts`; Test: `src/lib/newsletter.test.ts`, or the existing newsletter test file that covers pure helpers
- Modify: `src/scripts/generate-daily-blog.ts`; Test: its test if one exists, otherwise a unit test of the new window helper
- Modify: `.github/workflows/daily-blog.yml`

**Interfaces:**
- Consumes: `listAdvisoriesFirstPublishedBetween`,
  `publicAdvisoriesEnabled` and `AdvisoryLink` (Task 1); `firstSentence`
  and `advisoryUrl` (Task 2).
- Produces:
  ```ts
  // newsletter.ts
  export function newAdvisoriesSection(items: AdvisoryLink[]): string; // "" when empty
  export function previousUtcDay(date: string): { fromIso: string; toIso: string }; // D-1 00:00Z .. D 00:00Z
  // generateDailyBlogPost options gain: newAdvisories?: AdvisoryLink[]
  ```

- [ ] **Step 1: Write the failing tests.**
  - `newAdvisoriesSection([])` returns `""`.
  - With two items, it returns markdown that starts with
    `## New from Hebrides Cyber`, then one bullet per item:
    `- [<name>](<advisoryUrl>): <firstSentence(summary)>`. Square brackets in
    a name are escaped (`\[`, `\]`).
  - `previousUtcDay("2026-12-19")` returns
    `{ fromIso: "2026-12-18T00:00:00.000Z", toIso: "2026-12-19T00:00:00.000Z" }`.
  - `generateDailyBlogPost` with `newAdvisories` appends the section after
    the drafted body, also on a catch-up brief, after the catch-up note and
    the body. Without `newAdvisories`, the body is unchanged: the existing
    end-to-end test in `newsletter.sources.test.ts` stays green untouched.
  - **The script:** it loads advisories for `previousUtcDay(date)` only when
    `publicAdvisoriesEnabled` is true. If the enable check or the loader
    fails, the brief still publishes without the section, and a warning is
    logged with no slugs or customer data.

- [ ] **Step 2: Run** `npx vitest run src/lib/newsletter src/scripts`. Expected: FAIL.

- [ ] **Step 3: Implement.** In `daily-blog.yml`, add
  `THREAT_WATCH_ENABLED: ${{ vars.THREAT_WATCH_ENABLED }}` to the "Generate
  and publish" step's `env`. The section is never passed to `draftBody` or
  the AI.

- [ ] **Step 4: Run** the same command. Expected: PASS.

- [ ] **Step 5: Commit** with `feat(threat-watch): new advisories in the daily brief`.

### Task 6: The admin Threats tab: public warning, confirm, link

**Files:**
- Modify: `src/app/admin/_tabs/ThreatsTab.tsx`; Test: `src/app/admin/_tabs/ThreatsTab.test.tsx`

**Interfaces:**
- Consumes: `advisoryUrl` (Task 2).

- [ ] **Step 1: Write the failing tests.**
  - The editor shows the exact admin banner, with the selected slug.
  - Clicking `Publish saved draft` calls `window.confirm`, with a message
    containing `advisoryUrl(slug)`. If confirm returns false, no publish
    request is sent.
  - A published threat shows a `View public page` link to `/threats/<slug>`
    with `target="_blank"`.
  - A draft never shows it.

- [ ] **Step 2: Run** `npx vitest run src/app/admin/_tabs/ThreatsTab.test.tsx`. Expected: FAIL.

- [ ] **Step 3: Implement.** Use `confirm()`, as `BlogTab.tsx` does.

- [ ] **Step 4: Run** the same command. Expected: PASS.

- [ ] **Step 5: Commit** with `feat(threat-watch): admin warns that publishing is public`.

### Task 7: E2E, docs and the full gate

**Files:**
- Create: `tests/e2e/threat-advisories.spec.ts`
- Modify: `docs/THREAT-WATCH.md`:
  - a new subsection "3.9 Public advisory pages";
  - a §14 note that the board's content is public and the paid value is
    "am I affected?", alerts and fix tracking;
  - the switch list in §10.4.
- Modify: `docs/FUNCTIONALITY-MATRIX.md` and `docs/ARCHITECTURE-NOTES.md`,
  where they list public pages, the feed and the sitemap: one line each.

- [ ] **Step 1: Write the e2e tests.** In e2e the service role points at the
  fake `example-project`, so the switch read fails and the pages fail closed.
  The tests:
  - `/threats` and `/threats/nemesiis` answer 404 and show no advisory text;
  - the header shows a `Threats` link;
  - `/feed.xml` still returns valid RSS with no `/threats/` link.

  A rendered advisory is covered by Task 2's page test, not e2e: server
  components can't be mocked from the browser.

- [ ] **Step 2: Run** `npx playwright test tests/e2e/threat-advisories.spec.ts`.
  Expected: PASS. These tests check fail-closed behaviour that already
  exists after Tasks 1–3, so they pass at once. They are regression guards,
  not a red step.

- [ ] **Step 3: Update the docs** as listed.

- [ ] **Step 4: Run the gate** from `hebridescyber-app/`: `npm run lint`,
  `npx tsc --noEmit`, `npm run test:unit:coverage` and `npm test`.
  Expected:
  - lint: 0 errors, exit 0;
  - tsc: no output;
  - unit: exit 0, no `Errors` line;
  - e2e: exit 0.

  Raise any coverage threshold the run now exceeds. Never lower one.

- [ ] **Step 5: Commit** with `test(threat-watch): advisory e2e guards; docs`.

## Plan rulings

- **E2E:** the spec asked for an e2e of a mocked published threat. That
  can't be done for a server-rendered page whose data comes from the service
  role, so the rendered page is covered by Task 2's component test, and e2e
  covers the fail-closed path.
- **Errors:** a loader error throws (Next's error page, captured by
  Sentry), rather than returning 404. A database blip then never tells
  search engines a page is gone.
