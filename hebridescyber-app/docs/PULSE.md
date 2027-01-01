# Pulse: the estate summary

**Status:** built. The first panel on the signed-in Overview, for every account
that monitors at least one site.

The rest of the Overview describes the newest scan of one site. Pulse describes
all of them. It's a shared part of the platform, not a product: one function
(`src/lib/pulse.ts`), one route (`GET /api/pulse`) and one panel
(`src/components/PulsePanel.tsx`), with one
table of its own: `pulse_days`, a row of counts an account a day.

## What each number means

| Number | Exactly what is counted | Read from |
|---|---|---|
| Sites monitored | Different hosts on the monitored list. `http://` and `https://` count once | `monitored_targets` |
| Not checked | Monitored hosts with no completed scan in the last 14 days | `scans` |
| Found, not monitored | Hostnames our scans have found that aren't on the monitored list. Found doesn't mean proved to be yours | `asset_inventory` |
| Open findings | Not resolved, and not accepted, dismissed or snoozed: the same "open" as the Findings page | `findingsView.ts` |
| Being exploited | Open findings on a flaw in CISA's Known Exploited Vulnerabilities list. It means attackers use the flaw somewhere, not that they have used it on you | the same |
| Overdue | Open findings past their fix deadline. Left out on plans with no deadlines | the same |
| Certificates | From the newest scan of each monitored host in the last 14 days, with the days left worked out now. Expired, 30 days or fewer, or not known | `scan_results` |
| Sites down | Uptime monitors read as a clear "down" in the last 6 hours. Older readings, "seems down" and paused ones count as not known | `uptime_monitors` |
| Tracked threats | Threat Watch exposures judged Exposed and still open or in progress. Possible, accepted, waiting for a check and failed checks are counted apart (`unsettled`), and shown on the PDF only | `threat_exposures` |
| Found, last 7 days | Findings first seen in the window. One fixed more than 7 days before it came back counts again. False positives and info findings are left out, by the same rules as `/api/estate/changes` | `finding_lifecycle` |
| Fixed, last 7 days | Findings a later scan looked for and no longer saw. Nobody can set this by hand | the same |
| Came back | Findings a scan stopped seeing and a later one saw again in the window, and still open. Each is counted once. One gone for more than 7 days is in "Found" as well. A scan can miss a finding once, so the panel says "looked fixed". From the activity log, so if an entry was never written it isn't counted. On the screen and the PDF, not in the API | `audit_logs` (`finding.reopened`) |
| Time to fix | The median days from first seen to fixed, over the last 90 days, with the number of fixes. Left out when nothing was fixed | the same |
| Assets known | Everything in the asset register that isn't retired, on the kinds the plan shows. "Not seen recently" is the register's own `unknown`. Kit you list yourself has no such state, so it's never counted as seen or unseen. Left out while the register is off | `assets` |
| Penetration tests | Engagements that are authorised or in their window. Shown only when there is one | `engagements` |

## Compared with a month ago

`src/lib/pulseHistory.ts` keeps today's counts once a day (`due-reminders.yml`).
The panel compares open findings now with the oldest count from the last 30 days,
once there is one at least 7 days old. Rules:

- One row an account a day. A later run that day fills in what an earlier one
  couldn't read, and never blanks what it could.
- A part that couldn't be read stays null, and a count that was a minimum is
  never compared.
- It says "fewer" or "more", not "better" or "worse": adding a site adds findings.
- It starts on the day it goes live. Earlier days can't be recreated.

## On one page

"One-page summary (PDF)" on the panel gives `GET /api/pulse/summary-pdf`
(`src/lib/pulseSummaryPdf.ts`), for a director who doesn't sign in. The same
figures as the panel, with what changed over 30 days instead of 7, the first three
things needing attention, and how many findings someone accepted, snoozed or dismissed. If the plan or
the deadline policy can't be read, "fix deadlines" is named as not read.
What couldn't be read is named at the top. The monthly digest email says where to
find it. Nothing is stored.

Dashboard → Integrations → Scheduled reports → "One-page summary for a board"
(paid plans) emails the same page each month to anyone listed, with or without an
account (`src/lib/pulseSummaryEmail.ts`). If the sites or findings can't be read,
nothing is sent and the next hourly run tries again. The PDF has no tags for a
screen reader, so the email carries the same page as text.

## In the API

`GET /api/v1/summary` (`src/lib/apiSummary.ts`) gives the same counts to an API
key with the `summary:read` scope. It is built field by field, so a new field
on the screen isn't sent until someone adds it there and to the contract.

## For a team

Someone on another account's team can switch the panel and the PDF to it
(`?account=<owner id>`, a signed-in session only, the same rule as Findings).
Anyone not on that team gets a 404. The PDF names the account, by its
company or the owner's email, on the page and in the file name. Uptime, penetration tests and devices are the
owner's alone, so they are left out, the panel says so, and it never says "nothing
urgent in what we checked". A line links only to pages that can open that account.

## One tag at a time

`?tag=<tag id>` counts only what carries that tag, and `?tag=none` what carries
none, so an agency can look at one client (`src/lib/pulseTags.ts`). It needs a
plan with the asset register, which is where tags are kept. The choices come
back as `tags`. A tag that isn't the account's own is a `404`.

- A site is matched by hostname. One that isn't on the register yet has no tag.
- One tag and `none` cover different things. Two tags can overlap.
- Penetration tests can't be split by tag, so they are left out, and so is the
  comparison with a month ago, which is of everything. The panel says it is
  showing a part and never "nothing urgent in what we checked".
- The pages it links to, and the PDF, are still of everything.

## The order of "needs attention"

Fixed, so the same facts always give the same list:

1. Findings on flaws being exploited now
2. Exposures to tracked threats
3. Expired certificates
4. Sites down
5. Findings past their deadline
6. Critical findings
7. Certificates expiring within 30 days
8. Monitored sites with no recent scan
9. High-severity findings

One finding can count in more than one line: a critical finding on an exploited
flaw is in lines 1 and 6.

## Rules

- **Not read is never zero.** A section that couldn't be read is `null`, is named
  in `couldNotCheck`, and the panel says so. The others still show.
- **Cut short is said.** If the findings list has fewer rows than the database
  counts, `findings.complete` is false and the panel calls the counts minimums.
- **No estate score.** An average lets ten quiet sites hide a bad one, and a new
  formula would need explaining and defending. Each site keeps its own score
  (`src/lib/scanners/riskScore.ts`).
- **Never "safe".** With nothing to list, it says "Nothing urgent in what we
  checked".
- **Read only.** It starts no scan and contacts no customer system.

## Known limits

- Older duplicate findings that were merged into one were closed as "resolved"
  when that happened, and look the same as a fix here. It happened once for each.
- "Seen" isn't "scanned". A hostname can be seen in DNS and never scanned; "not
  checked" above is the scan count.

## Not built

Charts of the daily counts. The Clients page counts what is urgent for each
client by the same rules (`src/lib/clientSignals.ts`).
