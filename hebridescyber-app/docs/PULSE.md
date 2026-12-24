# Pulse: the estate summary

**Status:** built. The first panel on the signed-in Overview, for every account
that monitors at least one site.

The rest of the Overview describes the newest scan of one site. Pulse describes
all of them. It's a shared part of the platform, not a product: one function
(`src/lib/pulse.ts`), one route (`GET /api/pulse`) and one panel
(`src/components/PulsePanel.tsx`), with no tables of its own.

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
| Sites down | Uptime monitors whose last status is a clear "down". "Seems down" isn't counted | `uptime_monitors` |
| Tracked threats | Threat Watch exposures judged Exposed and still open or in progress. "Possibly exposed" isn't counted | `threat_exposures` |
| Penetration tests | Engagements that are authorised or in their window. Shown only when there is one | `engagements` |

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

## Not built

Another account's Pulse for a team member, history, and a view across clients.
The response has no account parameter: it always answers for the caller.
