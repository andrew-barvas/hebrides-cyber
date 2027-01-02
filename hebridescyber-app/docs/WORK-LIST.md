# The work list

`/dashboard/work` is one list of everything an account has to fix: scan findings,
assets Exposed to a Threat Watch threat, penetration-test findings, software parts
with known flaws, and lookalike domains. Fix First
on the Overview is the top five of the same list.

## What is in it

| Kind | Listed when | Person, status and ticket stored in |
|---|---|---|
| Scan | the finding is open | `finding_assignments`, `finding_work_status`, `ticket_links` |
| Threat | the asset is Exposed and it isn't settled | `threat_exposures`, `ticket_links` |
| Penetration test | we confirmed it and no retest has passed, or a scan has seen it again since | `engagement_finding_work` (migration 118) |
| Software part | a software parts list has it, with a known flaw nobody has set aside | `other_work` (migration 209) |
| Lookalike domain | someone has registered it, and it is new or reported | person, date and ticket in `other_work`; its status stays in `lookalike_domains` |

Nothing is copied. Each change goes to the route of the product it came from, so
it shows on that product's own page too.

Penetration-test findings come from the report once it is published, and from the
confirmed live findings before that. Drafts, withdrawn findings and items left out
of the report never appear. Information-only findings are left out: there is
nothing to fix. If a scan and a tester found the same check on the same host it is
listed once, as the tester's.

A software part is one entry however many flaws it has, ranked by the worst. Having
the version doesn't prove the flaw can be used, and the entry never says so. "Fixed"
waits for the next parts list: the part leaves when that list no longer has it, and
goes back to "In progress" if it does. Plans without software lists don't see them.

A lookalike domain's status is changed on the Assets page. One marked as taken down
leaves the list, and comes back if a newer certificate appears.

## One set of words

`src/lib/fixState.ts` turns each product's own statuses into shared ones.

| Shared state | Scan | Threat | Penetration test |
|---|---|---|---|
| Open, or Assigned | open, snoozed | open, risk requested | open |
| In progress | in progress, mitigated | in progress | in progress |
| Fixed, not checked yet | awaiting validation | patched, unverified | the person said fixed |
| Confirmed fixed | resolved by a scan | verified by fresh evidence | a retest passed |
| No longer seen | | no longer seen | |
| Risk accepted | accepted risk | risk accepted | |
| Not affected | false positive, not applicable | not affected | |

"Confirmed fixed" always means we checked. Nobody can set it by hand. A claimed fix
goes back to "In progress" if a later scan or retest still finds the problem.

A test finding marked as fixed waits for a retest, and its row links to the form. The form
starts with those findings ticked, and the customer can change that and still has to give
permission. A finding that a retest showed fixed can be chosen again only while a later scan
sees it. Nothing is asked for, and no retest is used, until they send the form.

## After a retest

A fixed weakness can come back with a new release. The scanner already looks for
the same check on the same system, so `src/lib/testFindingWatch.ts` reads what it
recorded after the retest. No extra traffic is sent and no scan is started.

- **Seen again:** a scan first saw it after the retest. The finding returns to this list as open, the report on the
  engagement page says when, and the customer gets one email (`testFindingReturns.ts`,
  daily, migration 144). The published report itself doesn't change.
- **Never stopped being reported, or gone for under a week:** it stays the scan's own
  finding. A scanner that reads a version number can't see every patch, so its
  report says nothing about the fix.
- **Marked as a false positive, accepted or snoozed** in the scan findings: it isn't put back.
- **Not seen:** the report on the engagement page gives the date of the last scan that
  could have seen it and didn't (`watchFixed`, `/api/engagements/<id>/watch`). A scan
  that didn't run that check, or whose check failed, doesn't count.
- **Nobody looked:** it says we can't be sure any scan since the retest has. When there are too many
  scans to open, or their results have been deleted, it says nothing.

A finding a person wrote by hand, or brought in from another tool, has no scan check of its
own, and the page says so. If a regular scan finds the same weakness, an admin can choose
that check under "Watch for it coming back" (`engagement_findings.watch_check_id`, migration
217). Only checks a scan has reported on that system can be chosen. From then on it is
watched, and the customer told, in the same way. It starts no scan. If it comes back, the
scan's own finding is on the list too, because it is a different check.

## When something can't be read

The answer names it in `couldNotCheck` and `complete` is false. The page says so,
and never shows "Nothing to do" for a list with a part missing.

## Limits

- Only the account's owner can open the list, because it shows penetration-test
  findings. A colleague sees only the ones the owner lets them see (below).
- Scan findings and threats take their due date from the account's fix deadlines.
  The other kinds have one of their own.
- Someone given a penetration-test finding is emailed its title, host and date. They
  can't open the engagement.
- A ticket for a penetration-test finding is closed for you only when tickets are
  turned on for that test (below), a retest confirmed the fix and the account has
  automatic closing on.
- A ticket for a software part or a lookalike domain is never closed for you.
- At most 500 threats are read. Past that the list says it isn't complete.
- Asking for a retest is done on the engagement page, where permission is given.

## Letting a colleague see how to fix it

The owner gives a penetration-test finding to a colleague, then ticks "Let them see
what this means and how to fix it". It is off until they do, for each finding
(`details_shared_with`, migration 220). The colleague then sees it at the top of
their own work list (`GivenToMe.tsx`, `/api/work/given`, `givenFindings.ts`): what it
is, what it means, how to fix it and its date. They don't see our evidence, the
screenshots, the report or the rest of the test.

It ends at once when the owner unticks it, gives the finding to somebody else, or
takes them off the team, and while a team that asks for two-step sign-in turns them
away. An admin or developer on the team can also say how far they are. The other
roles are read-only. "Fixed" is their word: only a retest confirms it.

## Tickets that follow a test finding

The owner can turn this on for each test, on its page (`TestTickets.tsx`,
`/api/engagements/<id>/tickets`, migration 207). It is off until they do. The rules
are in `src/lib/engagementTickets.ts`:

- Each confirmed finding gets one ticket, unless it is for information only, already
  confirmed fixed or an accepted risk. Turning it on says how many that makes first.
- The ticket has the problem, the system, why it matters and how to fix it. It never
  has our evidence or a retester's note.
- When somebody closes the ticket, the finding is shown as ready for retest and the
  owner gets one email. It is never counted as fixed, and no retest starts: asking for
  one is still signed on the engagement page.
- A retest's result is added to the ticket.
- If the tracker says no or can't be reached, the finding is confirmed all the same and
  the ticket waits. After three refusals in a row we leave that tracker alone until the
  next check.
- If the tracker never answered, it may have made the ticket, so we don't try again by
  ourselves. The page asks the owner to look first (`maybeMade` in `ticketIntegrations.ts`).
- Only tickets in the tracker that is connected now are followed. The address is
  checked, because issue 12 of another repository is somebody else's.
- A finding withdrawn after its ticket was made isn't taken off the tracker.

Confirming a finding and recording a retest try straight away. The rest is done by
`follow-test-tickets.ts`, a step of the hourly `device-inventory-match.yml`, which
GitHub often starts late.

## Acting from a Lookout report

Each item of a sent Lookout report shows where it stands today, with the same
controls: who is fixing it, a ticket, comments and accepting the risk
(`ReportItemWork.tsx`, `GET /api/lookout/reports/<id>/work`, `lookoutItemWork.ts`).

- The report is the copy kept when it was sent. Its text, PDF and history never
  change. Today's state is read beside it and is left out when printed.
- Nothing new is stored. An item is matched to its finding by host and check, or to
  its exposure by id, and each change goes to that product's own route.
- An item we hold no record of, or that the newest scan reports under another
  check's name, says so. It is never shown as fixed.
- If today's state can't be read the report still opens, with a note.
- Accepting the risk of a threat needs a second person, so that happens on the
  threat's own page.
