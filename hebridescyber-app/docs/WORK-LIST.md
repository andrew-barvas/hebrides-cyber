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
| Software part | a software parts list has it, with a known flaw nobody has set aside | `other_work` (migration 202) |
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
- **Not seen:** nothing is said, because no scan may have looked. That includes
  findings a person wrote by hand, which have no check behind them.

## When something can't be read

The answer names it in `couldNotCheck` and `complete` is false. The page says so,
and never shows "Nothing to do" for a list with a part missing.

## Limits

- Only the account's owner can open it, because it shows penetration-test findings.
- Scan findings and threats take their due date from the account's fix deadlines.
  The other kinds have one of their own.
- Someone given a penetration-test finding is emailed its title, host and date, but
  can't open the engagement. The owner has the detail.
- A ticket for a penetration-test finding, a software part or a lookalike domain
  isn't closed for you.
- At most 500 threats are read. Past that the list says it isn't complete.
- Asking for a retest is done on the engagement page, where permission is given.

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
