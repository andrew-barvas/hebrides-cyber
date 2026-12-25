# The work list

`/dashboard/work` is one list of everything an account has to fix: scan findings,
assets Exposed to a Threat Watch threat, and penetration-test findings. Fix First
on the Overview is the top five of the same list.

## What is in it

| Kind | Listed when | Person, status and ticket stored in |
|---|---|---|
| Scan | the finding is open | `finding_assignments`, `finding_work_status`, `ticket_links` |
| Threat | the asset is Exposed and it isn't settled | `threat_exposures`, `ticket_links` |
| Penetration test | we confirmed it and no retest has passed | `engagement_finding_work` (migration 118) |

Nothing is copied. Each change goes to the route of the product it came from, so
it shows on that product's own page too.

Penetration-test findings come from the report once it is published, and from the
confirmed live findings before that. Drafts, withdrawn findings and items left out
of the report never appear. Information-only findings are left out: there is
nothing to fix. If a scan and a tester found the same check on the same host it is
listed once, as the tester's.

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

## When something can't be read

The answer names it in `couldNotCheck` and `complete` is false. The page says so,
and never shows "Nothing to do" for a list with a part missing.

## Limits

- Only the account's owner can open it, because it shows penetration-test findings.
- Only penetration-test findings take a due date here. The other two use the
  account's fix deadlines.
- Someone given a penetration-test finding is emailed its title, host and date, but
  can't open the engagement. The owner has the detail.
- A ticket for a penetration-test finding isn't closed for you.
- At most 500 threats are read. Past that the list says it isn't complete.
- Asking for a retest is done on the engagement page, where permission is given.
