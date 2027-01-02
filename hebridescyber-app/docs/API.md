# Hebrides Cyber REST API (v1)

Trigger scans and read results from CI, scripts, and integrations.

The same contract is published for tools as OpenAPI 3.1 at
[`/openapi.json`](https://www.hebridescyber.co.uk/openapi.json): import it to
generate a client or a request collection. It is built from the code
(`src/lib/apiContract/`), and tests fail when a route, method, scope, status or
response field and the file disagree, so a new `/api/v1` route or field needs
an entry there as well as here. The same contract is laid out for people at
[`/docs/api`](https://www.hebridescyber.co.uk/docs/api).

**Changes.** Routes, optional parameters, fields and new values may be added to
v1 at any time. Before one is removed or changes meaning we give at least 6
months' notice (`NOTICE_MONTHS`), unless leaving it would put customers at risk:
set `retiring` on the operation, which marks it `deprecated` in the file and
shows the date on the page. A test holds the dates to the promise.

## Authentication

Every request needs an API key:

```
Authorization: Bearer hc_live_xxxxxxxxxxxxxxxxxxxxxxxx
```

Create one in the dashboard. The key is shown **once** — it's stored only as a
SHA-256 hash and cannot be recovered, so save it to your secret store
immediately. Lost keys are revoked and replaced, not recovered.

Keys can't create or revoke other keys. That's deliberate: a leaked CI secret
should not be able to mint permanent replacements that survive revoking the
original. Key management requires a logged-in session.

### End dates

A key can stop working by itself after 30, 90, 180 or 365 days, chosen when it
is made or later: **Dashboard → Integrations → API keys → End date**. A key
with no end date works until it is revoked, which includes every key made
before end dates existed.

We email the account owner 14 days before a key ends and again when it has.
From then on it gets the same `401` as an invalid key. A key that has ended
can't be turned back on, so to replace one without a gap, make the new key
first, move your tools to it, then revoke the old one.

### IP allowlists

Each key can be restricted to a list of addresses and CIDR ranges, IPv4 or
IPv6, up to 20 entries: **Dashboard → Integrations → API keys → IP
allowlist**. An empty list, the default, means any address.

From an address that isn't on the list, the key gets the same `401` as an
invalid key. That's deliberate: someone holding a leaked key learns nothing
about whether it's real. The dashboard shows the address and date of the
most recent refused request on each key instead, so you can tell when your
CI has moved to a new egress address.

The address checked is the one our edge sees, which is what the "Add my
current IP" button fills in (`GET /api/client-ip` returns it as
`{ "ip": "…" }` if you want to check from a runner). The API is only reachable
over IPv4 today, so an IPv6 entry is accepted but won't match anything yet.
GitHub-hosted runners don't have stable IPs, so an allowlisted key suits
self-hosted runners or a fixed-egress proxy. The allowlist applies only to
API keys; signing in to the dashboard is never IP-restricted.

### Scopes

Each key carries scopes, chosen when you create it and changeable later under
**Dashboard → Integrations → API keys → Scopes**:

| Scope | Allows |
|---|---|
| `scans:read` | `GET /api/v1/scans`, `GET /api/v1/scans/{id}` and its sub-resources, `GET /api/v1/targets/{host}/trend`, `POST /api/v1/dependency-diff` |
| `scans:write` | `POST /api/v1/scans` |
| `findings:read` | `GET /api/v1/findings` |
| `threats:read` | `GET /api/v1/threats` and its sub-resources (Agency and Lookout Assured), `GET /api/v1/software-lists` (Pro and up) |
| `threats:write` | `PATCH /api/v1/threats/{slug}/exposures/{id}` (opt-in, never a default) |
| `software:write` | `POST /api/v1/software-lists` (Pro and up; opt-in, never a default) |
| `summary:read` | `GET /api/v1/summary` (opt-in, never a default) |
| `sites:read` | `GET /api/v1/sites` (opt-in, never a default) |
| `sites:write` | `POST /api/v1/sites` (opt-in, never a default) |
| `devices:read` | `GET /api/v1/devices` (Pro and up; opt-in, never a default) |
| `activity:read` | `GET /api/v1/activity` (every plan; opt-in, never a default) |
| `assistant:read` | `POST /api/mcp`, with the read scopes above for each tool (opt-in, never a default) |

A new key gets `scans:read`, `scans:write`, `findings:read` and `threats:read`
unless you choose otherwise; keys made before scopes existed were given the
same four. Routes outside `/api/v1` that accept a key need all three of
`scans:read`, `scans:write` and `findings:read`.

For a build system, the same screen has choices that tick only what it needs
(`BUILD_KEYS` in `src/lib/apiScopes.ts`): scan a site, check dependencies or
send a parts list. A key whose name looks like a build's and that can do more
is pointed out there; nothing is changed for the customer.

A real key without the scope an `/api/v1` route needs gets `403
{ "code": "insufficient_scope" }`, and the error names the scope to add. A
`401` always means the key itself: missing, wrong, revoked, or used from an
address that isn't on its allowlist. Until December 2026 the scan, finding and
dependency routes answered `401` for a missing scope too. Changing a key's
scopes is audited as `api_key.scopes_changed`.

## AI assistants

`POST /api/mcp` lets a customer's own AI assistant read their account over the
[Model Context Protocol](https://modelcontextprotocol.io). It is read-only: no
tool starts a scan or a recheck, or changes anything. It is off until someone
adds `assistant:read` to a key.

It needs a real API key with that scope (never a signed-in session) in the
`Authorization` header. Each tool also needs the scope and plan of the REST
route with the same data, and `tools/list` shows only the tools the key can use:

| Tool | Also needs | Answers |
|---|---|---|
| `account_summary` | `summary:read` | Counts for the whole account |
| `what_to_fix_first` | `findings:read` | The top of `GET /api/v1/findings?sort=priority`, with the reason for each place |
| `list_findings` | `findings:read` | Open findings by severity, filtered and paged |
| `explain_finding` | `findings:read`, `scans:read` | One finding: what it is, why it matters, how to fix it |
| `latest_scan` | `scans:read` | A site's latest finished scan, leaving out rechecks |
| `list_sites` | `sites:read` | Monitored sites |
| `threat_exposures` | `threats:read` | Exposures to tracked threats (the Threat Watch API's plans) |
| `list_devices` | `devices:read` | Devices and patch status (the device agent's plans) |

Setup, for a client that takes an address and a header (the names vary):

```json
{
  "mcpServers": {
    "hebrides-cyber": {
      "type": "http",
      "url": "https://www.hebridescyber.co.uk/api/mcp",
      "headers": { "Authorization": "Bearer YOUR_API_KEY" }
    }
  }
}
```

A client that can only sign in with OAuth can't connect: we have no OAuth
server.

**Protocol.** Streamable HTTP with one JSON answer to each POST: no stream, no
session, and `405` to `GET` and `DELETE`. Versions `2026-07-28` (no handshake;
the version and method are in headers that must match the body), `2025-11-25`
and `2025-06-18` (`initialize`). Batches are refused, a message may be 64 KB, an
`Origin` other than our own gets `403`, and an account may make 300 calls an
hour. Use shows as the key's last-used time and in the month's count of calls;
no row is kept for each call.

**What an answer promises.** A failed read is an error (`isError`), never an
empty list. `important` says what was left out, how old the scans are, and that
no findings is not proof of being secure. Raw evidence, notes, people's email
addresses, tokens, webhooks and stored logins are never sent.

**Text from scanned sites.** A finding's title and detail, an asset's name and a
device's name can hold text written by whoever controls that site or device,
who could try to give the assistant instructions (prompt injection). We send
that text only in fields named `quoted_from_scan` and `quoted_from_device`, with
hidden and direction-changing characters removed, its length limited and
anything that looks like a secret or an email address hidden, and tell the
assistant it is information and not instructions. **That lowers the risk and
does not remove it.** We can't recognise every hostile sentence, and whether the
assistant obeys one depends on the assistant. The harm is limited here, because
nothing at this address can change anything, but an assistant that can also send
messages, run commands or browse could be led to misuse those, or to pass on
what it read. Advise customers to use a key with only the read scopes they need,
and to keep a person approving what the assistant does elsewhere.

**Adding a tool.** `src/lib/assistant/tools.ts`. Use the REST route's loader and
scope, and put scanned text in a `quoted_` field through `quoted()`.
`registrySafety.test.ts` fails if a tool isn't marked read-only, or if anything
the endpoint imports can queue or start a scan; the database client it gets
(`readOnlyDb.ts`) refuses writes as well.

## Scanning requires a verified domain

The API only scans domains already verified for your account. There's no
interactive challenge step available to a CI runner, and an API key must not be
able to point the scanner at a host its owner hasn't proven they control.
Verify the domain in the dashboard first (DNS record or file upload).

Unverified targets return `403` with the domain named in the error.

---

## Endpoints

### `POST /api/v1/scans`

Queues a scan and returns immediately — it does not wait for the scan to
finish. Get the result via `GET /api/v1/scans/{id}` (poll it) or a webhook
(push, no polling — see below). Usually completes within a few minutes.

```bash
curl -X POST https://www.hebridescyber.co.uk/api/v1/scans \
  -H "Authorization: Bearer $HEBRIDES_CYBER_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"target_url": "https://example.com"}'
```

`202`:

```json
{
  "scan_id": "b3f1c2d4-...",
  "target_url": "https://example.com",
  "status": "queued",
  "message": "Scan queued — usually completes within a few minutes. Poll GET /api/v1/scans/{id} or register a webhook for scan.completed."
}
```

This used to run the scan inline and return the finished report in the same
call. It doesn't anymore — the packaged GitHub Action and both CI examples
below already poll `GET /api/v1/scans/{id}` for you; update any integration
that parsed `score`/`findings` directly off the `POST` response.

**Retrying safely.** Send an `Idempotency-Key` header with a value of your own
for each new scan, such as a UUID (1 to 200 printable characters). If the
request times out, send it again with the same key: you get the first answer
again, with `Idempotency-Replayed: true`, and no second scan.

```bash
curl -X POST https://www.hebridescyber.co.uk/api/v1/scans \
  -H "Authorization: Bearer $HEBRIDES_CYBER_API_KEY" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: 7f9c2ba4-e88f-4a3e-9d5b-0c1d2e3f4a5b" \
  -d '{"target_url": "https://example.com"}'
```

- The replayed answer is the first one, so its `status` is what it was then.
  Poll `GET /api/v1/scans/{id}` for the present state.
- Keys belong to your account and last 24 hours. After that the same key starts
  a new scan.
- Only a successful answer is kept. After an error, retry with the same key.
- A retry is a request like any other: the API key, its scope and the rate limit
  are checked first, and it counts towards the rate limit. It doesn't count as
  another scan.
- `409` `idempotency_in_progress`: the first request hasn't finished. Wait for
  `Retry-After`. `422` `idempotency_key_reused`: the key was used for a different
  request. `503` `idempotency_unavailable`: we couldn't check the key, so nothing
  was started.
- We keep a SHA-256 of the key and of the request, and the answer without its
  `target_url`.

### `GET /api/v1/scans`

Lists your scans, newest first.

| Query param | Default | Notes |
|-------------|---------|-------|
| `limit` | 20 | 1 to 100 |
| `cursor` | — | `next_cursor` from the page before |
| `target_url` | — | Exact match filter. Send it with every page |

To read every scan, keep asking with `cursor` set to the last answer's
`next_cursor` until that is `null`. A scan that starts while you're reading
doesn't repeat or hide another. `count` is the number on this page. A cursor
we didn't make is a `400`.

A scan with `status` `rechecked` only looked at one threat or one finding: its
`score` is `null` and it has no findings. Don't read it as a clean scan.

### `GET /api/v1/summary`

The dashboard's Overview as counts, for the key's own account. Every plan, 60
requests an hour. Needs the `summary:read` scope, which no key has until you
add it: the counts cover the whole account, including tracked threats.

No site, device or finding is named. A section is `null` when you don't use
it, or when it couldn't be read; `could_not_check` names the ones that
couldn't, so `null` there means unknown, never clear. `deadlines` in that list
is about `findings.overdue`, which is otherwise `null` when your plan has no fix
deadlines.
`findings.complete: false` means the counts are minimums. What each number
counts: [`PULSE.md`](PULSE.md).

```bash
curl -H "Authorization: Bearer $HC_API_KEY" https://www.hebridescyber.co.uk/api/v1/summary
```

### `GET /api/v1/sites`

Your monitored sites: `{ "sites": [ … ], "count": 2 }`. Needs `sites:read`.
120 requests an hour, shared with the `POST`.

```json
{
  "id": "0c1e…",
  "target_url": "https://www.example.com",
  "host": "www.example.com",
  "verified": true,
  "paused": false,
  "criticality": "high",
  "environment": "production",
  "added_at": "2026-12-01T09:00:00.000Z"
}
```

`verified: false` means there's no current proof that the site is yours, so it
isn't scanned. `paused: true` means your plan covers fewer sites than you have.

### `POST /api/v1/sites`

Starts monitoring a site. Needs `sites:write`. The body is
`{ "target_url": "https://www.example.com" }`: an `https` address with nothing
after the name. Answers `201 { "added": true, "site": { … } }`, or `200` with
`"added": false` when it's already monitored, so a script can safely repeat
itself (a paused site answers `409`). `example.com` and `www.example.com` count as one site when you've proved
both, so `site` can be the other one.

**You must have proved the site is yours in the dashboard first.** A key can't
do that, so a leaked one can't point the scanner at somewhere new.

| Status | `code` | Why |
|---|---|---|
| `403` | `not_verified` | No current proof for this exact hostname |
| `403` | `plan_required` | No active plan |
| `409` | `site_limit` | Your plan's sites are all in use, or this one is on your list but paused for that reason |
| `409` | `by_arrangement` | Lookout: your sites are agreed with you |

Adding one is recorded in the activity log. There's no route to remove a site:
do that in the dashboard.

### `GET /api/v1/activity`

The account's activity log, oldest first, for its own log or security
monitoring tools to collect. Needs `activity:read` (migration 193). Every plan.
120 requests an hour. A key reads its own account only.

| Parameter | What it does |
|---|---|
| `from` | Where to start the first time: an ISO time, at most 366 days ago. 30 days ago if left out |
| `cursor` | `next_cursor` from the last visit. Not with `from` |
| `area` | One part of the log, such as `team`, `keys` or `sites` |
| `limit` | 1 to 500, default 100 |

```json
{
  "events": [
    { "id": "5b1e…", "created_at": "2026-12-31T09:12:04.51+00:00", "action": "api_key.created",
      "area": "keys", "what": "API key created", "who": "sam@example.com",
      "actor": "9c0d…", "actor_email": "sam@example.com",
      "resource_type": "api_key", "resource_id": "71aa…", "metadata": null }
  ],
  "next_cursor": "WyIyMDI2…",
  "has_more": false
}
```

**To collect it,** ask with no cursor once, keep `next_cursor`, and send it on
the next visit. While `has_more` is `true`, ask again at once. Every event comes
once, in order. A `next_cursor` of `null` means there's nothing yet: send the
same request again.

- An event is given about a minute after it happens (`ACTIVITY_SETTLE_SECONDS`),
  so one still being saved is never passed over.
- It holds what the activity page shows, in the same words, and leaves out what
  the page leaves out. Our staff are never named.
- Match on `action`: the wording of `what` and `who` can change.
- Asking without a cursor is noted in the log as a download, at most once an
  hour. Carrying on from one isn't.

### `GET /api/v1/devices`

Each device that reports to us with the device agent, and how it stands against
the 14-day patch rule: `{ "devices": [ … ], "count": 1 }`. Needs `devices:read`,
on Pro and up. 60 requests an hour. Read-only: a key can't add or revoke a
device.

```json
{
  "id": "7d2b…",
  "name": "Build server",
  "hostname": "build-01",
  "os": { "family": "linux", "name": "Ubuntu", "version": "24.04" },
  "agent_version": "1.0.0",
  "added_at": "2026-12-01T09:00:00.000Z",
  "last_seen_at": "2026-12-26T08:00:00.000Z",
  "status": "fails",
  "evaluated_at": "2026-12-26T08:00:01.000Z",
  "overdue_count": 1,
  "due_soon_count": 0,
  "overdue": [{ "kind": "pending_update", "title": "openssl 3.0.13-0ubuntu3.5", "subject": "openssl", "severity": "important", "due_by": "2026-12-20" }],
  "gaps": [],
  "protection": {
    "problem_count": 1,
    "items": [{ "id": "firewall", "label": "Firewall", "state": "problem", "detail": "ufw is off and there are no other rules", "fix": "Turn the firewall on…" }],
    "administrators": 2,
    "started_at": "2026-12-20T06:00:00Z",
    "restart_needed": false,
    "disks": [{ "name": "/", "total_mb": 40188, "used_percent": 61 }],
    "open_ports": [{ "protocol": "tcp", "port": 22, "program": "sshd" }]
  }
}
```

**Only `passes` is good news.** `at_risk` has something due soon and `fails` has
something overdue. `unknown` means the last report wasn't enough to say, and
`stale`, `never_reported` and `token_expired` mean there's no current report.
`overdue` lists at most 25 items; `overdue_count` has them all, and is `null`
for a device that has never been checked. Revoked devices aren't listed.

`protection` is what the last report (`last_seen_at`) said about security
settings, disk space and open ports. It is `null` for a device that hasn't sent
them, such as a Mac. An item's `state` is `ok`, `problem`, `unknown` (it
couldn't be checked, which isn't good news) or `not_applicable`. `open_ports`
lists what is listening for other machines: a firewall may still refuse them.

### `GET /api/v1/scans/{id}`

Full result for one scan, **with each finding tagged against the previous scan
of the same target**:

```json
{
  "scan_id": "b3f1c2d4-...",
  "score": 72,
  "compared_to_previous_scan": true,
  "new_finding_count": 2,
  "fixed_finding_count": 3,
  "findings": [
    { "check_id": "webapp.cors-reflected", "severity": "high", "status": "new", "...": "..." },
    { "check_id": "dns.spf-missing", "severity": "high", "status": "unchanged", "...": "..." }
  ],
  "fixed_findings": [
    { "check_id": "tls.hsts-missing", "severity": "medium", "title": "HSTS header missing" }
  ]
}
```

`status` is `new`, `unchanged`, or `null`. It is `null` when the finding has no
`check_id` (scans predating finding identity) or when there's no previous scan
to compare against — check `compared_to_previous_scan` before relying on it.

**Treat `compared_to_previous_scan: false` as "can't tell what's new", not as
"nothing is new."**

Vulnerable-JS-library findings additionally carry `cve_ids` — real CVE
identifiers looked up live from [OSV.dev](https://osv.dev) against the
detected package name and version. `[]` means the library was checked and
nothing is currently known against it; the field is absent entirely on
finding types that don't get a CVE lookup at all (only outdated JS libraries
are checked today — see `src/lib/scanners/osv.ts` for why that's scoped
narrower than every finding type).

Findings with CVEs can also carry `threat_intel`, which says whether anyone
is actually exploiting the CVE:

```json
"threat_intel": {
  "known_exploited": true,
  "kev_cve_ids": ["CVE-2021-44228"],
  "ransomware": true,
  "epss": 0.975,
  "epss_percentile": 0.9999
}
```

- `known_exploited`: at least one of the finding's CVEs is in
  [CISA's Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
  listed in `kev_cve_ids`. `ransomware` is present when CISA records
  ransomware use.
- `epss` / `epss_percentile`: the highest [FIRST EPSS](https://www.first.org/epss/)
  probability of exploitation activity in the next 30 days, across the
  finding's CVEs, with its percentile.
- `threat_intel` is omitted when it wasn't looked up (no CVE, or both
  sources unreachable). Treat a missing field as unknown, not as "not
  exploited". `severity` never changes because of it; the dashboard uses it
  to order findings within a severity.

A finding that other tools also reported (nuclei, ZAP, testssl) carries
`corroborated_by: [{ tool, check_id, title }]`; those duplicates are merged into
this one finding and not listed separately. The field is omitted when nothing
corroborated it. The CSV export has a matching `corroborated_by` column.

A finding from a check that made a request it can show (today: exposed files
and directory listings) carries `evidence`:

```json
"evidence": {
  "request": { "method": "GET", "url": "https://example.com/.env" },
  "response": { "status": 200, "headers": { "content-type": "text/plain" }, "bodyExcerpt": "APP_ENV=[redacted]\nDB_PASSWORD=[redacted]" },
  "matched": "DB_",
  "capturedAt": "2026-10-30T12:00:00.000Z"
}
```

`response.headers` is an allowlist (content type and length, server,
last-modified, x-powered-by). Cookies and auth headers are never recorded.
`response.bodyExcerpt` is at most 400 characters, with `truncated: true` when
it was cut. It's redacted before it's stored: every `key=value` or `key:
value` value, token, hash, private key, credential in a URL and email address
becomes `[redacted]`, so you see which keys were exposed but not their values.
It's omitted when the check never read the body, as for directory listings,
which keep only the "Index of" heading in `matched`. Evidence is stored with
the scan result and deleted with it, and is absent on scans from before
2026-10-30. The CSV export puts it in one `evidence` column, as
`GET <url> → <status> (<type>); matched: …`.

Each finding also carries `triage` — your current decision about it on this
site, or `null`:

```json
"triage": { "state": "snoozed", "reason": "Fix booked for next sprint", "expires_at": "2026-11-01T00:00:00.000Z", "triaged_at": "2026-10-01T09:12:00.000Z" }
```

`state` is `accepted_risk` (also used for "authorised"), `false_positive` or
`snoozed`. Only triage still in effect is reported: once `expires_at` passes,
the field is `null` again. It's current, not as-of-scan, so an older scan
shows today's decisions. The packaged GitHub Action ignores triaged findings
when deciding pass/fail. Webhook payloads carry the same field; the public
share link does not.

When Threat Watch is on, the result also carries `threat_watch`: the
published threats this scan's evidence matched **when the scan finished**
(docs/THREAT-WATCH.md §5.6). It is a record of that moment, not today's
answer; the Threat Watch board has the latest.

```json
"threat_watch": {
  "status": "checked",
  "evaluated_at": "2026-12-15T09:00:00.000Z",
  "threats_checked": 4,
  "service_scan_failed": false,
  "truncated": false,
  "items": [{
    "slug": "nemesiis",
    "name": "NemesIIS",
    "severity": "critical",
    "cve_ids": ["CVE-…"],
    "kev": true,
    "verdict": "possibly_exposed",
    "url": "https://www.hebridescyber.co.uk/dashboard/threats/nemesiis",
    "related_finding_check_ids": [],
    "assets": [{ "kind": "web_host", "key": "shop.example.com", "verdict": "possibly_exposed", "confidence": "low", "reason": "version_unknown", "reason_text": "We can see IIS, but not which version or update it has. …", "product": "IIS", "version": null }]
  }]
}
```

- `status` is `checked`, `error` (we couldn't check; this is never "nothing
  matched") or `not_on_plan` (per-host answers are Pro and up). The field is
  absent for scans from before it and while Threat Watch is off.
- `items` lists threats with an `exposed`, `possibly_exposed` or `error`
  answer; Not seen is only counted in `threats_checked`. `kev` is `null` when
  it couldn't be read.
- A match is not a finding and doesn't change `score`.
  `related_finding_check_ids` names findings in this scan with the same CVE.
- Webhook payloads and the public share link carry the same field.

### `GET /api/v1/scans/{id}/export`

Flat, tabular export of one scan's findings — for a spreadsheet or your own
reporting/ticketing pipeline, as opposed to `GET /api/v1/scans/{id}`'s nested
report shape with New/Fixed diffing.

| Query param | Default | Notes |
|-------------|---------|-------|
| `format` | `csv` | `csv`, `json`, `sarif` or `defectdojo` |

CSV columns: `severity, title, detail, check_id, cve_ids, cvss_score,
cvss_vector, known_exploited, epss, compliance_refs`. `cve_ids` and
`compliance_refs` are `;`-joined lists within a single cell.
`known_exploited`/`epss` are blank when threat intel wasn't looked up,
which is different from `false` (see `threat_intel` above).
`triage_state, triage_reason, triage_expires_at` follow, blank when the
finding isn't triaged, then `corroborated_by` and `evidence`. The last two
columns are `attack_techniques` (`T1557 Adversary-in-the-Middle; …`) and
`cwe_ids` (`CWE-298; …`), blank when the finding type has no curated mapping;
scans stored before the mapping existed are mapped at export time. MITRE
ATT&CK® is a registered trademark of The MITRE Corporation. in JSON each finding has `triage` (`state`, `reason`,
`expiresAt`, `triagedAt`) or `null`. JSON returns
`{ scan_id, target_url, findings }` with each finding's full stored shape
(`checkId`, `cveIds`, `threatIntel`, `complianceRefs`, `exploitabilityAssessment`
and so on, camelCase as stored). `exploitabilityAssessment` (`score`, `band`,
`confidence`, `nonIntrusive`, `modelVersion`) is absent when the finding wasn't assessed, which
doesn't mean it isn't exploitable.

`format=sarif` returns a SARIF 2.1.0 log (`application/sarif+json`) for GitHub code scanning or any tool that reads SARIF. Each check is a rule and each finding a result, with a stable `partialFingerprints` value so a tool can tell new from existing results across scans. Findings from code, workflow, secret and dependency scans carry a file and line (secret values are never included); everything else is located at the scanned URL. Findings you triaged as false positives are left out, and accepted or snoozed ones are marked suppressed. Output is capped at 5,000 results, with the number omitted recorded in the run properties. To upload from CI, see `/docs/ci`.

`format=defectdojo` returns DefectDojo's Generic Findings Import JSON. In DefectDojo, import the file with the scan type "Generic Findings Import". Each finding's `unique_id_from_tool` is its stable check ID, so a re-import lines up with earlier ones. False positives and accepted risk come across as `false_p` and `risk_accepted` and are marked inactive; snoozed findings stay active.

`compliance_refs` — see `src/lib/scanners/compliance.ts` — maps a finding to
Cyber Essentials, OWASP Top 10, and/or CIS Controls v8 where genuinely
applicable. Deliberately not exhaustive: a finding with no compliance refs
either hasn't been categorised yet or doesn't map cleanly to any of the
three frameworks — never force-fitted. The names are those of the current
editions (OWASP Top 10:2025, ISO 27001:2022), also for a scan made before the
names changed.

### `GET /api/v1/scans/{id}/compliance`

The same scan's findings grouped by framework control — ISO 27001, PCI DSS,
Cyber Essentials, OWASP Top 10, CIS Controls v8, NIS2 and DORA — as a
document to hand to an auditor or a client. The dashboard's "Compliance
report" button on a scan report downloads the Markdown version.

| Query param | Default | Notes |
|-------------|---------|-------|
| `format` | `md` | `md`, `csv` or `json`; anything else is a `400` |

Each control gets one of three results: `no_issues_found`, `issues_found`
(medium/low/info findings only) or `high_severity_issues_found`. These are
deliberately not "pass" and "fail". The control list covers only the
controls our external checks map to, so `no_issues_found` means none of those
checks detected a problem. It does **not** mean the control is implemented.
Many controls in every framework (policies, internal process, physical
security) can't be assessed from outside at all. Every format carries this
disclaimer: the Markdown report opens with it, the CSV's first row is it, and
JSON returns it as `disclaimer`.

CSV columns: `framework, control, result, finding_count, findings`, one row
per control. JSON:

```json
{
  "disclaimer": "Automated indicator — not an audit, certification or attestation. …",
  "generated_at": "2026-09-27T09:02:11.000Z",
  "target_url": "https://example.com",
  "frameworks": [
    {
      "framework": "cyber-essentials",
      "label": "Cyber Essentials",
      "controls_mapped": 5,
      "controls_without_issues": 4,
      "controls_with_issues": 1,
      "controls": [
        {
          "control": "Secure configuration",
          "result": "issues_found",
          "findings": [{ "checkId": "headers.missing-recommended", "severity": "medium", "title": "…" }]
        }
      ]
    }
  ]
}
```

Scans stored before findings carried their own compliance refs are mapped
from each finding's `check_id` at export time, so an older scan still
exports a populated report.

CSV exports from both `/export` and `/compliance` prefix any cell that starts
with `=`, `+`, `-`, `@`, a tab or a carriage return with `'`. Finding titles
can quote text from the scanned site, and without the prefix a spreadsheet
would run such a cell as a formula.

### `GET /api/v1/scans/{id}/exploitability`

How usable each assessed finding in the scan looks, based only on what the scan
already stored. This endpoint sends nothing to your site. Pro plan and above;
your own scans only. Someone else's scan answers `404`, and `503` means the
analysis isn't available on this server yet.

```json
{
  "scanId": "…",
  "modelVersion": "exp-v1",
  "notAssessed": 12,
  "assessments": [
    {
      "id": "…",
      "scanId": "…",
      "checkId": "tls.weak-protocol:tls1.0",
      "host": "example.com",
      "score": 87,
      "band": "likely",
      "confidence": "medium",
      "factors": [{ "id": "exposure", "weight": 0.2, "value": 0.7, "reason": "…", "evidenceRefs": [] }],
      "conditions": [{ "id": "net.internet-reachable", "required": true, "state": "met", "basis": "evidence", "reason": "…", "evidenceRefs": [] }],
      "hardRulesApplied": [],
      "nonIntrusive": false,
      "modelVersion": "exp-v1",
      "catalogueVersion": "pc-…",
      "superseded": false,
      "createdAt": "…"
    }
  ]
}
```

`band` is `reproduced`, `likely`, `plausible`, `theoretical` or
`not_exploitable_as_observed`. The score doesn't change a finding's severity or
the scan's score. A factor whose `value` is `null` had no evidence, which lowers
`confidence` and doesn't count in the finding's favour. `nonIntrusive` is true
when the scan sent no test payloads, as a Lookout review doesn't: that rating is
assessed, and `band` is never `reproduced`. `notAssessed` counts the
scan's findings with no current assessment: their type isn't rated yet, the scan
predates the analysis, or you marked them a false positive. Not assessed doesn't
mean safe.

### `GET /api/v1/scans/{id}/plan`

The score planner: the fewest fixes that take this scan to a rating, and
optionally what the score would be if given findings were fixed. Your own
scans only. It reads what the scan stored and sends nothing to your site.

Query parameters, both optional:

- `target`: `needs-attention` (50+), `good` (75+) or `strong` (90+). Without
  it, the next rating above the current score; `target` and `plan` are `null`
  when the scan is already Strong.
- `fixed`: comma-separated checkIds (up to 200) to project as fixed.

Findings you've triaged (accepted, false positive, snoozed) are never proposed,
but accepted and snoozed ones still count towards the score, so a target can
be unreachable (`reachable: false`). `estimate: true` because the next scan
sets the real score.

```json
{
  "scanId": "…",
  "score": 48,
  "rating": "At risk",
  "estimate": true,
  "target": { "rating": "Good", "minScore": 75 },
  "plan": {
    "reachable": true,
    "projected": 78,
    "projectedRating": "Good",
    "fixes": [{ "checkId": "tls.weak-protocol:tls1.0", "title": "…", "severity": "critical", "points": 30 }]
  },
  "ifFixed": { "checkIds": ["headers.hsts"], "projected": 55, "projectedRating": "Needs attention" },
  "candidates": 3
}
```

`400` for an unknown `target` or too many `fixed` ids, `404` for a missing
scan or result, `403` for someone else's scan, `409` when the scan has no
score.

### `GET /api/v1/scans/{id}/sbom`

A CycloneDX 1.5 JSON SBOM of the scan's dependencies, downloaded as
`<host>-sbom.cdx.json` (`Content-Type: application/vnd.cyclonedx+json;
version=1.5`). It's built from the dependency inventory stored with the scan:
every package with its scope, dependency graph and linked vulnerabilities.
Older scans fall back to their dependency findings. It needs a connected
repository with a lockfile or manifest, and returns `404` when the scan has
no dependency data at all.

### `GET /api/v1/scans/{id}/remediation-pack`

Every actionable finding from the scan's latest result, grouped by category,
as a Markdown download (`<host>-remediation-pack.md`). It's the same fix
content a fix PR carries, but needs no connected repository, so it works for
every scan.

Both routes take the same auth as the other scan routes (API key or session).
They return `401` without credentials, `403` for someone else's scan, `404`
for an unknown scan or one with no results yet, and `405` for anything but
`GET`.

### `POST /api/v1/dependency-diff`

The vulnerable packages a pull request **introduces** — Pro and Agency plans.
Send a lockfile's content on the PR's base and head; only packages that head
adds (a name and version base didn't have) are checked against OSV.dev, so the
check gates what the change brings, not the existing backlog. Stateless:
nothing is stored and no repository access is needed.

```json
{
  "files": [
    {
      "name": "web/package-lock.json",
      "base": "<content on the base, or null if the file is new>",
      "head": "<content on the head, or null if the PR deletes it>",
      "base_companion": "<web/package.json on the base (optional)>",
      "head_companion": "<web/package.json on the head (optional)>"
    }
  ]
}
```

Up to 20 files; `name` is matched on its file name. Supported: `package-lock.json`,
`npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`,
`Pipfile.lock`, `composer.lock`, `go.sum`, `gradle.lockfile`, `Gemfile.lock`,
`Cargo.lock`, `packages.lock.json`. The optional companion manifest
(`package.json`, `pyproject.toml`, `composer.json`, `go.mod`) lets the parser
tell direct from transitive dependencies.

```json
{
  "status": "completed",
  "complete": true,
  "notes": [],
  "packages_added": 12,
  "counts": { "critical": 0, "high": 1, "medium": 0, "low": 0 },
  "vulnerabilities": [
    {
      "ecosystem": "npm", "name": "lodash", "version": "4.17.0",
      "direct": true, "dev": false, "introduced_via": null,
      "file": "web/package-lock.json",
      "severity": "high",
      "malware": false, "fixed_version": "4.17.21",
      "advisories": [{ "id": "GHSA-35jh-r3h4-6jhm", "cve_ids": ["CVE-2021-23337"], "severity": "high", "summary": "…" }]
    }
  ],
  "files": [{ "file": "web/package-lock.json", "ecosystem": "npm", "status": "ok", "packages_added": 12, "packages_removed": 3 }]
}
```

`complete: false` means something couldn't be checked (a lockfile that won't
parse, more than 2,000 added packages) — **don't treat it as clean**; `notes`
and each file's `error` say why. A new lockfile (`base: null`) counts every
package as introduced. `malware: true` means the package was published to do
harm: it is always `critical`, and the answer is to remove it, not to upgrade. If OSV.dev can't be reached the response is `502` with
`"code": "lookup_failed"` rather than an empty result. `403`
`"code": "plan_required"` on Basic.

### `GET /api/v1/findings`

Every open finding across your sites, the same list as the dashboard's
Findings page (also served at `GET /api/findings`). API key or session.

```bash
curl -H "Authorization: Bearer $HC_API_KEY" \
  "https://www.hebridescyber.co.uk/api/v1/findings?sort=priority&pageSize=10"
```

Query parameters: `sort=priority` (below), `view=grouped|rows`, `site`,
`severity=critical,high`, `kev=1`, `epssMin=0.1`, `category`,
`triage=open|triaged|all|accepted_risk|false_positive|snoozed`,
`sla=breached|due_soon|on_track`, `minAgeDays`, `page`, `pageSize` (max 100),
`format=csv`, `q=apache cve-2021` (every word must appear in the title, detail,
site, check id or CVE numbers).

**`sort=priority`** returns the "fix this first" list: open findings across
every site, most urgent first. Accepted, false-positive, snoozed and info
findings are left out whatever `triage` says. It defaults to `view=rows`, and
each row carries its position and the reason for it:

```json
{
  "sort": "priority",
  "criticalityAvailable": true,
  "priorityComplete": true,
  "totalFindings": 23,
  "items": [
    {
      "host": "shop.example.co.uk",
      "checkId": "network-exposure.open-port:3389",
      "severity": "high",
      "title": "[network] Open port 3389/tcp — RDP",
      "knownExploited": false,
      "priority": {
        "rank": 1,
        "score": 29.3,
        "base": 15,
        "factors": [
          { "key": "severity", "label": "High severity", "multiplier": 1 },
          { "key": "internet_facing", "label": "on an internet-facing service (port 3389)", "multiplier": 1.3 },
          { "key": "criticality", "label": "on a high-criticality site", "multiplier": 1.5 }
        ],
        "reason": "High severity, on an internet-facing service (port 3389), on a high-criticality site"
      }
    }
  ]
}
```

`base` is the finding's own risk (severity, CVSS, CISA KEV, EPSS). The rank
then weights it by how critical you've said the site is (Assets → monitored
sites: high ×1.5, low ×0.6), a non-production environment (×0.8), an
internet-facing service (×1.3), a host confirmed live (×1.1) and a WAF in
front of web-attack findings (×0.85, never for a KEV-listed finding). A signal
we don't have never moves a finding. `priorityComplete: false` means site
criticality or scan detail couldn't be read, so the order may be off: don't
treat it as final. `criticalityAvailable: false` means criticality isn't set
up on this database yet and every site counts as normal. With `format=csv`
the first three columns are `priority_rank`, `priority_score` and
`priority_reason`.

### `GET /api/work`

The [work list](WORK-LIST.md): open scan findings, assets Exposed to a threat and
confirmed penetration-test findings, most urgent first, 50 a page. **Logged-in
session only**, for the account's owner.

| Query | Values |
|---|---|
| `view` | `todo` (default), or `waiting`: fixed, not checked yet |
| `product` | `scan`, `threat`, `test`, `software`, `lookalike` |
| `assignee` | `me`, `unassigned`, or a person's id |
| `page` | from 1 |

Answers `{ items, counts, matching, page, pages, people, me, complete, couldNotCheck }`.
`couldNotCheck` names any part that couldn't be read (`scan`, `threat`, `test`,
`software`, `lookalike`, `people`, `tickets`): that part is missing, not empty.

- `PATCH /api/work/test-finding` `{ id, assignee?, dueOn?, status? }` changes a
  penetration-test finding. `status` is `open`, `in_progress` or `fixed`; only a
  retest can confirm a fix.
- `POST /api/work/ticket` `{ id }` opens a ticket for one in your tracker, or
  answers with the one it already has.
- `PATCH /api/work/other` `{ kind, subject, assignee?, dueOn?, status? }` changes a
  software part or a lookalike domain. `kind` is the item's `product` and `subject`
  its `id`. Only a software part takes `status`.
- `POST /api/work/other-ticket` `{ kind, subject }` opens a ticket for one.

Scan findings and threats are changed through their own routes, below.

### `GET /PUT /DELETE /api/findings/triage`

Accept a risk (or authorise it), mark a false positive, or snooze a finding —
always with a reason — and undo it. A finding is named by site and
`check_id`, so a decision holds for every later scan of that site. Name the
site with `targetHost` (your account) or `scanId` (that scan's site).
`checkId` isn't checked against any scan, so you can triage ahead of time.

```bash
# One finding
curl -X PUT https://www.hebridescyber.co.uk/api/findings/triage \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"targetHost":"shop.example.com","checkId":"headers.csp-absent","state":"snoozed","reason":"Fix booked for next sprint","expiresAt":"2026-11-01T00:00:00Z"}'

# Up to 200 at once
curl -X PUT https://www.hebridescyber.co.uk/api/findings/triage \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"items":[{"targetHost":"shop.example.com","checkId":"dns.dmarc-missing","state":"false_positive","reason":"Parked domain, no mail"}]}'
```

- `state`: `accepted_risk`, `false_positive`, `not_applicable` or `snoozed`.
- `reason`: 3–2000 characters, required.
- `expiresAt`: ISO 8601, in the future and within a year. Required for
  `snoozed`, optional otherwise (no expiry = until you undo it).
- `GET ?host=` or `?scanId=` (or neither, for your whole account) lists
  decisions, each with `active` (false once expired) and who made it.
- `DELETE` takes `{ targetHost|scanId, checkId }`, `{ items: [...] }`, or the
  same as query parameters (`host`/`scanId`, `checkId`).

Only false positives leave future scores. Every change is audited
(`finding.triaged` / `finding.untriaged`). A bulk request is all-or-nothing.

### `GET /PUT /api/findings/assign`

Assign findings to yourself or a member of your team. Like triage, a finding
is named by site and `check_id`, so the assignment holds across scans.
`GET` lists the people you can assign to (you first, then your team).

```bash
curl -X PUT https://www.hebridescyber.co.uk/api/findings/assign \r
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \r
  -d '{"items":[{"targetHost":"shop.example.com","checkId":"headers.csp-absent"}],"assigneeId":"<user id from GET>"}'
```

- `items`: 1–200 findings. `assigneeId`: a user id from `GET`, or `null` to unassign.
- Anyone other than you gets one email listing what was assigned to them.
- `GET /api/findings` rows carry `assignee` (`{ id, email }` or `null`), and
  `?assignee=unassigned`, `?assignee=me` or `?assignee=<user id>` filters by it.
- **Team members:** from a logged-in session, `GET /api/findings?account=<owner id>`
  reads a team owner's findings, read-only (`readOnly: true`, no triage or
  assignment). `GET /api/findings/accounts` lists the accounts you can read
  (your own first, then each team's owner; with an API key, only your own). On a team where you can raise tickets, `ticketing` says whether the owner has a tracker connected.
  `GET /api/findings/assign?account=<owner id>`
  returns the owner's assignee list so filters can show names; assigning stays
  with the owner. An API key always reads its own account. Not on the team:
  `404`; malformed id: `400`.
  The assignment email links to `/dashboard/findings?account=<owner id>&assignee=me`.
- Writes are audited as `finding.assigned` / `finding.unassigned`. Anyone
  outside your account as `assigneeId`: `400`. Before migration 078, `PUT`
  answers `503` and `GET` returns `available: false`.

### `PUT /api/findings/status`

Move one finding to a status (design: [`FINDING-WORKFLOW.md`](FINDING-WORKFLOW.md)).
Session or API key. Like triage, a finding is named by site and `check_id`.

```bash
curl -X PUT https://www.hebridescyber.co.uk/api/findings/status \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"targetHost":"shop.example.com","checkId":"headers.csp-absent","status":"awaiting_validation","from":"in_progress"}'
```

- `status`: `open`, `in_progress`, `mitigated`, `awaiting_validation`, or a
  triage state (`accepted_risk`, `false_positive`, `not_applicable`,
  `snoozed`), which needs `reason` (3–2000 characters); `snoozed` also needs
  `expiresAt`. `resolved` belongs to the scanner and can't be set.
- `from` (optional): the status you last saw. If the finding has moved since,
  `409 { code: "stale", current }` and nothing changes.
- `account` (session only): a team owner's id, for the admin and developer
  roles.
- Answers `{ item: { targetHost, checkId, status, since, stillDetected } }`.
  `stillDetected` is true when a scan that started after a work status was
  set still found the issue.
- A refused move is `409` with `code` `resolved_by_scan`, `scanner_only` or
  `unchanged`; a bad reason or expiry is `400` with `code` `reason` or
  `expiry`. Audited as `finding.status_changed`. Before migration 091: `503`.
- `GET /api/findings` rows carry `status`, `statusSince` and `stillDetected`,
  and `?status=open|in_progress|mitigated|awaiting_validation` filters by work
  status (`open` = none). The CSV export gains a last column, `status`.

### `GET /POST /DELETE /api/findings/comments`

Plain-text comments on one finding. Session or API key.

```bash
curl -X POST https://www.hebridescyber.co.uk/api/findings/comments \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"targetHost":"shop.example.com","checkId":"headers.csp-absent","body":"Raised with the web team"}'
```

- `GET ?host=&checkId=` returns `{ available, canAct, items }`, oldest first
  (the newest 200 at most). Each item has `id`, `body`, `createdAt`,
  `authorEmail` and `mine`.
- `POST { targetHost, checkId, body }`: 1–2000 characters after trimming.
  `201 { item }`.
- `DELETE ?id=<comment id>`: the author only (`403` for anyone else).
- `account` (query or body, session only) works as for statuses: any team
  member can read, the admin and developer roles can comment.
- Audited as `finding.comment_added` / `finding.comment_deleted`. Before
  migration 091 `GET` returns `available: false` and writes answer `503`.

### `GET /POST /DELETE /api/findings/files`

Files attached to one finding: pictures, PDFs and plain text (`.txt`, `.log`,
`.csv`, `.json`, `.md`). Signed-in session only.

- `GET ?host=&checkId=` returns `{ available, canAct, items }`, oldest first. Each
  item has `id`, `name`, `size`, `createdAt`, `addedByEmail` and `canDelete`.
- `GET ?id=<file id>` returns the file, always as a download.
- `POST { targetHost, checkId, name, dataUrl }`: `201 { item }`. Pro and above.
  2 MB a file, 10 a finding and 50 MB an account; `409` says which is in the way.
  A picture has to be a JPEG with no hidden data, which the page makes.
- `DELETE ?id=<file id>`: whoever added it, or the account's owner.
- `account` works as for comments: any team member can read, the admin and
  developer roles can add.
- Audited as `finding.file_added` / `finding.file_deleted`, without the name.
  Before migration 192 `GET` returns `available: false` and writes answer `503`.

### `GET /api/findings/history`

What has happened to one finding, newest first: scans that found it, stopped
finding it or found it again, and people's decisions, status changes,
assignments and comments. Session or API key.

- `?host=&checkId=` returns `{ items: [{ at, text, by, reason? }] }`. `by` is an
  email address, or `null` for something a scan did.
- `account` (session only) works as for comments.
- Comments are mentioned, not quoted. What people did is kept for 12 months.

### `/api/findings/views`

Saved views of the findings list: the filters, and how the list is shown. Every
plan; signed-in session only.

- `GET` returns `{ views }`: your own and the ones shared with the team.
- `POST { name, filters, list, shared?, is_default? }`: `201 { view }`. `list`
  is `grouped`, `rows` or `priority`. At most 50 a person.
- `PATCH /api/findings/views/{id}` changes any of those; `DELETE` removes it.
- `?account=` as above. Anyone on the team can save views for themselves; the
  owner, admins and developers can share one. Someone else's personal view is
  `404`. A view whose filters no longer exist comes back with `broken` set, and
  is never opened with a filter missing.

### `POST /api/scans/{id}/cancel`

Stops one of your scans. The owner, a team admin or a developer.

- `200 { state: "cancelled" }` when it hadn't started, `202 { state:
  "stopping" }` when it was running. No new tool starts after about half a
  minute; built-in checks already under way finish first, which can take a few
  minutes. Its results aren't stored, unless it was storing them as you asked.
- `409` when it has finished, never started, or is a recheck of one finding.

### `GET /api/findings/board`

The board's data: every open finding in columns by status, plus what scans
resolved in the last 30 days. Session or API key; `?account=` as above.
Answers `{ available, workAvailable, canAct, truncated, resolvedWindowDays,
columns: [{ id, label, total, cards }] }`, with column ids `open`,
`in_progress`, `mitigated`, `awaiting_validation`, `closed` and `resolved`,
and at most 100 cards per column (`total` counts them all).

### `GET /api/account/ce-devices`

What your own devices report about your Cyber Essentials answers. Logged-in session only, Pro and up. `{ "evidence": null }` when no device has been added, otherwise `{ "evidence": { "total", "reporting", "asOf", "checks", "administrators" } }`. `checks` is keyed by self-assessment question, with `ok`, `problem` and `unknown` counts and the names of up to five devices with the problem. A device that hasn't reported for seven days, or whose token has lapsed, counts as `unknown`. `500`, never an empty answer, when the devices can't be read.

### `GET` / `PUT /api/account/ce-profile`

What the Cyber Essentials page knows beyond the answers. Session or API key, your own account only. `GET` returns `{ available, cloudServices: [{ name, mfa }], certificateExpiresOn }`, with `mfa` one of `everyone`, `admins`, `off`, `not_offered` or `unknown`. `PUT` saves whichever of the two it is sent and leaves the other alone: at most 100 services with different names, and a date as `YYYY-MM-DD` or `null` to clear it. Saving a date starts its reminders again (60 days before, 14 days before, and once it has run out). Audited as `ce_profile.saved` with the count and the date, never the names.

### `GET /api/account/evidence-pack`

Pro and above; session or API key. A PDF (`security-evidence-pack-<date>.pdf`) for a Cyber Essentials application, an insurance proposal or a supplier questionnaire: the sites checked, common insurance questions (MFA on email, SPF/DKIM/DMARC, exposed remote access, patching, encryption, breached accounts, anti-malware, admin rights, backups, training, incident response) each answered as *Evidenced*, *Gap found*, *Self-declared* (your Cyber Essentials self-assessment) or *Your records*, Cyber Essentials readiness per control, and what to fix first. With no check behind an answer, it is never marked *Evidenced*. What devices with our agent report is used for anti-malware, patching and the Cyber Essentials answers: a device that contradicts a "Yes" makes it a gap, and the pack says how many devices, never which. Rate-limited; `?format=html` returns the same content as HTML. `403` below Pro.

### `GET /api/portfolio-report`

Agency plan. Every site the account monitors in one client-ready report:
worst site first, open findings by severity (false positives and accepted or
snoozed findings excluded), known-exploited counts, issues shared by more than
one site, and the top priorities per site. White-labelled with the account's
branding. Answers `application/pdf` by default, or `?format=html` for the same
report as HTML. Add `?client=<id>` for one client's sites, with their name on it
(the id is in the answer of `GET /api/clients`, which needs a sign-in). Session
or API key. The PDF is generated on request and not stored.

```bash
curl -o portfolio.pdf https://www.hebridescyber.co.uk/api/portfolio-report \
  -H "Authorization: Bearer $HEBRIDES_CYBER_API_KEY"
```

`403 { "code": "plan_required" }` below an active Agency plan; `404 { "code":
"no_sites" }` when nothing is monitored yet, `no_client` or `no_client_sites`
for a client that isn't yours or has no sites; `429` when rate-limited.

### `GET /POST /PATCH /DELETE /api/account/scheduled-reports`

A security summary emailed daily, weekly or monthly. Session or API key. Paid
plans: creating or editing a schedule needs an active paid plan (a lapsed
subscription doesn't count). `GET`, `DELETE` and pausing (`PATCH` with only
`"enabled": false`) work on any plan, so a lapsed account can still see and
clear what it set up; its schedules aren't sent while the plan is inactive.

- `GET` returns `{ "reports": [...] }`, newest first.
- `POST { "frequency", "recipients", "format"?, "targetUrl"? }` creates one
  (`201`, the stored row). `frequency` is `daily`, `weekly` or `monthly`;
  `recipients` is at least one email address; `targetUrl` is one monitored site,
  or `null` (the default) for every site.
- `PATCH { "id", "enabled"?, "frequency"?, "format"?, "recipients"? }` changes one.
- `DELETE { "id" }` removes one.

`format` decides how the same per-site rows (score, finding counts by severity,
last scan date) arrive:

| `format` | Delivered as |
|---|---|
| `pdf` (default) | A PDF attachment, with the headline figures in the email body |
| `csv` | CSV in the email body |
| `json` | JSON in the email body |

If a PDF can't be generated when the report is sent, that email carries the
same figures as CSV and says so; the stored format stays `pdf`. Counts are the
open findings in each site's latest completed scan: false positives and
accepted or snoozed risks are left out, as on the dashboard. A site with no
completed scan, or a scan with no stored results, is listed as having no
results rather than as clean.

An hourly job sends each report once its `next_due` has passed. A report is
recorded as sent only after at least one recipient was actually emailed; if
none was (or a database read failed while building it), it stays due and the
next run tries again. A report with no monitored sites is skipped.

```bash
curl -X POST https://www.hebridescyber.co.uk/api/account/scheduled-reports \
  -H "Authorization: Bearer $HEBRIDES_CYBER_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"frequency":"weekly","recipients":["security@example.com"]}'
```

`400` for any other `format` or an invalid field; `403 { "code":
"plan_required" }` below an active paid plan; `500` when the plan couldn't be
checked; `503` while the feature isn't available on the account's database yet.

### `GET /api/v1/targets/{host}/trend`

Score history for every completed scan of `host` you own, oldest first — the
same data the dashboard's score trend chart renders, exposed programmatically.
`host` is a bare hostname (`example.com`, not a full URL), matched against the
hostname of each stored `target_url` rather than an exact string match, since
two scans of "the same" site aren't guaranteed byte-identical URLs.

| Query param | Default | Notes |
|-------------|---------|-------|
| `limit` | 20 | Max 100 |

```json
{
  "host": "example.com",
  "points": [
    { "date": "2026-07-20T09:02:11Z", "score": 61 },
    { "date": "2026-07-27T09:03:02Z", "score": 68 },
    { "date": "2026-08-03T09:01:47Z", "score": 72 }
  ],
  "count": 3
}
```

An empty `points` array means no completed scans of that host exist yet on
this account — not an error.

### `POST /api/dmarc/ingest` — DMARC aggregate (RUA) reports

Receives one DMARC aggregate report (E-66). Unlike the endpoints above this is
**not** authenticated by your API key or session — it's called by a mail /
forwarding provider (a robot, with no session), so it's authenticated by a
**per-owner ingest token**. Generate the token and the full URL from
**Dashboard → Assets → DMARC reports** (or `POST /api/account/dmarc-ingest-token`),
then set it as the destination your DMARC record's `rua=` mailbox forwards to.

- Auth: `?token=<ingest-token>` query parameter, or `Authorization: Bearer <ingest-token>`.
- Body: the raw report — gzip'd XML (the usual case) or plain XML. Max 10 MB.
- Rate-limited per IP (60/hour).

```bash
curl -X POST "https://www.hebridescyber.co.uk/api/dmarc/ingest?token=dmarc_..." \
  --data-binary @report.xml.gz
```

```json
{ "accepted": true, "domain": "example.com", "org": "google.com", "total": 55, "passing": 42, "failing": 13 }
```

Re-POSTing the same report (same org + domain + report id) is idempotent.
`400` = not a parseable DMARC aggregate report; `401` = bad/missing token;
`503` = report storage not enabled on this deployment yet. Read your stored
reports back with `GET /api/dmarc/reports` (session or API key).

---

## Webhooks

Get a signed `POST` when a scan completes, fails or finds something new, or when
a Threat Watch exposure opens, changes or resolves, instead of polling. Register one from **Dashboard → Integrations → Webhooks** — this is
the one part of the API that isn't itself an API-key-authenticated endpoint,
since minting a webhook is a write to your account, gated to a logged-in
session the same way creating an API key is.

### Payload

```json
{
  "event": "scan.completed",
  "sent_at": "2026-08-16T14:02:11.000Z",
  "data": { "...": "the exact same shape GET /api/v1/scans/{id} returns" }
}
```

`data` is a full scan report — same fields, same `new`/`unchanged`/`null`
finding-status semantics documented above.

### Events

Each webhook subscribes to one or more events, set when you add it and
changeable per webhook (`PATCH /api/webhooks { id, events }`, audited as
`webhook.events_changed`). Existing webhooks are subscribed to
`scan.completed` only.

| Event | When | Plan |
|---|---|---|
| `scan.completed` | A scan finishes | Any plan with webhooks |
| `scan.failed` | A scan has failed for good, after any retries | Any plan with webhooks |
| `findings.new` | A finished scan found something the scan before it didn't | Any plan with webhooks |
| `threat.published` | The public threat list has something new for a saved search you send to webhooks. It says what was published, not that you're affected | Pro and up |
| `threat.exposure.opened` | Threat Watch finds an asset Exposed or Possibly exposed | Pro and up |
| `threat.exposure.changed` | Its verdict or status changes (an upgrade from Possibly exposed to Exposed, assigned work, a recorded patch) | Pro and up |
| `threat.exposure.resolved` | It is verified fixed or no longer seen | Pro and up |

`scan.failed` is sent once per scan, even while your failure emails are off or
held back. It isn't sent for a scan you cancelled, or for a check of one
finding. `reason` is a fixed word and `message` says it in plain words.
`scan_id` is `null` when the scan never got as far as having one:

```json
{
  "id": "evt_8c2d…",
  "event": "scan.failed",
  "created_at": "2026-12-26T09:12:44.000Z",
  "sent_at": "2026-12-26T09:20:02.000Z",
  "data": {
    "scan_id": "b3f1c2d4-…",
    "target_url": "https://www.example.com",
    "reason": "unreachable",
    "message": "We couldn't find this site's address. Check the domain is spelled correctly and its DNS is working, then run the scan again.",
    "links": { "scan": "https://www.hebridescyber.co.uk/dashboard/scans/b3f1c2d4-…" }
  }
}
```

`findings.new` is one event per scan, with the new findings worst first. It
isn't sent for a site's first scan, which has nothing to compare with, and
leaves out findings you've already accepted, snoozed or marked a false positive.
It also leaves out anything we'd already found on the site that the scan before
missed, because that was a lighter scan or a check didn't finish. So
`new_finding_count` here can be lower than in the scan's own report.
It lists at most 50, fewer when their text is long; `new_finding_count` has them all and `truncated` says when
some were left out. Read the scan for the detail and the fix:

```json
{
  "id": "evt_1a7f…",
  "event": "findings.new",
  "created_at": "2026-12-26T09:12:44.000Z",
  "sent_at": "2026-12-26T09:20:02.000Z",
  "data": {
    "scan_id": "b3f1c2d4-…",
    "target_url": "https://www.example.com",
    "score": 71,
    "new_finding_count": 1,
    "findings": [{ "check_id": "webapp.vulnerable-js:jquery", "severity": "high", "title": "Old jQuery", "cve_ids": ["CVE-2020-11022"] }],
    "truncated": false,
    "links": { "scan": "https://www.hebridescyber.co.uk/dashboard/scans/b3f1c2d4-…" }
  }
}
```

A Threat Watch event looks like this. It carries no exploit or payload
detail, only what the dashboard shows:

```json
{
  "id": "evt_3f1a9c0e5b7d2a4c6e8f0a1b3c5d7e9f",
  "event": "threat.exposure.changed",
  "created_at": "2026-12-15T09:12:44.000Z",
  "sent_at": "2026-12-15T09:13:02.000Z",
  "data": {
    "threat": { "slug": "nemesiis", "name": "NemesIIS", "severity": "critical", "kev": true, "cves": ["CVE-2026-0001"] },
    "exposure": {
      "id": "6b0e…",
      "asset": { "kind": "web_host", "label": "shop.example.com" },
      "verdict": "exposed",
      "confidence": "high",
      "reason": "version_in_range",
      "reason_text": "Exposed: we saw Microsoft IIS 10.0, a version the fix doesn't cover.",
      "status": "open",
      "previous_verdict": "possibly_exposed",
      "first_seen_at": "2026-12-14T08:00:00.000Z",
      "last_changed_at": "2026-12-15T09:12:44.000Z"
    },
    "links": { "exposure": "https://www.hebridescyber.co.uk/dashboard/threats/nemesiis" }
  }
}
```

`previous_verdict` and `previous_status` appear on `changed` events only.

### Slack and Microsoft Teams channels

Register a Slack or Teams link and the same events arrive as a readable message
in that channel instead of the JSON above, without the `hc-` headers. Both need
Pro and up. A chat link is the key to its channel, so it is never shown back in
full.

### Testing a webhook

**Send test** (`POST /api/webhooks/test { id }` from a session, up to 20 an
hour) sends `"event": "webhook.test"` with empty `data`, signed as usual, and
says whether your endpoint accepted it.

### Headers

| Header | Value |
|---|---|
| `hc-signature` | `t=…,v1=…`, verified below |
| `hc-event` | The event name |
| `hc-event-id` | The event: the same for every endpoint and every attempt. **Deduplicate on this.** |
| `hc-delivery-id` | This delivery to this endpoint: the same across its retries and a manual Redeliver |

### Verifying the signature

Every request carries an `hc-signature` header:

```
hc-signature: t=1755349331,v1=8f3a1c2e9b7d4f6a1c8e2b9d4f7a1c8e2b9d4f7a1c8e2b9d4f7a1c8e2b9d4f7a
```

`t` is a Unix timestamp (seconds); `v1` is `HMAC-SHA256(secret, "{t}.{raw body}")`,
hex-encoded. Verify using the **raw, unparsed** request body — signing a
re-serialized JSON object will not match, since key order/whitespace can
differ from what was actually sent.

**Node.js:**

```js
const crypto = require("node:crypto");

function verify(secret, rawBody, header, toleranceSeconds = 300) {
  const match = /^t=(\d+),v1=([0-9a-f]+)$/.exec(header);
  if (!match) return false;
  const [, tsStr, providedSig] = match;
  const timestamp = Number(tsStr);
  if (Math.abs(Date.now() / 1000 - timestamp) > toleranceSeconds) return false;

  const expected = crypto.createHmac("sha256", secret)
    .update(`${timestamp}.${rawBody}`)
    .digest("hex");

  const a = Buffer.from(expected);
  const b = Buffer.from(providedSig);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

**Python:**

```python
import hmac, hashlib, time, re

def verify(secret: str, raw_body: bytes, header: str, tolerance_seconds: int = 300) -> bool:
    match = re.match(r"^t=(\d+),v1=([0-9a-f]+)$", header)
    if not match:
        return False
    timestamp, provided_sig = int(match[1]), match[2]
    if abs(time.time() - timestamp) > tolerance_seconds:
        return False

    expected = hmac.new(
        secret.encode(), f"{timestamp}.".encode() + raw_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, provided_sig)
```

Checking the timestamp matters as much as checking the signature — without it,
a captured request/signature pair could be replayed indefinitely. Reject
anything older than a few minutes.

### Replacing the secret

A webhook's secret can be replaced without missing an event: **Dashboard →
Integrations → Webhooks → New secret**.

1. **New secret** shows a new secret, once. Events are still signed with the
   old one.
2. Set your endpoint to accept a request that verifies with either secret.
3. **Send test with the new secret** sends a `webhook.test` signed with it.
4. **Switch to the new secret** signs everything from then on with the new one,
   retries included, and forgets the old one. Then take the old secret out of
   your endpoint.

If the old secret has leaked, switch straight away: your endpoint refuses our
events until it has the new one. `hc-signature` always holds one signature.
From a session: `POST /api/webhooks/secret { id, step }`, where `step` is
`prepare`, `switch` or `cancel`, and `POST /api/webhooks/test { id, new_secret: true }`.

### Delivery and failure handling

- Your endpoint must be `https://` and return a `2xx` status within 8 seconds.
  Redirects are not followed, and the address is re-checked against private
  and metadata ranges on every attempt.
- `scan.completed` is sent as the scan finishes: on failure, one retry follows
  after ~2 seconds. If that fails too, it joins the queue below as its first
  failed attempt and is sent again with the same `hc-delivery-id` and
  `hc-event-id`. The report is read again each time, so a retry has the
  decisions made on its findings since. If the scan is deleted first, the
  delivery is marked dead.
- Every other event is queued and sent by a worker that runs about every 10
  minutes, so it isn't real time: when that worker is late, delivery can take
  several hours. A failed attempt becomes due
  again after 1, 5, 30, 120 and 720 minutes and goes out on the worker's next
  run after that. After the sixth failed attempt the delivery is marked dead (audited as
  `webhook_delivery.dead`). A queued event goes to each endpoint once:
  in rare cases (a worker stopped between sending and recording the result)
  it can arrive twice with the same `hc-event-id`, so deduplicate on it.
- **Dashboard → Integrations → Webhooks → Deliveries** lists the last 30 days
  of queued deliveries, with a failed-only filter. A `scan.completed` is listed
  only if it had to be queued. **Redeliver** puts one
  back in the queue for the next run (audited as `webhook_delivery.redelivered`), keeping its
  `hc-delivery-id` and `hc-event-id`. From a session:
  `GET /api/webhooks/deliveries?webhook_id=&status=pending|succeeded|dead`
  returns `{ deliveries }` (at most 100, newest first), and
  `POST /api/webhooks/deliveries { id }` answers `202`.
- After 20 consecutive failed deliveries, the webhook is automatically
  disabled (visible in **Dashboard → Integrations → Webhooks**) rather than retried forever
  against a dead or mistyped endpoint. Its queued deliveries are then marked
  dead. We email you once when this happens, and the page shows why the last
  delivery failed. **Test and turn back on** starts it again once a test gets
  through (audited as `webhook.turned_on`).

---

## CI/CD

### Any CI system

The supported route is the scan-gate script and templates served by the app,
documented for customers at **https://www.hebridescyber.co.uk/docs/ci**
(source: `public/ci/`, page `src/app/docs/ci/page.tsx`):

- `public/ci/hebrides-scan.sh` — POSIX `sh` + `curl` + `jq`. Queues a scan
  (`POST /api/v1/scans`), polls `GET /api/v1/scans/{id}`, writes the result to
  `hebrides-scan.json` and optionally a JUnit report. Same gate as the packaged
  Action: it fails only on findings that are **new** since the previous scan,
  at or above `HEBRIDES_FAIL_ON` (default `high`), and **not triaged**; the
  first scan of a target sets the baseline and passes. Exit codes: `0` pass,
  `1` blocked, `2` could not scan (never treated as a pass). The API key is
  passed to curl on stdin, never on its command line. While it waits, a lost
  connection, a `5xx`, a `429` or an answer that isn't JSON is tried again; 12
  in a row is `2`. The packaged Action does the same.
- Templates: `github-actions.yml`, `gitlab-ci.yml`, `azure-pipelines.yml`,
  `bitbucket-pipelines.yml`, `jenkinsfile.groovy`. Each runs the script from
  the customer's own repository (they keep a reviewed copy rather than
  downloading it on every run) and takes the key from the CI system's secret
  store.

Tests: `src/lib/ciScanScript.test.ts` runs the real script under dash and bash
against a stand-in API; `src/lib/ciTemplates.test.ts` keeps the templates
consistent with it; `tests/e2e/ci-docs.spec.ts` checks the page and downloads.

**Gate on new findings, not totals.** Gating on every finding red-lines a
pipeline on its first run and the check gets disabled the same day.

### GitHub Actions (packaged action)

```yaml
      - uses: andrew-barvas/hebrides-cyber/action@master
        id: scan
        with:
          api-key: ${{ secrets.HEBRIDES_CYBER_API_KEY }}
          target-url: https://staging.example.com
          fail-on: high
          github-token: ${{ secrets.GITHUB_TOKEN }} # optional: one comment on the pull request
```

It ends with the script's exit codes (`1` new findings, `2` could not check)
and a `result` output of `passed`, `findings` or `error`. `on-error: warn` lets
a build go on when our service couldn't be reached; new findings and wrong
settings always fail. `sarif-file` writes the findings for GitHub code scanning.

Outputs `score`, `report-url`, `new-finding-count`, `compared-to-previous-scan`;
`mode: dependencies` runs the pull-request dependency check (see
`POST /api/v1/dependency-diff`), and `mode: parts-list` sends the build's SBOM
(see `/api/v1/software-lists`). See [`action/README.md`](../../action/README.md).
**Don't point customers at it yet:** it runs whatever is on `master`, has no
version tag, and other accounts can only `uses:` it while this repository is
public. Until `action/` has its own public repository, use the GitHub Actions
template on `/docs/ci`.

`src/lib/githubActionApi.test.ts` runs the Action against the real scan,
dependency and parts list routes, so renaming a field it reads fails our build, not a
customer's.

---

## Errors

| Status | Meaning |
|--------|---------|
| `400` | Missing/invalid `target_url`, or it failed the SSRF check |
| `401` | Missing, malformed, revoked, or unknown API key, or a key used from an address outside its IP allowlist |
| `402` | Free-tier scan limit used up — `{ "code": "free_tier_exhausted" }`. Subscribe to a plan to run more; admin accounts are exempt |
| `403` | Domain not verified for this account, or scan belongs to someone else; `{ "code": "insufficient_scope" }` for a key without the scope the route needs; `{ "code": "plan_required" }` when the account's plan doesn't include the route |
| `404` | Scan not found |
| `409`, `422`, `503` | From `POST /api/v1/scans` with an `Idempotency-Key`: see "Retrying safely" there |
| `429` | Rate limit exceeded — see the `Retry-After` header |
| `500` | Could not queue the scan (e.g. a transient database error) — nothing was created, retry the `POST` |

All errors return `{ "error": "..." }`.

A scan that fails **after** being queued doesn't show up as an error from
`POST` — it queued successfully. Check for it via `GET /api/v1/scans/{id}`
returning `"status": "failed"`, or subscribe a webhook to `scan.failed`.

## Rate limits

Enforced per account. On `429`, back off for the seconds given in
`Retry-After`/`retry_after_seconds` rather than retrying immediately.

## `GET /api/pulse`

The estate summary at the top of the Overview: the caller's own account, or with `?account=<owner id>` one whose team they're on (session only; `shared: true`, without uptime, tests or devices). Every plan, 300 an hour. Answers `sites`, `findings`, `certificates`, `uptime`, `threats` and `tests` counts, `change` (`found` and `fixed` in the last 7 days, with the newest 20 as `events`), `timeToFix` (median days over 90 days, overall and by severity, each with its number of `cases`), `assets` (`known`, and `byKind`), `attention` (what needs a person, most urgent first: `{ key, count, text, href }`), `couldNotCheck` and `generatedAt`. A section is `null` when the account doesn't use it, or when it couldn't be read, in which case `couldNotCheck` names it. `findings.complete: false` means the counts are minimums. What each number counts: [`PULSE.md`](PULSE.md). `trend` is the oldest whole count of open findings from the last 30 days (`since`, `open`, `critical`), or null until there is a week of them. `findings.accepted` counts those accepted rather than fixed, which aren't in `open`. `tags` lists the account's tags (empty without the asset register); `?tag=<tag id>` or `?tag=none` counts only what carries that tag or none, with `filtered: true`, no `tests` and no `trend`. A tag that isn't the account's is a `404`.

`GET /api/pulse/summary-pdf` gives the same figures on one page as a PDF, with what changed over 30 days. 30 an hour.

## `GET /api/estate/changes`

Session-authenticated (the dashboard's own route, like `/api/findings`). `days` is 7, 30 or 90 (default 30). Answers what changed across every site you monitor in that window: `opened`, `fixed` and `openNow` finding counts by severity (critical, high, medium, low, total), `newHosts` (hostnames first seen in the window), the `hosts` with the most change, and up to ten `notableOpened` critical and high findings. Active false positives are left out; accepted and snoozed findings still count. A finding that was fixed and came back keeps its original first-seen date, so it appears in `openNow`, not `opened`. Before finding history exists the response is `{ "available": false }`.


## `GET /api/estate/history`

What changed on your sites from one scan to the next. `days` is 7, 30 or 90 (default 30). `changes`, newest first: `site`, `at`, `kind` (`host`, `certificate`, `dns`, `software` or `port`) and `text`. `gaps` lists scans that couldn't check something they had checked before: that is not "no change". `truncated` is true when only the newest 300 scans were read, and `since` is then the oldest of them. Session or API key; your own data; no plan gate.

## `GET /api/estate/map`

Every known host for your account, grouped by registrable domain: `web` (the newest httpx record's status, title and server, or `null` when never probed), `certificate` (expiry, days left and issuer from the newest scan of that host, or `null`), `exposedPorts` (from open `network-exposure.open-port:*` findings), `openFindings` by severity (false positives left out) and `scanId` (its newest report). `totals` counts hosts, hosts answering on the web, certificates expiring within 30 days and hosts with critical or high issues. Session or API key; your own data; no plan gate.

## Lookout reports (`/api/lookout/reports`)

Session-authenticated, the customer's own reports only. `GET /api/lookout/reports` lists published reports, newest first; drafts are never returned. `GET /api/lookout/reports/{id}` returns the report and its included items in priority order (another customer's report or a draft answers 404). `POST /api/lookout/reports/{id}` with `{ "action": "acknowledge" }` records "I've read this report" once; it does not accept any risk. Admins write reports through `/api/admin/lookout/reports` (admin panel, "Lookout reports" tab). `GET /api/lookout/report-pdf?id={id}` downloads the report as a dated PDF (`lookout-report-<period end>.pdf`) with the estate gallery, up to 12 screenshots from the latest scan by the period's end; it is rate-limited because each call renders a PDF. The report's `GET` also returns `galleryScanId`, the scan those screenshots come from. It also returns `lookalikes` (`available`, `newInPeriod` with each lookalike domain, the domain it imitates, how it differs and when our weekly sweep spotted it, and `totalKnown`); the PDF and new drafts' summaries include the same. It also returns `breaches` (`available`, and per site either `checked` with the breach count and each breach's name, date, address count and data types, or `not_verified`); the section is left out while `HIBP_API_KEY` isn't set, and individual addresses are never stored or shown. Admins preview any report, drafts marked DRAFT, at `/api/admin/lookout/report-pdf?id={id}`.

`GET /api/lookout/report-docx?id={id}` returns the same published report as a Word file, with the same access rules and rate limit as the PDF.

### `GET /POST /api/lookout/contacts`, `PUT /DELETE /api/lookout/contacts/{id}`

Who we contact at your organisation. Logged-in session only, your own account's contacts only.

- `GET` → `{ "contacts": [], "limit": 10 }`, the call list first.
- `POST { "name", "role", "email", "phone", "gets_reports", "urgent_order" }` → `201 { "contact" }`. A contact needs an email address or a phone number. `gets_reports` needs an email address: they are told when a report is published, with nothing from the report in the email. `urgent_order` (1 to 10, or `null`) needs a phone number: it is the order we ring people about something urgent, not a promise of when. `409` when someone else has that place.
- `PUT /{id}` replaces a contact with what you send. `DELETE /{id}` removes it (`204`). Another account's contact is `404`.
- 60 changes an hour, then `429`.

A contact gets no access to the account.

**Admin report routes** (admin session only):

- `GET /api/admin/lookout/reports?customer=<email or user id>` lists up to 100 reports, newest first; each row carries `customer_email`.
- `POST /api/admin/lookout/reports { "customer", "period_days" }` creates a draft prefilled from the customer's estate ranking and the period's drift. `customer` is the customer's **sign-up email** (exact, case-insensitive match) or **user id**. Unknown email: `404` ("No account uses …"); neither an email nor an id: `400`; more than one account matches: use the user id.
- `GET /api/admin/lookout/reports/{id}` returns the report, its items and the customer's `contacts` (call list first; `null` if they couldn't be read). `PATCH` takes `summary`, `items` (`id`, `included`, `priority`, `analyst_note`, `business_impact`, `fix_owner`) and `status` (`published` or `draft`). A published report can go back to draft until the customer acknowledges it; after that it is frozen. Publishing emails the account owner and every contact with `gets_reports` that a report is ready, and the answer's `notice` says how that went: `{ "owner": true, "contacts": { "sent", "failed" } }`. A failed email never stops a report being published.
- `GET /api/admin/lookout/report-pdf?id={id}` previews any report as PDF, drafts included and marked DRAFT.

## Device agent (`/api/agent/*`)

The device patch-audit agent (`agent/` at the repo root) and the dashboard's
Cyber Essentials → Devices page. Pro and above for now
(`src/lib/deviceAgent/access.ts`; which plan it belongs to is an open owner
decision).

### `POST /api/agent/inventory`

Called by the agent, authenticated by its **device token** (`Authorization:
Bearer hcd_…`), never a session or API key. The body is the inventory in
`agent/internal/inventory/inventory.go`: OS, installed software (up to 5,000),
pending updates (up to 1,000), Windows hotfixes, and the `software_checked` /
`pending_updates_checked` flags. Every field is validated
(`inventorySchema.ts`: lengths, enums, `YYYY-MM-DD` dates, no control
characters); unknown keys are dropped.

- `200 { device_id, patch_status, summary, new_token? }`: `patch_status` is `passes`,
  `at_risk`, `fails` or `unknown` for the Cyber Essentials 14-day rule.
- `new_token` comes only when the request had `Agent-Token-Renewal: 1`. It
  replaces the token that was sent, which keeps working until the new one is first
  used, and for an hour after that. Without the header the token doesn't change.
- `401` missing, malformed, unknown, revoked, replaced or expired token (all the
  same answer). A token expires after 30 days without an accepted report.
- `403` the account's plan doesn't include device reporting.
- `400` a field failed validation (`"software.0.name: must be 200 characters or fewer"`);
  `413` body over 2 MB; `415` not `application/json`.
- `429` with `Retry-After`: 600 requests an hour per IP, 12 an hour per token
  and 24 per device.
- `503` before migration 086, or when the plan couldn't be read.

### `GET /api/agent/history`

The account's devices counted by status for each day, oldest first. `days` is 30 (the default) or 90. Session only,
Pro and above. Days before we began keeping a record aren't listed.

### `GET /POST /DELETE /api/agent/devices`

Session only (`403` with an API key).

- `GET` returns `{ devices: [...], enabled }`. Each device has its name, token
  prefix, hostname, OS, last report, `status` (`passes`, `at_risk`, `fails`,
  `unknown`, `stale` after 7 days without a report, `never_reported`,
  `token_expired`, `revoked`), a `token_notice` (`expired`, `reused`,
  `not_renewing` or `null`), the stored `evaluation` (overdue and due-soon items with the date
  each 14-day window runs from, and what evidence is missing) and the latest
  CVE and end-of-life `match` (first 25 CVEs, the count, coverage). Never the
  token hash. Before migration 086: `{ devices: [], enabled: false }`.
- `POST { "name": "Reception PC" }` (1–80 characters) answers `201` with
  `token`, shown once and stored only as a SHA-256 hash. At most 250 active
  devices. Audited as `agent_device.created`.
- `DELETE { "id": "<uuid>" }` revokes the device's token (`404` if it isn't
  yours or is already revoked). Audited as `agent_device.revoked`.

## Suppliers (`/api/suppliers`)

The supplier register on `/dashboard/suppliers` (`src/lib/suppliers/`, migration 220). Logged-in session only, Pro and up; `403 plan_required` below that.

- `GET /api/suppliers` returns `{ suppliers, enabled }`, up to 500. `next_review_on` is worked out from `last_reviewed_on` and `review_every_months`.
- `POST /api/suppliers { name, service?, reaches?, importance?, contract_terms?, certificates?, notes?, last_reviewed_on?, review_every_months? }` returns `201 { supplier }`. `reaches` is any of `personal_data`, `payment_data`, `business_data`, `systems` and `premises`; `importance` is `high`, `medium` or `low`; `certificates` is up to ten `{ name, expiresOn }`. `409` at 500 suppliers, `429` after 300 in an hour.
- `PATCH /api/suppliers/{id}` takes the same fields and changes only those sent; `null` clears one. `DELETE` removes it.

## Word questionnaires (`POST /api/questionnaires/{id}/fill`)

`{ dataUrl }` is the Word file the questionnaire came from. The answer is the same file with the accepted answers written in. Logged-in session only, Pro and up. `400` when it didn't come from a Word file, nothing is accepted yet, or the file no longer holds the same questions. The file isn't stored. 30 an hour.

## Kit Watch (`/api/kit-watch/*`)

Office kit checked against CISA's Known Exploited Vulnerabilities list and
end-of-life dates. Session only (`403` with an API key); Pro and above for now
(`src/lib/kitWatch/tier.ts`; which plan it belongs to is an open owner
decision). Before migration 088 `GET` answers `enabled: false` and writes `503`.

- `GET /api/kit-watch` returns `{ enabled, items, devices, evidence, kevAvailable, catalogue, categories }`.
  Each item has its catalogue entry, `model`, `version`, `checkStatus`
  (`pending`, `checked`, `version_needed`, `model_unknown`, `not_checked`,
  `error`), `checkNote`, `eol` and `alerts`. Each alert has `cveId`,
  `confidence`, `state` (`open`, `overdue` after 14 days, `patched`,
  `patched_late`), `daysOpen`, `daysToPatch`, `patchedOn`, `note`, `why` and
  `steps`. `devices` groups the device agent's computers by OS with their
  known-exploited CVE ids. `evidence` is the Cyber Essentials summary.
- `POST /api/kit-watch { catalogueId | otherName, label?, model?, version?, quantity?, notes? }`
  saves an item and checks it straight away (`201 { item }`). A check that
  can't run is left `pending` for the 6-hourly job. At most 200 items; 120
  saves an hour. Audited as `kit_item.created`.
- `PATCH /api/kit-watch/{id}` changes only the fields sent (`null` or `""`
  clears one); a new catalogue entry, model or version is checked again.
  `DELETE` removes the item and its alerts. Audited as `kit_item.updated` /
  `kit_item.deleted`.
- `PATCH /api/kit-watch/alerts/{id} { patchedOn: "YYYY-MM-DD", note?, version? }`
  records when the fix went in (not in the future, not before the alert); with
  `version` the item is updated and checked again. `{ patchedOn: null }` undoes
  it. Audited as `kit_alert.resolved` / `kit_alert.reopened`.
- Admin: `GET /api/admin/kit-watch` lists free-text items; `PATCH { id, catalogueId }`
  maps one (audited as `kit_item.mapped`).

## Threat Watch (`/api/threats/*`, `/api/admin/threats/*`)

Phase 1 of [`THREAT-WATCH.md`](THREAT-WATCH.md). Session only (`403` with an
API key), every paid plan (`planGate` "basic", `403 { code: "plan_required" }`).
Answers `404` while `THREAT_WATCH_ENABLED` isn't `true`, and
`503 { code: "paused" }` while the board's kill switch is off. Responses are
`Cache-Control: private, no-store`.

- `GET /api/threats` returns `{ threats, check }`: every published threat, newest
  first, from its published snapshot, with live CVE intel (`kevDateAdded`,
  `kevRansomware`, `epss`, `epssPercentile`, `publicExploit`: `yes`,
  `no` or `unknown`). `check` is `{ lastFinishedAt, late, failed }`: when the
  check of customers' systems last finished, whether that is over 12 hours
  ago, and whether the latest attempt had a problem; `null` if unknown.
- `GET /api/threats/{slug}` returns `{ threat, check }`; `404` for a draft,
  retired or unknown slug.
- Admin (work whether or not the flag is on): `GET /POST /api/admin/threats`
  (list with kill switches; create a draft), `GET /PUT /api/admin/threats/{id}`,
  `POST /api/admin/threats/{id}/publish { changeNote? }` (`400` with the
  reasons when not ready, `409` on a concurrent publish),
  `POST /api/admin/threats/{id}/retire { reason? }`,
  `GET /api/admin/threats/{id}/dry-run` (counts only) and
  `PATCH /api/admin/threats/switches { name, disabled }`. Audited as
  `threat.drafted`, `threat.published`, `threat.updated`, `threat.retired`,
  and `admin.tool_disabled`/`admin.tool_enabled` for the switches.

### Fix tracker (sessions)

Phase 5. Session only, Pro and up on the plan of the account that owns the
exposure (`403 { code: "plan_required" }`). An exposure the caller can't see is
`404`. Anyone on the account can read; the owner, a team admin or a developer
can change things (`403` otherwise).

- `GET /api/threats/exposures/{id}` returns `{ tracker }`: status and the moves
  allowed next, assignee, dates, deadline, timeline, history, risk, checklist
  and the latest recheck.
- `PATCH /api/threats/exposures/{id}` with any of `{ status, assignee,
  patched_at }` returns `{ tracker }`. A move the status rules refuse, or a
  concurrent change, is `409`.
- `POST /api/threats/exposures/{id}/risk`: `{ action: "request", reason, until }`,
  `{ action: "approve", confirmation? }` or `{ action: "reject", note? }`, returning
  `{ status }`. Approving takes the owner or a team admin who didn't ask; an
  account with no team types the confirmation. 90 days at most. An accepted
  risk never counts as fixed.
  `{ action: "request_not_affected", justification, detail }` asks to mark the
  asset not affected (phase 7b): the owner or a team admin asks, with one of
  `component_not_present`, `vulnerable_code_not_present`,
  `vulnerable_code_not_in_execute_path`,
  `vulnerable_code_cannot_be_controlled_by_adversary` or
  `inline_mitigations_already_exist` and 10 to 1,000 characters on why.
  `approve` and `reject` then decide it. Approving takes a second person
  (`409 { code: "same_person" }`) unless nobody else on the account could
  approve (no team admin), worked out from the team at the time: then whoever
  asked may approve it, with no typed confirmation. A self-approved statement
  says so in the audit entry (`self_approved: true`), on the tracker
  (`risk.statement.selfApproved`) and in the VEX export's `detail`. An
  approved statement has no end date; new Exposed evidence reopens it.
  "Not affected" is never counted as fixed. Audited as
  `threat_risk.not_affected_requested`, `..._approved`, `..._rejected` and
  `..._reopened`.
- `POST /api/threats/exposures/{id}/ticket` makes a ticket in the account's
  Jira or Linear (phase 7b) and returns `201 { created: true, issueKey,
  issueUrl }`, or `200 { created: false, ... }` for the one it already has.
  `409` with `code` `no_integration`, `integration_incomplete` or
  `nothing_open`; `502` with `tracker_unreachable` or `tracker_refused`. When
  the fix is verified, the ticket is closed with a comment if the account has
  auto-close on (Settings, ticket integration). When the ticket is resolved in the tracker,
  the next Threat Watch run asks for a recheck (same limits as below); the
  exposure stays open until the recheck shows it fixed. Audited as
  `threat_ticket.created`, `threat_ticket.resolved` and `threat_ticket.closed`.
- `POST /api/threats/exposures/{id}/notes { body }` returns `201 { id }`, and
  `DELETE { id }` removes one you wrote yourself. 2,000 characters at most.
  `GET /api/threats/exposures/{id}` lists them. A note changes nothing else: not
  the status, the deadline or the verdict.
- `PUT /api/threats/exposures/{id}/checklist { position, done }` returns
  `{ checklist }`. `409` when the asset was never Exposed.
- `POST /api/threats/exposures/{id}/recheck` returns `202 { recheck, message }`:
  one read of the versions the asset's site shows. Its scan ends as `rechecked`,
  with no score, findings or report. One per asset and ten per
  account an hour (`429` with `Retry-After`); `409` for a device or office kit,
  an unverified domain or a check under way; `503` while the switch is off.
- `GET /api/threats/{slug}/timeline` returns `{ report }`, each asset's dates and
  the times between them, or `null` if it never affected the account.
- `GET /api/threats/ce-evidence` returns `{ evidence }`, the caller's 14-day
  counts for the Cyber Essentials page, or `null`.
- `GET /api/threats`, `/{slug}`, `/{slug}/exposures` and `/{slug}/timeline` take
  `?account=<owner id>` for a team the caller belongs to.

Views, filters and bulk actions (phase 7a). Sessions only, Pro and up on the
plan of the account being looked at, with the same `?account=`:

- `GET /api/threats/exposures` returns `{ exposures, nextCursor, total, groups }`
  across every published threat, with the filters listed under
  `GET /api/v1/threats/exposures` below, plus `group=threat|asset|owner|tag`.
  `total` is `null` when it couldn't be counted.
- `GET /api/threats/exposures/options` returns `{ threats, tags, people,
  viewerId, rights }` for the filter bar. A list that couldn't be read is `null`.
- `POST /api/threats/exposures/bulk`: `{ action: "assign", ids, assignee }`,
  `{ action: "tag_add" | "tag_remove", ids, tag }`,
  `{ action: "request_risk", ids, reason, until }`,
  `{ action: "request_not_affected", ids, justification, detail }`,
  `{ action: "create_ticket", ids }` or
  `{ action: "recheck", ids }`. At most 100 ids, 50 for `create_ticket` and 25
  for `recheck`. Returns `200
  { results: [{ id, ok, changed | error }], changed, failed }`, even when some
  rows were refused.
- `POST /DELETE /api/threats/exposures/{id}/mitigations`: `{ description }`, or
  `{ id }` to remove one. The exposure stays open.
- `GET /POST /api/threats/views` and `PATCH /DELETE /api/threats/views/{id}`:
  saved views `{ name, filters, sort, group, columns, shared, is_default }`.
  Someone else's personal view is `404`.
- `POST /api/threats/tags { name }` and `DELETE /api/threats/tags/{id}`: the
  account owner and team admins.
- `PATCH /api/threats/assets/{id} { criticality?, environment? }`: the account
  owner and team admins; a device's, the account owner only.
- `GET /api/threats/coverage` returns `{ gaps, complete, sources }`, what we can't see. Each of `sources` has `key` (`exploited`, `vendors` or `answers`), `at` (its last run that worked, or null) and `state` (`fresh`, `late` after 12 hours, or `unknown` when we couldn't look).
  A gap's `total` is `null` when it couldn't be read, which isn't none.
- `GET /api/threats/listed` returns `{ list }`: entries on the automatic list
  that name something the account runs. `list` is null while that list is
  switched off, otherwise `{ matches, total, withFix, lastCheckedAt,
  lastCheckFailed, allAssets }`. Each match has the CVE, product, date and up to
  10 `assets`, each with `state`: `behind` (older than the fix, or a version the
  maker lists as affected) or `check`. No match isn't proof of anything.

Reports and trends (phase 7b). Sessions only, Pro and up on the plan of the
account being looked at, with the same `?account=`. One account per report;
the internal report across clients is under "Every client together" below.

- `GET /api/threats/report?view=&format=pdf|csv|json&sections=` returns the
  report as a file, 20 an hour (`429` with `Retry-After`). `view` is a saved
  view's id (leave it out for every exposure); a view the caller can't open is
  `404 { code: "view_missing" }`, one whose filters no longer make sense `409
  { code: "view_broken" }`. `sections` is a comma-separated list of
  `board_summary`, `headline`, `by_threat`, `by_asset`, `overdue`,
  `approvals`, `mitigations`, `coverage`, `trends` and `software`; all but
  `board_summary` and `software` by default. `software` (parts lists) has the
  lists the caller can see; `withoutClients: true` says that any kept for one of
  the account's clients is left out. `board_summary` alone is a one-page PDF. A report
  reads at most 1,000 rows and says when there are more. A part that couldn't
  be read says so (`null` in JSON), never zero. The PDF is drawn on the
  server without a browser. Audited as `threat_report.run`.
- `GET /POST /PATCH /DELETE /api/threats/report/schedules`: scheduled reports
  `{ view_id, sections, format, frequency: "daily" | "weekly" | "monthly",
  recipients }`, with `{ id, ... , enabled? }` to change one and `{ id }` to
  delete one. A schedule needs a saved view, at most 10 per account and 10
  recipients each. Recipients must be the account owner or on its team (`400
  { code: "recipient_not_on_account" }`), and are checked again at every send:
  anyone who has left is skipped. Reading takes anyone on the account;
  changing takes the owner, a team admin or a developer. A report is sent by
  the scheduled-reports job, which runs a few times a day, on its first run
  after it falls due. If its view is deleted it waits until someone chooses
  another. Audited as `threat_report.scheduled` and `threat_report.sent`.
- `GET /api/threats/trends` returns `{ trends }`, the last six months: `month`,
  `partial` (the current month), `opened` (one that comes back counts again),
  `fixed` (confirmed fixes only), `settledOther` (no longer seen or not
  affected; an accepted risk stays open), `fixedInTime`,
  `percentInTime` (`null` with no fixes), `medianTimeToFixMs` and
  `openExposedAtEnd`. A history that can't be read is `500`, never zeros.

### Every client together (sessions)

Phase 6. Session only, Agency or Lookout Assured on the caller's own plan
(`403 { code: "plan_required" }`). Covers the caller's account and every
account whose team they're on; each shows what its own plan includes.

- `GET /api/threats/portfolio` returns `{ portfolio }`: `clientsRead`,
  `threats` and `clients` (`access`, `countsRead`, `overdue`, `cells` by threat
  slug, `totals`). `clientsRead: false` means the clients couldn't be listed
  and are missing. A client with `countsRead: false` couldn't be read, and a
  threat with no cell hasn't been checked yet; neither is a zero.
- `GET /api/threats/portfolio?format=csv` is one row per client and threat, 20 an
  hour (`429` with `Retry-After`). Audited as `threat_portfolio.exported`.
- `GET /api/threats/portfolio?format=pdf` (phase 7b) is the internal
  all-clients report: every account, most in need first, then every threat
  across them. For the agency's own use, so every page says "Internal: lists
  all your clients, not for sending to a client", it carries no white-label
  branding, and its file name starts `internal-`. Same limit and audit as the
  CSV; refused (`500`) when the list of clients couldn't be read.
- `GET /POST /PATCH /DELETE /api/threats/portfolio/schedules`: the internal
  report by email, `{ format: "pdf" | "csv", frequency: "daily" | "weekly" |
  "monthly", recipients }`, `{ id, ..., enabled? }` to change one and `{ id }`
  to delete one; at most 5. Always the caller's own. Recipients must be the
  caller or on their team (`400 { code: "recipient_not_on_account" }`). At
  every send the plan (Agency), the Threat Watch switch, the clients the
  account can see that day and the recipients are checked again; anyone who
  has left the team is skipped. Sent by the scheduled-reports job on its first
  run after it falls due. Audited as `threat_portfolio.scheduled` and
  `threat_portfolio.sent`.
- `GET /api/threats/portfolio/metrics` returns `{ metrics }`: alert and fix times
  per client and overall, for threats open in the last year.

### `/api/v1/threats` (API keys)

Phase 3. An API key with the `threats:read` scope (`threats:write` for the
`PATCH`), on the Agency or Lookout Assured plan. `403 { "code":
"insufficient_scope" }` without the scope, `403 { "code": "plan_required" }`
below Agency, `404` while Threat Watch is off, `503 { "code": "paused" }`
while the board is paused, and 600 requests an hour per account (`429` with
`Retry-After`). Only the caller's own account is ever returned.

- `GET /api/v1/threats?status=affects_me&limit=1..100&cursor=` returns
  `{ threats, next_cursor }`. Each threat: `slug`, `name`, `severity`,
  `summary`, `kev`, `cves` (ids), `version`, `published_at`,
  `version_published_at`, `checks`, `your_status` (`exposed`,
  `possibly_exposed`, `not_seen`, `couldnt_check`, `fixed`, `check_failed`,
  `updated_at`, or `null` before the first check) and `affects_you`.
  `status=affects_me` keeps threats with an Exposed or Possibly exposed asset.
  "Couldn't check" is never counted as clean.
- `GET /api/v1/threats/{slug}` returns `{ threat }`: the summary plus
  `affected`, `fix`, `mitigation`, `disclosed_at`, `cves` with KEV and EPSS
  intel (`kev_date_added`, `kev_ransomware`, `epss`, `epss_percentile`,
  `public_exploit`), `guidance` (`fix`, `after_patch`) and `sources`.
- `GET /api/v1/threats/{slug}/exposures?verdict=&status=&asset_kind=&limit=&cursor=`
  returns `{ exposures, next_cursor }`, newest change first. Each exposure:
  `id`, `asset` (`kind`, `label`), `verdict` (`exposed`, `possibly_exposed`,
  `not_seen`, `error`), `confidence`, `reason`, `reason_text`,
  `confidence_text`, `caveat`, `evidence` (`source`, `observed`, `rule_id`,
  `catalogue_version`, `observed_at`), `status`, `first_seen_at`,
  `last_checked_at`, `last_changed_at`, `check_error`.
- `GET /api/v1/threats/exposures?<filters>&sort=&limit=&cursor=` (phase 7a)
  returns `{ exposures, next_cursor }` across every published threat, the most
  urgent first. The filters are the dashboard's, and an unknown name or value is
  `400`. Give several values separated by commas:

  | Filter | Values |
  |---|---|
  | `threat` | threat slugs |
  | `verdict` | `exposed`, `possibly_exposed`, `not_seen`, `error` |
  | `confidence` | `high`, `medium`, `low` |
  | `status` | `open`, `in_progress`, `mitigated`, `awaiting_validation`, `accepted_risk`, `not_applicable` (an approved "not affected" statement), `resolved` |
  | `asset_kind` | `web_host`, `service`, `device`, `kit_item` |
  | `asset`, `tag` | an asset id; tag ids, or `none` for untagged |
  | `criticality` | `low`, `normal`, `high` |
  | `environment` | the environments, or `none` for not set |
  | `assignee` | `me` (the account the key belongs to), `unassigned` or a user id |
  | `deadline` | `overdue`, `due_soon` (7 days), `on_time` |
  | `kev`, `min_epss` | `yes` or `no`; 0 to 1 |
  | `first_seen_from`, `first_seen_to` | `YYYY-MM-DD`, both included |
  | `q` | the start of the asset's name |

  `sort` is `priority` (the default), `due`, `first_seen` or `asset`. Each
  exposure has the per-threat fields below, plus `threat`, `workflow_status`,
  `mitigated`, `priority` (0 to 100), `priority_reason`, `assignee`, `due_at`,
  `overdue`, `criticality`, `environment` and `tags`. Here `status=` takes the
  `workflow_status` words; on `/{slug}/exposures` it takes the exact `status`.
  Neither a mitigation nor an accepted risk is a fix.
- `PATCH /api/v1/threats/{slug}/exposures/{id}` with any of
  `{ "status": "open" | "in_progress" | "patched_unverified", "assignee": uuid | null, "patched_at": ISO time | null }`
  returns `{ exposure }`. The assignee must be the account owner or a team
  member (`400 { "code": "invalid_assignee" }`); a move the status rules
  refuse, or a concurrent change, is `409` with a `code`; another account's
  exposure is `404`. Accepting a risk stays in the dashboard. Audited as
  `threat_exposure.status_changed` and `threat_exposure.assigned`.
- `GET /api/v1/threats/{slug}/vex` (phase 7b) returns a CycloneDX 1.5 VEX
  document (`application/vnd.cyclonedx+json; version=1.5`) for one published
  threat: one `vulnerabilities` entry per CVE per asset it ever affected or
  couldn't check, each with `analysis.state`. `not_affected` only for an
  approved statement, with its justification mapped to CycloneDX's
  (`component_not_present` and `vulnerable_code_not_present` to `code_not_present`,
  `vulnerable_code_not_in_execute_path` to `code_not_reachable`,
  `vulnerable_code_cannot_be_controlled_by_adversary` to `requires_environment`,
  `inline_mitigations_already_exist` to `protected_by_mitigating_control`,
  with the statement's note as `detail`); `resolved` only for a verified fix; `exploitable`
  for an Exposed asset not yet fixed, including an accepted risk (`response:
  ["will_not_fix"]`); `in_triage` for everything else, including Couldn't
  check. A threat with no CVE uses `HC-THREAT-<slug>`. `404` for an unknown or
  unpublished slug; a read that fails is `500`, never an empty document.

### Alert routes and the audit export (sessions)

- `GET /PUT /api/threats/alert-routes` (account owner, every paid plan, `404`
  while Threat Watch is off). `GET` returns `{ routing, defaults,
  extra_recipients, escalate_first_hours, escalate_second_hours, change_alerts,
  email_responsible, team, plan }`.
  `PUT { channels?, extra_recipients?, escalate_first_hours?,
  escalate_second_hours?, change_alerts?, email_responsible? }`: `channels` is `{ urgent | exposed | possibly:
  { email?, slack?, teams?, webhooks?, siem? } }`, and extra recipients must
  be team members (`400 { "code": "invalid_recipient" }`). A channel the plan
  doesn't include is kept but never sent: email on every paid plan, Slack,
  Teams, webhooks and escalation on Pro and up, SIEM on Agency and up.
  `email_responsible` (Pro and up) also emails the team member responsible for
  each asset. Audited as `threat_alert_route.updated`.
- `GET /api/account/activity?area=&from=&to=&cursor=&account=` →
  `{ events, next_cursor, check }`: the **activity log** on `/account/activity`, 50
  events at a time, newest first. Each has `created_at`, `action`, `area`,
  `what` (the action in words), `who`, `actor`, `actor_email`,
  `resource_type`, `resource_id` and `metadata`. `area` is one of `account`,
  `team`, `keys`, `sites`, `findings`, `assets`, `threats`, `testing`,
  `reports`, `training`. For the account owner, and admins and auditors of its
  team with `?account=<owner id>` (anyone else gets `404`). At most 366 days a
  request (default the last 30); 300 requests an hour. Reading isn't recorded.
  `check` comes with the first page: `{ checked_at, ok, explained }` from the last
  nightly check of the whole log (`explained`: days with a problem already looked
  into), `null` before the first, `"unknown"` if it couldn't be
  read.
  `src/lib/auditCatalogue.ts` lists every action, whether customers see it, and
  which details go out. Web addresses are cut to their site, our staff appear as
  "Hebrides Cyber", and phishing tests are left out, because a member of the
  team could be one of the people tested.
- `GET /api/engagements/{id}/report-pdf?version=board` → the published report as
  a board summary: the summary, counts, what is still open and why it matters,
  without the systems, evidence or fixes. Left out or `full` gives the full
  report; anything else is `400`. Admins preview either with
  `GET /api/admin/engagement-report-pdf?id=&version=`.
- `POST /api/engagements/{id}/pause { reason? }` holds a test, and `DELETE` lifts
  the caller's own side's pause. The account's owner, an admin or an assigned
  tester can pause; a tester can't restart. Signed-in sessions only. Restarting
  extends nothing and authorises nothing.
- `GET /api/engagements/{id}/retests` → `items` also says, for each finding, whether
  the work list has it `marked_fixed`, and whether it has `returned`: a scan saw it
  after a retest passed, so it can be chosen again. `work_read` is `false` when that
  couldn't be read.
- `POST /api/admin/engagement-retests { action: "plan", retestId, plannedFor }`
  sets the date of a waiting retest, or clears it with `null`. It must be in the
  future and inside the customer's permission (`400`), and the retest must still
  be waiting (`409`). The customer is told.
- `GET /api/engagements/{id}/watch` → `{ watch: { <report item id>: { state, at } } }`:
  what the account's own scans have said about each fixed finding since its retest.
  `state` is `back`, `still_reported`, `set_aside`, `not_seen` (with the date of the
  scan), `not_looked`, `unwatched` or `unknown`. Same access as the report. Starts no
  scan.
- `GET /api/admin/engagement-watch?engagementId=` → `{ findings, checks }`, and
  `POST { engagementId, findingId, checkId }` chooses the scan check that watches a
  finding written by hand, or `null` for none. Only a check a scan has reported on
  that system (`400` otherwise). Admins only.
- `GET /api/admin/engagement-schedule` → `{ entries }`: every test and waiting
  retest still to be done, in date order, each with its testers and `issues`, what
  needs sorting out in words. Admins only. Reads only.
- `GET /api/admin/engagement-threats?engagementId=` → `{ leads }`: what Threat
  Watch has open on the systems in scope. Admins and assigned testers. Reads only.
- `GET /api/engagements/{id}/calendar` → the test's dates still to come, as a
  calendar file (`.ics`): testing times, agreed fix dates as a count per day, and
  the last day to ask for a retest. It names no system or finding. `409` when
  there are none. The account's owner and admins, signed-in sessions only.
- `GET /api/engagements/{id}/report-docx?version=board` → the same report as a
  Word file, with the same access rules and versions as the PDF. It says it is a
  copy that can be edited.
- `POST /api/account/two-factor` `{ change: "enabled" | "removed", factorId }`
  records a change to the caller's own two-factor sign-in, if Supabase's list
  of their authenticators agrees (`409` if not). The page sends it after the
  change; a change made without our page isn't recorded.
- `GET /api/account/sessions` lists where the caller is signed in: `{ id, device,
  signed_in, last_active, two_step, current }`. `device` is null until the
  browser first renews the sign-in, within the hour. `DELETE` with `{ session }`
  ends one, and with `{ others: true }` every one but this. The API and the
  database both refuse an ended sign-in from its next request. Signed-in
  sessions only.
- `PATCH /api/team` `{ two_step_days: 0 | 7 | 14 | 30 | null }` is for a team's
  owner, who must have two-factor sign-in themself (`409` if not). That many days
  later, members without a verified authenticator lose access to the team's data
  until they set one up. `null` turns it off. Members who still need it are
  emailed once, when it's turned on. It covers the pages, the API (their API keys
  too), the database's own rules and Threat Watch emails.
- `GET /api/account/audit-export?area=|prefix=threat|webhook|api_key&format=csv|json&from=&to=&cursor=&account=`
  is the same log as a file: all of it, one `area`, or one of the older
  prefixes. The same people, dates and details as above. 5,000 events a request;
  when there are more, `X-Next-Cursor` (`next_cursor` and `truncated` in JSON)
  is the `cursor` for the next part. 20 requests an hour. CSV cells that start
  with `=`, `+`, `-` or `@` are prefixed so a spreadsheet won't run them.
  Audited once per download as `audit_log.exported`. Events recorded without an
  account, which includes many from before this log existed, aren't in either.

### `/api/v1/software-lists` (API keys)

Software parts lists (SBOMs), so a build can send the list of what it ships. Pro
and up, your own account's lists only. `403 { "code": "insufficient_scope" }` or
`{ "code": "plan_required" }`, `404` while Threat Watch is off, `503 { "code":
"paused" }` while it is paused, and `429` with `Retry-After`: 600 requests an
hour, shared with `/api/v1/threats`, and 30 checks an hour, shared with the page.

- `GET` (`threats:read`) returns `{ "lists": [], "limit": 10 }`, by name (`limit` is 50 on the
  Agency plan).
- `POST { "name", "sbom" }` (`software:write`) returns `201 { "list" }`. `sbom` is
  the CycloneDX or SPDX 2 document itself, as JSON. The request can be up to 11 MB
  (`413` past that, in plain text) and 2,000 parts are checked. Only each part's
  registry, name and version are kept. The same name replaces the list. A file
  that can't be read is a `400` that says why; an eleventh list is
  `400 { "code": "list_limit" }`.

```bash
npm sbom --package-lock-only --sbom-format cyclonedx > sbom.json
jq '{name: "Web shop", sbom: .}' sbom.json |
  curl -X POST https://www.hebridescyber.co.uk/api/v1/software-lists \
    -H "Authorization: Bearer $HEBRIDES_CYBER_API_KEY" \
    -H "Content-Type: application/json" --data-binary @-
```

```json
{
  "list": {
    "id": "…", "name": "Web shop", "format": "cyclonedx",
    "status": "checked",
    "checked_at": "2026-12-28T10:00:00.000Z", "check_failed_at": null, "updated_at": "2026-12-28T10:00:00.000Z",
    "parts": {
      "total": 412, "checked": 398, "couldnt_check": 14,
      "couldnt_check_reasons": { "no_package_url": 12, "no_version": 2, "unsupported_source": 0, "over_limit": 0 }
    },
    "flaws": { "total": 3, "critical": 0, "high": 1, "medium": 2, "low": 0, "unknown_severity": 0, "exploited": 1, "set_aside": 0 },
    "affected": [
      {
        "ecosystem": "npm", "name": "lodash", "version": "4.17.0", "fixed_version": "4.17.21",
        "flaws": [{ "id": "GHSA-…", "cve_ids": ["CVE-…"], "severity": "high", "exploited": true, "summary": "…", "not_affected": null }]
      }
    ]
  }
}
```

**Read `status` before the counts.** The list is saved, with a `201`, even when
the check fails: `status` is then `check_failed`, and `flaws` and `affected` are
`null`, or in a `GET` the last good result with its own `checked_at`.
`not_checked` means no check has finished. `exploited` is `null` when CISA's list
couldn't be read. None of these means clean.

**Flaws you said don't affect you**, on the page, aren't in the counts. They are in
`set_aside` and still under `affected`, where `not_affected` holds your reason and
review date. Once that date passes, or the flaw starts being used in attacks,
`counts` is `true` and it is back in the counts. This covers one exact version,
so a build that ships a new version is asked again.

An exploited flaw found this way is alerted at once, because nobody is looking at
a page. Each is alerted once, however many builds send it.

## Asset register (`/api/asset-register/*`)

Phase 1 of [`ASSET-REGISTER.md`](ASSET-REGISTER.md). Session only (`403` with
an API key), every paid plan; device and office kit rows need Pro and above.
The list and detail routes answer `404` while `ASSET_REGISTER_ENABLED` isn't
`true`. `?account=<owner id>` works on a team's register: device rows are the
owner's alone (`404` to anyone else), and members and auditors are read-only.
Reads are limited to 600 an hour, edits to 120.

- `POST /api/account/cloud-systems` `{ id }` checks one connected cloud account
  now (Agency, session only, 12 an hour) and adds what it has open to the
  internet to the register. Answers `{ status: "read", found, unread }`, where
  `unread` names services that couldn't be read; `{ status: "refused" }` when
  the provider turned the details away; or `{ status: "skipped" }` for an
  account only the daily job can check. `502` means it didn't finish, and
  nothing was removed.
- `GET|POST /api/asset-register/views` and `PATCH|DELETE
  /api/asset-register/views/{id}`: saved views of the register, on the same
  terms as [`/api/findings/views`](#apifindingsviews). A view is `{ name,
  filters, columns, shared?, is_default? }`: `filters` takes the names below
  plus `q` and `sort`, one value each, and `columns` lists those shown beside
  the name. Also `404` while the register is off.
- `GET /api/asset-register` returns `{ assets, nextCursor, summary, kinds, role, readOnly, kindsComplete }`.
  Filters: `kind`, `status` (default active and unknown), `criticality`,
  `environment` (or `none`), `internet_facing` (`yes`/`no`/`unknown`),
  `ownership` (`confirmed`, `ours`, `third_party`, `excluded` or `undecided`),
  `responsible` (`me`, `unassigned` or a user id), `seen_by` (a source kind),
  `last_seen_before` (a date), `q` (name prefix), `sort` (`name`,
  `criticality`, `last_seen`) and `cursor`. 50 rows a page. Each asset has
  its context, `status_reason`, `reappeared_at`, `responsible_label`,
  `seen_by` (live sources) and the effective `internet_facing`
  (`{ value, basis, conflict, evidenceAt }`). `summary` counts by kind and
  the unknown, unassigned and no-criticality-set assets (null if a count
  failed). `kindsComplete: false` means the plan check for devices and kit
  failed and those rows were left out.
  With `format=csv` the same filters return every match as `asset-register.csv`
  (30 an hour). It is the whole list or an error, never part of it: over 20,000
  matches is a `400`, and a failed plan check a `503`. Audited as `asset.exported`
  with the filters used and the count.
  Each website carries `last_test`: `{ on, retestedOn }` for the newest
  published penetration test it was in the scope of, `null` for none with us,
  or `"unread"` when it couldn't be read. Everything else has `null`.
- `GET /api/asset-register/{id}` returns `{ asset, internet_facing, ownership, responsible_label, last_test, sources, events, editable, people, known, role }`:
  the asset, where it was seen, its newest 100 events, the fields the caller
  may change, the team people it can be assigned to, and what its source
  knows now (the estate map host, the device or the kit item). `last_test` also
  has `reference` and `engagementId` for the account's owner, who alone can open
  the test.
- `PATCH /api/asset-register/{id} { criticality?, environment?, internet_facing_manual?, internet_facing_note?, ownership_mark?: "ours" | "third_party" | "excluded", status?: "retired" | "active", responsible_user?, responsible_name?, display_name?, notes? }`
  changes only the fields sent (`null` or `""` clears one). The owner and
  team admins may change everything; developers only the responsible person,
  display name and notes (`403` otherwise). Criticality and environment are
  mirrored onto the host's monitored sites. `ownership_mark` is for websites
  only (`400` otherwise), and `409` when a monitored site would be put off
  limits. Each asset's `ownership` is worked out from the mark and the current
  proof, so `confirmed` can't be sent. Audited as
  `asset.context_changed`, `asset.ownership_changed`, `asset.responsible_changed`, `asset.retired` and
  `asset.reactivated`.
- `GET /api/asset-register/bulk` returns `{ editable, people }`: the fields the
  caller may change and who can be responsible for an asset. `POST
  /api/asset-register/bulk { ids, edit }` makes one change to up to 25 assets
  (`criticality`, `environment`, `status`, `responsible_user`,
  `responsible_name`) and answers `{ results: [{ id, ok, changed?, error? }] }`.
  An id on another account comes back as not found. `403` for members and
  auditors. 200 requests an hour. Audited per asset, as a single edit is.
- `POST /api/asset-register/import { fileName, dataUrl }` reads an .xlsx or .csv
  (up to 5 MB and 5,000 rows) and answers `{ rows, ignored }`: each row with its
  `outcome` (`update`, `add`, `same` or `problem`), `changes` and `reason`, and
  the columns not used. It saves nothing. `POST { rows }` saves up to 25 of
  those rows, comparing them again first, and answers `{ results }`. `403` for
  members and auditors. 30 files and 400 saves an hour. Audited per asset, as
  editing by hand is, and as `kit_item.created` for new office kit.
- `PUT /api/asset-register/site { monitoredTargetId, criticality, environment }`
  is the monitored-sites card's save: the same write as the register, so the
  two always agree. Works with the flag off; owner or team admin.
  `POST /api/asset-register/site { targetUrl }` tells the register a site was
  added or removed.

## Phishing awareness (`/api/phishing/*`, `/api/admin/phishing/*`)

Practice phishing emails for a customer's own staff
(`docs/PHISHING-AWARENESS-DESIGN.md`). Nothing is sent to staff unless
`PHISHING_ENABLED` and a simulation domain are both set; until then the only
email is a test preview to the signed-in engineer's own address.

- `POST /api/phishing/event { token, event: "loaded" | "submitted", webdriver? }`
  is posted by the lesson page once it has rendered. Always `204`, whatever
  happened. It takes no field values: the sign-in box on a form template posts
  only that it was submitted. Test links record nothing. 60 an hour per IP.
- `POST /api/phishing/report-inbound { text }` with header `X-Report-Secret`
  (`PHISHING_REPORT_INBOUND_SECRET`, `503` while unset) is for the inbound-mail
  webhook: every genuine lesson link in a forwarded email counts as that person
  reporting it. Answers `{ recorded }`.
- `POST /api/clock/tick` isn't for customers: the database's scheduler calls it to
  start due jobs (`docs/WORKFLOWS.md`, "The job clock"). It needs
  `X-Clock-Signature` (`JOB_CLOCK_SECRET`, `503` while unset, `401` if wrong or
  over five minutes old).
- Admin only: `GET /api/admin/phishing?customer=` (overview),
  `POST /api/admin/phishing/templates`, `GET /PATCH /POST /api/admin/phishing/templates/{id}`
  (`action`: `approve`, `retire`, `test`), `POST /api/admin/phishing/authorizations`
  (record, or `{ action: "revoke", id, reason }`), `POST /api/admin/phishing/campaigns`,
  `GET /POST /api/admin/phishing/campaigns/{id}` (`action`: `schedule`, `pause`,
  `resume`, `cancel`, `mark_reported`). Audited as `phishing_template.*`,
  `phishing_authorization.recorded` / `.revoked`, `phishing_campaign.*` and
  `phishing_event.reported`.

Customer routes (`/api/awareness/*`): session only, the account owner on Pro
and above, `?account=<owner id>` for a team the caller is on. The owner can do
everything. A team admin manages templates. The named compliance contact
(a rule's escalation address, on the team) sees assignments, waives and
exports. Other team members see campaign totals only. Server errors use
`respondInternalError`.

- `GET /api/awareness` returns `{ liveSending, account, accounts, templates,
  rules, assignments, stats, campaigns, courses, triggers, researchNote,
  defaults }`.
- `POST /api/awareness/templates` and `GET /PATCH /POST /api/awareness/templates/{id}`
  (`action`: `approve`, `retire`, `test`) work as the admin routes do, on the
  account's own templates only. A test goes to the signed-in person's own
  address, 10 an hour. Approval by the account moves a template to
  `in_review` for our engineer.
- `POST /PATCH /DELETE /api/awareness/rules` (owner only). Audited as
  `training_rule.created` / `.updated` / `.deleted`.
- `POST /api/awareness/assignments/{id} { action: "waive", reason }`. Audited
  as `training_assignment.waived`.
- `GET /api/awareness/export?format=csv|pdf|html`, 30 an hour. Audited as
  `training_assignment.exported`.
- `GET /api/awareness/campaigns/{id}` returns totals, trend and departments
  of five or more. No per-person rows.
- `POST /api/training/complete { token, answers }` is posted from the
  person's own course link. Passing marks the course done (audited as
  `training_assignment.completed`); otherwise it returns the explanations.
  60 an hour per IP.

## Dashboard account routes

These routes back the dashboard. `connect-repo` and `offensive-authorization` take a logged-in session only (`403` with an API key); `notification-prefs` accepts either.

### `POST /DELETE /api/account/connect-repo`

Connects a GitHub repository for the code checks (secrets, dependencies, Dockerfile, infrastructure-as-code, code scanning) and links it to one of your sites.

```json
{ "githubRepo": "owner/repo", "targetUrl": "https://www.example.com" }
```

- `targetUrl` is **required** on `POST` and must be one of your monitored sites (`400` "Choose which of your monitored sites…" when missing, `400` "That site isn't one of your monitored sites…" when it isn't). www and the bare domain count as the same site.
- Pro and above for `POST` (`403` below). `DELETE { "githubRepo" }` works on any plan.
- Before saving, the route checks that our GitHub App or token can reach the repository (`400` with the reason, `502` if GitHub is unreachable, `503` if no GitHub access is configured).
- Returns `{ ok: true, githubRepo, targetHost }`.
- Only the repository linked to the site being scanned is used. A repository with no linked site is never scanned; the dashboard shows a banner and the Integrations page offers a Link control.

### `POST /DELETE /api/account/offensive-authorization`

Tier A only. Records or revokes the per-site authorization that the opt-in `offensive` scan profile needs.

```json
{ "targetUrl": "https://www.example.com", "acknowledge": true, "expiresAt": "2026-12-15T00:00:00Z" }
```

- `targetUrl` must be one of your monitored sites (`404` otherwise). `acknowledge` must be literally `true`.
- `expiresAt` is **required**: an ISO 8601 date-time in the future and at most 30 days away. Otherwise `400` with the reason ("an expiry date is required", "the expiry can be at most 30 days away", and so on). The response returns the stored expiry: `{ ok: true, host, expiresAt }`.
- For a testing engagement, also send `engagementId`, and in `scope` the `consentWording` that `GET /api/engagements/{id}` returned for that system. If the terms have changed since, the answer is `409` with `reason: "terms_changed"`. We store our own wording and the terms behind it. Without `engagementId`, `scope` is ignored.
- `DELETE { "targetUrl" }` revokes it on any plan.
- `engagementId` (optional) signs it for an engagement. Without one, the answer is `409` with `reason` `engagement_open` when an open engagement names the host, or `engagement_stopped` when one was stopped, and an existing authorization is left as it was. By default the scan worker doesn't test on an authorization that has no engagement.
- Being authorised is not enough on its own: the scan worker still requires Tier A, an unexpired and unrevoked authorization signed for an engagement, and a verified domain. If the engagement refuses (it was stopped, or the host or time is outside it) the scan ends as stopped. Otherwise it runs under `safe`. Both are recorded.

### `GET /api/account/site-alert-history`

The alerts sent about the account's own sites in the last 90 days, newest first, and any that didn't get through. Logged-in session only, on any plan.

`200` → `{ "days": 90, "entries": [{ "at", "kind", "title", "sent", "channels", "failed" }] }`, where `channels` and `failed` hold `email`, `slack` or `teams`.

### `GET /PATCH /api/account/notification-prefs`

Reads or updates email preferences on your subscription: `notify_email`, `notify_score_threshold` (0–100 or `null`), `notify_severity_min` (`info`…`critical` or `null`) and `notify_weekly_fix` (the weekly "one thing to fix" email, default `true`). `PATCH` takes any subset.

### `POST /api/threat-follows`, `/confirm`, `/stop`

Public, no sign-in. `{ email, query }` asks for emails about part of the public
threat list, where `query` is the search part of a `/threats` address. Always
`202` for a valid request, whether or not the address is known; `400` when the
query narrows nothing; `429` over the limits. `/confirm { token }` starts them
and answers `{ following, href }`, or `404`. `/stop { token, all? }` stops one
or everything for that address; mail apps may post to `/stop?token=...&all=1`.

### `GET /threats/list.json`, `/threats/list.csv`, `/threats/csaf/hc-<slug>.json`

Public, no sign-in, readable from any site. The list takes the same filters as
the `/threats` address, such as `?vendor=Cisco&status=exploited`. Each entry has
`id`, `cves`, `title`, `vendor`, `product`, `date`, `exploited`, `ransomware`,
`cvss`, `epss`, `cwes`, `sources`, `url` and `csaf` (our own advisories, in CSAF
2.0). `404` while the pages are off; `503`, never an empty list, when it can't
be read.

### `GET /POST /api/threats/software`, `POST /PATCH /DELETE /api/threats/software/{id}`, `PUT /DELETE /api/threats/software/{id}/flaws`

Software parts lists (SBOMs) checked for known flaws. Logged-in session only, Pro and up, up to 10 an account, or 50 on the Agency plan.

Your own lists, or with `?account=<owner id>` those of a team you're on, on its owner's plan (`404` for any other account). Admins and developers can do everything here. Auditors and members can only read (`403` otherwise), and never get a list kept for one of the account's clients.

- `GET` → `{ "lists": [], "statements": [], "canAct": true, "clients": null, "limit": 10 }`. `clients` is the names to choose from on the Agency plan, for a role that sees them; otherwise `null`. Each list's `client_id` is the client it is kept for, or `null`. `statements` are the flaws you said don't affect you; `result` still lists them. Each list has `name`, `format`, `total_parts`, `skipped` (parts that couldn't be checked, by reason), `result`, `checked_at` and `check_failed_at`. A `result` of `null` means it has never been checked, not that it has no known flaws.
- `POST { "name", "format": "cyclonedx" | "spdx", "parts": [{ "e", "n", "v" }], "total", "skipped" }` → `201 { "list" }`. Up to 2,000 parts: registry (`npm`, `PyPI`, `Packagist`, `Go`, `Maven`, `RubyGems`, `crates.io` or `NuGet`), name and version. The page reads the file in the browser and sends only these. The same name replaces a list. It is saved even if the check fails; `check_failed_at` then says so.
- `POST /{id}` checks a list again. `DELETE /{id}` removes it. `PATCH /{id} { "clientId" }` → `{ "list" }` keeps it for one of the account's clients (Agency plan), or nobody with `null`; `404` for a client that isn't the account's and `409` for an archived one. Another account's list is `404`.
- `PUT /{id}/flaws { "e", "n", "v", "flaw", "justification", "detail", "reviewOn" }` → `{ "statement" }`. Says a flaw in one part and version doesn't affect you. `justification` is one of the five VEX reasons, `detail` is 10 to 1,000 characters, and `reviewOn` is a date from tomorrow to a year away. `409` when the latest result doesn't list that flaw for that part. Up to 500 a list. `DELETE /{id}/flaws { "statementId" }` → `204`, and the flaw counts again.
- 30 uploads and checks an hour, and 300 changes to flaws, then `429`.

### `PATCH /api/lookalikes`

What you did about a lookalike domain. Logged-in session only, your own account's domains only. `{ "domain", "status": "new" | "reported" | "down" | "ours" | "unrelated", "reportedTo": ["registrar" | "host" | "ncsc" | "police"], "note" }` → `{ "case" }`. It replaces what was saved before. `404` when the domain isn't on your list.

### `GET /POST /api/threat-searches`, `PATCH /DELETE /api/threat-searches/{id}`

Searches of the public threat list (`/threats`) that you want to be told about. Logged-in session only, any plan. `POST { "query": "?q=exchange&status=exploited" }` saves the search part of a `/threats` address, without its date range and order. A search that narrows nothing is refused, and so is an eleventh. At most one email a day covers all of them.

`PATCH { "send_to": "slack" }` sends one to `slack`, `teams` or `webhooks` instead (`threat.published`), after each update of the list. Pro and up: `403` `"code": "plan_required"` otherwise, and `409` for a channel that isn't connected. If the channel goes, or the plan no longer covers it, the search is emailed again. `GET` also returns `channels`, what the account can use now.

### `GET /api/engagements/{id}/comparison`

What changed since the penetration test this one repeats: `{ "comparison": { "previous": { "id", "reference" }, "still": [], "new": [], "gone": [] } }`, or `null` when it repeats none or either report isn't published. Each entry has `host`, `title`, `severity` and `note`. A finding in `gone` is only `fixed` if a retest showed that; otherwise the note says it wasn't found, wasn't tested or wasn't in scope. The engagement's owner and admins, logged-in session only.
