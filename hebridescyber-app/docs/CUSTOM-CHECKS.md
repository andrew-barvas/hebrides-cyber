# Custom checks (Agency and Tier A)

**Custom checks are paused.** They can send test input to a site, and active
testing is switched off (`src/lib/activeTesting.ts`), so no scan runs them. You
can still add, change and delete them. While they are paused:

- listing, saving or switching a check answers with a `notice` that says so;
- a scan that would have run them stores `extended.customNuclei` as
  `{ status: "paused" }`, and its page, the executive report and the Lookout
  report say "Your own checks" were paused;
- findings your checks made earlier stay open.

The rest of this page describes what happens when active testing is on.

Write your own nuclei template and have it run against your site on every scan
that runs nuclei (the extended scans). Findings appear as
`[Custom check] <name>` with check id `custom-nuclei:<template id>`, and take
part in New/Fixed, triage, SARIF and CI gating like any other finding.

A finding counts as fixed only when a later scan ran that same template to the
end, with every request answered, and it matched nothing. A quick scan, a run
that failed, a template nuclei would not load, or one you have switched off or
deleted checks nothing, so the finding stays open. Each scan
records which templates ran in `extended.customNuclei`.

## API

Session-only (not API keys). All four need an Agency or Tier A plan.

| Method | Body | Result |
|--------|------|--------|
| `GET /api/account/custom-checks` | | `{ checks, limit, notice }` |
| `POST /api/account/custom-checks` | `{ yaml }` | `201 { check, notice }`, or `422 { problems: [...] }` listing why it was refused |
| `PATCH /api/account/custom-checks` | `{ id, enabled }` | `{ check, notice }` |
| `DELETE /api/account/custom-checks` | `{ id }` | `{ ok: true }` |

`notice` is why the checks are paused, or `null` when they run.

Up to 20 checks per account, 16 KB each.

## What a template can do

Plain HTTP requests to the site being scanned, matched on the response:

```yaml
id: internal-admin-exposed
info:
  name: Internal admin console reachable
  author: your-name
  severity: high
http:
  - method: GET
    path:
      - "{{BaseURL}}/internal-admin"
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["Admin console"]
```

Allowed: `id`, `info` (needs `name` and `severity`; see below for `author`), `http` with `method`, `path`
(must start with `{{BaseURL}}` or `{{RootURL}}`), `raw` (request line must be a
path; any `Host` must be `{{Hostname}}`), `headers`, `body`, `matchers`
(`word`, `regex`, `status`, `size`, `binary`; at least one), `extractors`
(`regex`, `kval`, `json`, `xpath`), `payloads` (inline lists only), `attack`,
`redirects` / `max-redirects` (0 to 3), `stop-at-first-match`, `req-condition`.
Helpers: `rand_int`, `rand_text_alpha`, `rand_text_alphanumeric`,
`rand_text_numeric`, `randstr`, `to_lower`, `to_upper`, `base64`,
`base64_decode`, `url_encode`, `url_decode`, `md5`, `sha1`, `sha256`, `concat`,
`trim`, `len`. At most 5 `http` blocks and 60 requests per template per scan.

`author` is optional here, although nuclei itself will not run a template
without one. When it is missing or blank, the copy given to nuclei gets
`author: customer`. The saved template is not changed.

## What nuclei would refuse

nuclei drops a template it cannot load without saying so, and the check would
never run. So saving refuses what the version we run (v3.11.1) would certainly
refuse, and says why:

- an `id` that is not words joined by single hyphens (`a--b`, `abc-`);
- a regular expression Go cannot compile: lookaheads, lookbehinds,
  backreferences, possessive or atomic groups, `\Z`, or more than 1000 repeats
  (`src/lib/goRegex.ts`);
- a field nuclei does not know in `info`, a matcher or an extractor, or one that
  belongs to another matcher type;
- one value where a list belongs (`path: "{{BaseURL}}/"`), a quoted status code,
  or binary that is not hexadecimal;
- `case-insensitive` on a `regex` matcher (start the pattern with `(?i)`);
- both `http` and `requests`, an empty payload list, or several payload lists
  without `attack: pitchfork` or `clusterbomb`.

This is not every reason nuclei can have: a `json` extractor's jq expression,
for one, is not checked. Such a template is still recorded as not run.

## What it cannot do (and why)

The template runs on our scan workers, so the validator is an allowlist.
Refused: every other protocol (`code`, `headless`, `javascript`, `network`,
`tcp`, `dns`, `file`, `ssl`, `whois`, `websocket`, `workflow`, `flow`),
anything addressed to another host (absolute URLs, a different `Host`),
out-of-band `interactsh` callbacks, DSL matchers/extractors, payload files,
file/exec/DNS helpers, and request smuggling, racing, pipelining and fuzzing
options.

The worker repeats the main limits as nuclei flags (no out-of-band server, no
code or headless, no local file access, 5 requests per second, 3 concurrent)
and re-validates every template before each scan, so a stored template that no
longer passes is skipped, not run.

A check runs against the scan's target only. It does not make a site
yours: the target must already be verified like any other scan.
