# Asset register: design and phased build plan

**Status: phase 1 built behind `ASSET_REGISTER_ENABLED` (off unless the site
sets it to `true`), 2026-12-14; account tags built with Threat Watch phase 7a (migration 101);
the rest of phases 2 to 4, including CSV import and export, is design only.** No page, email, pricing or
marketing copy may describe any part of the register until the phase that
builds it has merged, deployed and the owner has switched the flag on. The owner's decisions are listed
in §17 and tracked as OT-84 in the private repo's `docs/OWNER-TODO.md`.
Backlog entry: E-82 (`ENHANCEMENTS.md`).

The asset register is one list of everything an account owns that we can see
or that the customer has told us about: websites and their subdomains, the
services they expose, devices running the agent, and office kit. Each asset has
a stable key, the sources that saw it, and the context a person adds: who is
responsible for it, how much it matters, its environment, whether it faces the
internet, whether it is still in use, and tags. Fix First, the Findings
Explorer and the Threat Watch exposure engine all read that context from this
one place.

It is defensive only. It records what our existing passive scans, the device
agent and the customer report. It adds no new discovery traffic, scanning or
remote action.

Contents: 1 Why · 2 Principles · 3 Model options · 4 Fields · 5 Data model ·
6 How it feeds existing logic · 7 Keeping it current · 8 Product ·
9 Plans · 10 Tenancy, roles and RLS · 11 Audit log · 12 Erasure and
retention · 13 Performance · 14 Security · 15 Testing · 16 Reuse map ·
17 Open questions for the owner · 18 Phased plan · 19 Risks · 20 Not in scope

---

## 1. Why

### 1.1 Where assets live today

Asset facts are spread over five tables and one computed view. Each was built
for its own feature, so each has its own key, its own fields and its own
access rules. Fields below are taken from the migrations.

**`monitored_targets`** (001, extended by 020, 021, 031, 051, 065 and 067):
the sites the customer asks us to rescan.

| Column | Type and values | From |
|---|---|---|
| `id`, `owner`, `created_at` | uuid, uuid → `auth.users` (cascade), timestamptz | 001 |
| `target_url` | text, unique with `owner` | 001 |
| `scan_profile` | text, default `full`; allowed values widened in 051 and 065 | 020 |
| `scan_bundle_id` | uuid → `scan_bundles` (set null) | 021 |
| `scan_window_start`, `scan_window_end`, `scan_window_tz` | time, time, text (default `UTC`) | 031 |
| `criticality` | `low`, `normal` or `high`, default `normal` | 067 |
| `environment` | `production`, `staging`, `development`, `test` or null ("not said") | 067 |

RLS: the owner reads, inserts within the plan cap (018, made non-recursive in
047), updates (026) and deletes. Team members read (007). The key is a URL,
not a host, so `http://` and `https://` rows for one host can both exist;
`buildTargetContexts()` in `estatePriority.ts` takes the higher criticality
when they disagree.

**`asset_inventory`** (022, plus `notified_at` from 049): every hostname seen
across an owner's scans.

| Column | Type and values |
|---|---|
| `id`, `owner` | uuid, uuid → `auth.users` (cascade) |
| `target_url` | text: the monitored site the host was found from |
| `hostname` | text, unique with `owner` |
| `kind` | `domain` or `subdomain` |
| `cms_type` | text, root domain only |
| `cloud_hints` | jsonb array of CDN and hosting names, root domain only |
| `first_seen_at`, `last_seen_at` | timestamptz; `first_seen_at` is set only on insert |
| `notified_at` | timestamptz; null while a new-hostname alert is pending (049) |

RLS: owner and team read; writes are service role only. Two writers feed it:
`syncAssetInventory()` after every scan (subfinder when it ran, otherwise
recon's crt.sh list), and `runEasmDiscovery()`, called both after each scan
and by the standalone EASM sweep (`easmPipeline.ts`), which reads crt.sh and,
only behind the Tier A offensive gate, DNS brute force. Where a hostname came
from (`crt.sh`, `dns-brute`, subfinder, recon) is known in memory as
`DiscoveredAsset.source` but is **not stored**. Rows are never deleted except
by account erasure: a host that disappears just stops having its
`last_seen_at` moved on.

**The estate map** (`estateMap.ts`, `GET /api/estate/map`) is not a table. It
joins `asset_inventory` with the latest scans' httpx records, TLS results and
open findings into `EstateHost`: `host`, `kind`, first and last seen, `web`
(status, title, server, URL), `certificate`, `exposedPorts`, `openFindings` by
severity and `scanId`. **Services** (open ports) exist only as open findings
with check ids `network-exposure.open-port:<port>` and
`network-exposure.service-cve`. `dns_snapshots` (049, 133) holds NS, MX, SPF,
DMARC, DKIM, DNSSEC and CAA per domain: context for a domain, not an asset.

**`agent_devices`** (086): one device enrolled in the patch-audit agent.

| Column | Type and values |
|---|---|
| `id`, `owner`, `created_by`, `created_at` | uuid, uuid (cascade), uuid (set null), timestamptz |
| `name` | text, 1–80 characters, set by the customer |
| `token_hash`, `token_prefix` | SHA-256 hex (unique), 1–16 characters |
| `revoked_at`, `last_seen_at` | timestamptz |
| `hostname` | text ≤ 200, as the device reports it (often a short name, not a public FQDN) |
| `os_family` | `windows`, `macos` or `linux` |
| `os_name`, `os_version`, `agent_version` | text ≤ 200 / 100 / 100 |
| `pending_first_seen` | jsonb: update id → first reported date |
| `patch_status` | `never_reported`, `passes`, `at_risk`, `fails` or `unknown` |
| `evaluation`, `last_match`, `matched_at` | jsonb, jsonb, timestamptz |

RLS on with no policies: service role only. `/api/agent/devices` serves the
account owner only, so team members don't see devices today. Pro and above
(`deviceAgentGate`), at most 250 active devices per account. Reports are in
`agent_inventories` (newest few per device).

**`kit_items`** (088): office kit the customer declares for Kit Watch.

| Column | Type and values |
|---|---|
| `id`, `owner`, `created_by`, `created_at`, `updated_at` | as above |
| `catalogue_id` or `other_name` | catalogue key (`^[a-z0-9-]{1,64}$`) or free text 1–120; one of the two is required |
| `label`, `model`, `version` | text 1–80, 1–60, 1–60 |
| `quantity` | integer 1–10,000: one row can stand for twelve identical printers |
| `notes` | text ≤ 500 |
| `version_updated_at` | timestamptz |
| `check_status` | `pending`, `checked`, `version_needed`, `model_unknown`, `not_checked` or `error` |
| `check_note`, `checked_at`, `eol`, `eol_notified_at` | text ≤ 500, timestamptz, jsonb, timestamptz |

RLS: owner and team read; writes service role only, through `/api/kit-watch`.
Pro and above.

**Microsoft 365 and Google Workspace.** `m365_tenants` (068) holds one tenant
id per owner with `consented_at` and `last_checked_at`, owner read only.
`workspace_connections` (076) holds one sealed refresh token per owner,
service role only. Each is a single identity tenant whose posture checks
produce findings about settings, not about machines. They are **not** asset
kinds in this design (§17, question 8).

### 1.2 What is missing

- **No single list.** A customer can't see their websites, devices and office
  kit in one place, or answer "what do we have, and who looks after it?".
- **Context only for monitored sites.** Criticality and environment exist only
  on `monitored_targets`. A subdomain found by EASM, a device or a printer
  can't be marked high-criticality, so Fix First ranks every one of them as
  `normal`.
- **No owner, status or tags on any asset.** Nobody can be named as
  responsible, nothing can be marked retired, and there is no way to group
  assets by department, location or, for an MSP, a client's own grouping.
- **Internet-facing is per finding, not per asset.** `estatePriority.ts`
  applies its ×1.3 only to open-port and service-CVE findings. There is no
  asset-level answer for a device or a piece of kit.
- **No provenance.** `asset_inventory` doesn't say whether a host came from
  certificate transparency, subfinder or a monitored target, and nothing
  links the device `web01` to the website it serves.
- **Threat Watch needs it.** Phase 2 plans its own `threat_assets` table with
  the same keys (THREAT-WATCH.md §4.2), and phase 7 plans tags, criticality and
  environment on it (§4.5). Without a register, that becomes a second asset
  list with its own context, out of step with Fix First.

## 2. Principles

1. **One key per asset, one place for context.** Criticality, environment,
   internet-facing, status, the responsible person and tags are stored once,
   on the register, and every consumer reads them from there.
2. **Sources stay where they are.** The scanner, EASM, the agent and Kit Watch
   keep writing their own tables. The register links to them; it doesn't copy
   their observations or replace their writers.
3. **A failed read is never "gone"** (CLAUDE.md rule 7). An asset becomes
   `unknown` or loses a source only when the source was read successfully and
   the row is genuinely missing or stale. A failed reconcile changes nothing.
4. **Evidence beats opinion, and opinion beats nothing.** Where a derived fact
   and a person's statement disagree, the rule is written down (§4.3) and the
   disagreement is shown, never silently resolved.
5. **No automatic merges across kinds.** A device and a website are only
   linked when a person confirms it. A wrong merge would spread one asset's
   criticality, findings and exposures onto another.
6. **Unknown never moves a rank.** As in `estatePriority.ts`, a missing value
   (no environment, internet-facing unknown) leaves a score unchanged.
7. **Copy only for what is built.** No response-time promise of any kind.

## 3. Model options

### 3.1 Option A: one new table that replaces the sources

Move hosts, devices and kit into a single `assets` table and point every
writer at it.

- For: one table, one key, simple queries.
- Against: it rewrites `syncAssetInventory()`, the EASM sweep and its pending
  alert claim (`notified_at`), the agent's token and inventory routes, Kit
  Watch's job and alerts (`emerging_threat_alerts.kit_item_id`), and the
  estate map, all in one change. Each source has different validation, access
  rules (devices are service-role only, kit is team-readable) and retention.
  The blast radius is the whole product for a feature that adds context.
  Rejected.

### 3.2 Option B: a view over the sources

A `union all` view (or a TypeScript loader) that presents every source row as
an asset with a computed key.

- For: no new writes, nothing to keep in step, nothing to back-fill.
- Against: a view can't hold what a person adds (owner, tags, status, a
  criticality for a subdomain), so the human fields would need a side table
  keyed on the computed key anyway. RLS differs per source, so the view either
  runs as its owner (and must re-implement every source's access rule) or
  runs as the caller and silently drops device rows for team members. Dedupe
  (one host in `asset_inventory` and in two `monitored_targets` rows) happens
  on every read, and "this source disappeared" can't be detected at all,
  because a view has no memory. Rejected on its own.

### 3.3 Option C: hybrid, a thin register table plus source links

A new `assets` table holds **identity** (owner, kind, key, label) and
**context** (the fields in §4). A link table, `asset_sources`, records which
source rows each asset was seen in, with first-linked, last-seen and removed
times. Observations (versions, certificates, patch status, findings) stay in
the source tables and are joined in when a page needs them. A sync step upserts
assets from the sources (§7).

- For: context has a home; dedupe happens once, at write time, on a unique key;
  provenance and disappearance are recorded; the sources and their writers are
  untouched except for a one-line hook; Threat Watch gets exactly the
  `(owner, kind, asset_key)` table it planned.
- Against: one more sync to keep correct, and for criticality and environment
  on monitored sites a transition period with two copies (§4.2).

### 3.4 Recommendation

**Option C, the hybrid.** It is the only option that can hold human context
for every kind of asset without rewriting the sources, and it is the shape
Threat Watch phase 2 already designed. The register's `assets` table takes the
place of `threat_assets` (§6.4).

### 3.5 Identity: a stable asset key

Each asset is unique on `(owner, kind, asset_key)` and is referenced
everywhere by its `id` (uuid), which never changes. The kinds and keys are
exactly Threat Watch's (THREAT-WATCH.md §4.2), so the two never disagree:

| Kind | `asset_key` | Normalisation | Sources |
|---|---|---|---|
| `web_host` | the hostname | lower case; trailing dot removed; port removed; internationalised names in their ASCII (punycode) form, as `new URL().hostname` gives; ≤ 253 characters | `monitored_targets` (via `hostOf(target_url)`), `asset_inventory`, EASM sweep |
| `service` | `host:port/proto`, for example `www.example.com:3389/tcp` | host as above; port 1–65535; proto `tcp` or `udp` | open `network-exposure.open-port:<port>` findings |
| `device` | `device:<agent_devices.id>` | none | `agent_devices` |
| `kit_item` | `kit:<kit_items.id>` | none | `kit_items` |

Rules that follow from the key:

- `www.example.com` and `example.com` are two assets: they are two hosts, and
  can have different owners, criticality and findings.
- `http://` and `https://` monitored targets for one host are **one** asset.
  The back-fill takes the higher criticality, as `buildTargetContexts()` does
  today.
- A host that is renamed is a new asset. The old one goes `unknown` when it
  stops being seen (§3.7); a person can link the two with a `replaces`
  relation (§3.6), which copies the context across.
- A `service` has `parent_asset_id` set to its `web_host`, so the register can
  show it nested and a host's criticality can be offered as the service's
  default.
- A kit row with `quantity` 12 is one asset with a quantity, not twelve. Kit
  Watch reports the item, not each unit.

### 3.6 Dedupe across sources

**Within a kind** dedupe is automatic, by key. One hostname seen by
`monitored_targets`, by a scan's subdomain list and by the EASM sweep is one
`web_host` asset with three `asset_sources` rows.

**Across kinds** (the same machine seen from outside by EASM and from inside
by the agent) dedupe is **suggested, then confirmed by a person**. The two
stay separate assets, joined by an `asset_relations` row:

- `serves`: device → web host ("this device runs www.example.com"). It is
  suggested only when the agent's reported `hostname` equals a `web_host` key
  exactly (case-insensitive, after normalisation). Agents usually report a
  short or internal name (`WEB01`, `web01.corp.local`), so most links are made
  by hand from either asset's page. A short-name match (`web01` against
  `web01.example.com`) is too loose to suggest.
- `replaces`: new asset → old asset, for a re-enrolled device (new token, so
  a new `agent_devices` row) or a renamed host. It is suggested when a new
  device reports the same hostname and OS family as a revoked one. Confirming
  copies criticality, environment, the responsible person, internet-facing
  (manual) and tags to the new asset, and retires the old one.

Why not merge into one row: the two kinds have different evidence (a banner
from outside, an installed KB from inside), different staleness and, in Threat
Watch, different rules and confidence. Keeping them separate but linked lets
the exposure engine combine their evidence deliberately (§6.4) without ever
attributing one asset's findings to another by accident.

A relation is `suggested`, `confirmed` or `dismissed`. A dismissed suggestion
is not offered again for the same pair.

### 3.7 When a source row disappears

The register never deletes an asset on its own. It records what happened and
lets a person decide.

| Event | What the register does |
|---|---|
| A monitored target is deleted | The `monitored_target` link gets `removed_at`. The host usually stays in `asset_inventory`, so the asset stays `active` until it goes stale |
| A host stops appearing in scans | Nothing is deleted (`asset_inventory` never deletes). When no source has seen it for 14 days, the asset becomes `unknown` with reason `not_seen_recently` |
| A device is revoked (`revoked_at`) | The link gets `removed_at`, reason `revoked`. The asset becomes `unknown` with reason `source_removed`, and the page offers "Retire this device" |
| A device stops reporting | `unknown` with `not_seen_recently` after 7 days without a report |
| A kit item is deleted | The link gets `removed_at`. The asset becomes `unknown` with reason `source_removed`. Deleting a kit item is a person's statement that it is gone, so the page offers "Retire", one click |
| A source read fails | Nothing changes. The reconcile run is counted as failed for that source and owner, and retried next time (rule 7) |
| A retired asset is seen again | Status stays `retired`. `reappeared_at` is set and the asset is flagged "Seen again after it was retired". A forgotten server coming back is itself worth a look |

The 14-day and 7-day windows are the same ones Threat Watch's "What we can't
see" panel uses (THREAT-WATCH.md §3.8), so a website or device counts as
stale in the same way everywhere. Kit items are declared, not observed, so
they are `active` for as long as the row exists.

A person can delete an asset only when it has no live source. Its findings and
exposures are unaffected: they belong to their own tables and keys.

## 4. Fields

| Field | Column(s) | Set by | Notes |
|---|---|---|---|
| Label | `label` | sync | Hostname, `host:port/proto`, the device `name`, or kit `label` (else model, else catalogue name or `other_name`) |
| Display name | `display_name` | person | Optional, 1–80 characters. Shown instead of the label when set |
| Responsible person | `responsible_user`, `responsible_name` | person | §4.1 |
| Criticality | `criticality` | person | `low`, `normal` (default), `high`, as in 067 |
| Environment | `environment` | person | `production`, `staging`, `development`, `test` or null, as in 067 |
| Internet-facing | `internet_facing_derived`, `internet_facing_derived_at`, `internet_facing_manual`, `internet_facing_note` | sync / person | §4.3 |
| Status | `status`, `status_reason`, `status_changed_at`, `retired_at`, `retired_by`, `reappeared_at` | sync / person | §4.4 |
| Tags | `asset_tags` → `account_tags` | person | §4.5 |
| Provenance | `asset_sources` rows | sync | §4.6 |
| Notes | `notes` | person | Plain text, ≤ 1,000 characters, rendered as text |
| First and last seen | `first_seen_at`, `last_seen_at` | sync | Earliest and latest across live sources |

### 4.1 Responsible person

`owner` already means the account in every table (the tenancy key, §10), so
the person who looks after an asset is called **responsible** in the schema
and "Owner" only in the UI.

- `responsible_user` (uuid → `auth.users`, `on delete set null`): the account
  holder or a member of their team. The API refuses anyone else, checked with
  the same team lookup as `callerCanView`.
- `responsible_name` (text, 1–80): free text for someone without a login, such
  as "IT contractor" or "Head office".
- At most one of the two is set (a check constraint). Neither means
  "unassigned", which is a filter value.
- If a team member leaves the team, the id stays and the UI shows "Former
  team member". If their account is erased, the column becomes null. The name
  is never copied into `responsible_name`.

### 4.2 Criticality and environment

The register becomes the **single source of truth** for both fields, for
every kind of asset. Websites keep the 067 columns during the move:

- **Phase 1:** the back-fill copies each monitored target's criticality and
  environment to its `web_host` asset (higher criticality wins when two rows
  share a host; the first non-null environment, as `buildTargetContexts()`
  does). From then on every edit, whether from `MonitoredTargets.tsx` or the
  register, goes through one API route that writes the asset and mirrors the
  value onto every `monitored_targets` row for that host. 026's owner-only
  update policy stays for the other columns.
- **Readers** (`loadTargetContexts()`) switch to the register in phase 1, with
  `monitored_targets` as the fallback while the migration is missing
  (`isMissingSchemaError`), as today's loader already does for 067.
- **Later:** once no reader uses the 067 columns, a follow-up stops mirroring.
  The columns are not dropped in this plan (dropping a column breaks rule 24's
  re-apply on older databases).

A subdomain with no monitored target gets criticality and environment for the
first time. Nothing is inherited automatically from its parent domain: bulk
edit has "Apply to every host under this domain" instead (§8.3), so a choice
is always a person's.

### 4.3 Internet-facing: derived, manual, and which wins

**Derived** (`internet_facing_derived`, `internet_facing_derived_at`), written
by the sync:

| Kind | Derived `true` when | Otherwise |
|---|---|---|
| `web_host` | Our scanner or httpx reached it from outside in the last 14 days (the same "host is live" signal as `buildHostSignals()`) | null. Not reached is not proof of not internet-facing: it may simply be down |
| `service` | An open-port finding for it is open in `finding_lifecycle` and was seen in the last 14 days | null |
| `device` | It has a confirmed `serves` relation to a `web_host` whose derived value is `true` | null. The agent sees from the inside |
| `kit_item` | never | null |

Derived is never `false`. We can show that something answered from the
internet; we can't show that nothing can reach it.

**Manual** (`internet_facing_manual`, true, false or null, with an optional
`internet_facing_note` ≤ 200): a person's statement, for example "the
firewall forwards 443 to this server" or "VPN only".

**Effective value**, computed in one pure function, `effectiveInternetFacing()`:

1. Derived `true` with evidence from the last 14 days → **true**, whatever the
   manual value. If the manual value is `false`, the asset shows a conflict:
   "You marked this as not internet-facing, but our scan on 3 December reached
   it from the internet." Evidence beats opinion.
2. Otherwise, a manual value → that value.
3. Otherwise → **unknown**.

Only `true` moves a priority score (§6.1). `false` and unknown leave it
unchanged, so marking an asset "not internet-facing" can never hide a
finding our scanner reached from outside.

### 4.4 Status

`status` is `active`, `retired` or `unknown`.

- **The sync** moves assets between `active` (a live source has seen it within
  its window, or it is a kit item that exists) and `unknown`, with
  `status_reason` one of `seen`, `not_seen_recently`, `source_removed` or
  `never_observed` (a device enrolled that has never reported).
- **Only a person** sets `retired` (with `retired_at`, `retired_by`) or brings
  a retired asset back. The sync never overrides `retired` (§3.7).
- **A retired asset's findings stay visible.** If a scan still finds issues on
  a host marked retired, Fix First and the Explorer show them with a
  "marked retired, still answering" note: the evidence says it is live.
- The register's default view hides retired assets; a filter shows them.

### 4.4a Whose it is (UP-02, migration 154)

For websites only. A person sets `ownership_mark` to `ours`, `third_party` or
`excluded`; the register shows one of five states (`ownershipState.ts`):

| State | When | What we may do |
|---|---|---|
| Proved yours | A current ownership proof, and no restricting mark | Whatever the plan allows |
| Yours, not proved | Marked ours, monitored, or proved once and lapsed | Not scanned as a site of its own until proved. As a found host, checked as part of its parent site's scan |
| Someone else's | Marked `third_party` | Public records and certificate only |
| Leave alone | Marked `excluded` | Nothing |
| Not decided | Found by us, no decision | Public records and certificate only |

- **"Proved" is never stored**, so nobody can set it, and it ends with the proof.
- **A restricting mark beats a proof**, admins included. The check is inside
  `isDomainVerified()` and `isDomainVerifiedByOwner()`, so every scan route,
  the queue, the worker, uptime checks and Exploit's gates follow it. A mark that can't be read refuses.
- Discovery never sets a mark, so it can't widen what is tested.
- A monitored site can't be marked `third_party` or `excluded` until monitoring
  stops, and the database refuses to monitor a marked one.
- A mark covers that exact host, not its subdomains or its `www` twin.
- `asset_inventory.review_state` holds the same decision for found hosts.
  Where the two differ, a scan follows the stricter.

### 4.5 Tags

- One **account-wide vocabulary**, `account_tags`: 1–40 characters, unique per
  account ignoring case, at most 200 per account, each with an optional
  description (≤ 200). Renaming a tag renames it everywhere, because
  everything stores the tag's id.
- An asset has at most 20 tags (`asset_tags`), the limit Threat Watch §3.8
  set.
- Filters, saved views and URLs carry tag ids, never names (THREAT-WATCH.md
  §3.8: ids and fixed values only in a URL).
- Deleting a tag removes it from every asset, after a confirmation that says
  how many assets carry it.
- §6.5 explains how findings and Threat Watch use this same vocabulary.

### 4.6 Source provenance

Each `asset_sources` row records `source`, `source_id`, `discovered_via`,
`first_linked_at`, `last_seen_at`, `removed_at` and `removed_reason`.

| `source` | `source_id` | `discovered_via` |
|---|---|---|
| `monitored_target` | `monitored_targets.id` | `customer` |
| `scan_inventory` | `asset_inventory.id` | `subfinder` or `recon` (passed in by `syncAssetInventory()`) |
| `easm` | `asset_inventory.id` | `crt.sh` or `dns-brute` (from `DiscoveredAsset.source`, passed in by the EASM step) |
| `scan_finding` | `<host>|<checkId>` | `nmap` (or the tool the finding came from) |
| `agent_device` | `agent_devices.id` | `agent` |
| `kit_item` | `kit_items.id` | `customer` |
| `cloud_account` | `<cloud_credentials.id>:<service>:<host>` | the service it was listed by, such as `azure-app-service` (`cloudSystems/types.ts`) |

A `cloud_account` link also has a `source_name`: what the customer calls the
system there, and where it runs ("web-01, uksouth"). §7.3 says how they arrive.

The detail page shows this as "Seen by: your monitored site list (since
2 October), certificate transparency (since 4 October), the device agent".
Hosts already in `asset_inventory` before phase 1 are back-filled as
`scan_inventory` with `discovered_via` null ("found by an earlier scan"),
because the original source was never stored.

## 5. Data model

All tables have RLS on (rule 23) and every row carries `owner` uuid →
`auth.users` `on delete cascade`. Migrations are named, not numbered: the
implementer takes the next free number with the `/migration` skill (090 is
Threat Watch's catalogue; 091 is taken by E-81 on its branch). Each must
re-apply idempotently (rule 24) and gets `rls.db.test.ts` entries.

### 5.1 Migration `asset_register` (phase 1)

| Table | Purpose | Key columns |
|---|---|---|
| `assets` | One row per asset | `id`, `owner`, `kind` (`web_host`, `service`, `device`, `kit_item`), `asset_key` (≤ 300), `parent_asset_id` (→ `assets`, cascade; services only), `label` (≤ 200), `display_name` (1–80), `criticality` (default `normal`), `environment`, `internet_facing_derived`, `internet_facing_derived_at`, `internet_facing_manual`, `internet_facing_note` (≤ 200), `status` (default `active`), `status_reason`, `status_changed_at`, `retired_at`, `retired_by` (set null), `reappeared_at`, `responsible_user` (set null), `responsible_name` (1–80), `notes` (≤ 1,000), `first_seen_at`, `last_seen_at`, `created_at`, `updated_at`, `context_updated_at`, `context_updated_by` (set null). Unique `(owner, kind, asset_key)`. Checks on every enum, on the lengths, and `responsible_user is null or responsible_name is null` |
| `asset_sources` | Provenance and disappearance | `id`, `asset_id` (cascade), `owner`, `source`, `source_id` (≤ 300), `discovered_via`, `first_linked_at`, `last_seen_at`, `removed_at`, `removed_reason` (`deleted`, `revoked`, `not_seen`). Unique `(asset_id, source, source_id)` |
| `asset_events` | Customer-visible history for the detail page | `id` (identity), `asset_id` (cascade), `owner`, `at`, `kind` (`first_seen`, `source_linked`, `source_removed`, `status_changed`, `context_changed`, `tagged`, `untagged`, `relation_changed`, `reappeared`), `from_value`, `to_value` (each ≤ 200), `actor` (null for the system), `detail` (jsonb, ≤ 4 KB) |
| `asset_sync_runs` | Watermarks and failures for the reconcile job (§7) | `owner`, `source`, `last_ok_at`, `last_error_at`, `error_count`. Primary key `(owner, source)`. Service role only |

`asset_sources.source_id` is text rather than a foreign key because it points
at four different tables (and, for `scan_finding`, at a finding key). The
sync and the reconcile job keep it right (§7). This is the same trade
`ticket_links` (016) makes with `check_id` and `target_host`.

### 5.2 Migration `asset_tags_relations` (phase 2)

**The tags part is built**, with Threat Watch phase 7a (migration 101,
`src/lib/assetRegister/tags.ts`): `account_tags` and `asset_tags` as below, with
both limits held by the database. Tags are managed from Threat Watch's
exposures page. The register's own page doesn't show them yet, and
`asset_relations` is still to come.

| Table | Purpose | Key columns |
|---|---|---|
| `account_tags` | The one tag vocabulary per account | `id`, `owner`, `name` (1–40), `description` (≤ 200), `created_by` (set null), `created_at`. Unique `(owner, lower(name))` |
| `asset_tags` | Which assets carry which tags | `asset_id` (cascade), `tag_id` (cascade), `owner`, `tagged_by` (set null), `tagged_at`. Primary key `(asset_id, tag_id)` |
| `asset_relations` | `serves` and `replaces` | `id`, `owner`, `from_asset_id`, `to_asset_id` (both cascade), `relation`, `state` (`suggested`, `confirmed`, `dismissed`), `suggested_reason` (≤ 200), `decided_by` (set null), `decided_at`. Unique `(from_asset_id, to_asset_id, relation)`; check `from_asset_id <> to_asset_id` |

Saved views are not a register table. They are rows of `saved_views` with
scope `assets` (§6.5).

## 6. How it feeds existing logic

### 6.1 `estatePriority.ts`

Today `loadTargetContexts()` reads `monitored_targets` (criticality,
environment, scan profile) into a host → `TargetContext` map, and any host
not in it ranks as `normal`.

- **Phase 1:** `loadTargetContexts()` reads criticality and environment from
  `assets` where `kind = 'web_host'`, for every host the register knows, so
  subdomains and EASM-found hosts carry their own context. `scan_profile`
  still comes from `monitored_targets` (it is a scan setting, not asset
  context). The `TargetContextResult` contract is unchanged: `available:
  false` before the migration, `complete: false` when the read fails, so a
  failed read is still shown as a partial list rather than a wrong one.
- **Multipliers don't change.** `CRITICALITY_MULTIPLIER`,
  `NON_PRODUCTION_MULTIPLIER` and the per-finding
  `INTERNET_FACING_MULTIPLIER` for open-port and service-CVE findings stay
  as they are, so existing ranks only move where a person has now set context
  on a host that had none.
- **No asset-level internet-facing multiplier for web hosts.** Every scanned
  web host is reached from outside by definition, so the multiplier would
  scale every web finding equally and change nothing but the numbers. The
  asset-level effective value (§4.3) is for Threat Watch, where devices and
  kit are ranked alongside websites (§6.4).
- **Status:** a finding on a retired host keeps its score and gains the
  factor label "marked retired, still answering" (multiplier 1), so the
  explanation says why it is still listed.

### 6.2 Fix First

Fix First is `loadFixFirstList()`, so phase 1 changes it through §6.1 alone.
Phase 2 adds asset filters to the panel and the scheduled report: responsible
person (including "Mine" and "Unassigned"), tag, criticality and
environment. Each item shows the asset's display name and responsible person.

### 6.3 Findings Explorer

The Explorer and `GET /api/findings` filter in memory over the owner's
`FindingsView` rows (site, severity, KEV, EPSS, category, triage, SLA, age,
assignee; E-81 adds status). Phase 2 adds **asset filters**: tag, criticality,
environment, responsible person, asset status and internet-facing.

They are resolved **before** the findings filter: one indexed query turns the
asset filters into a set of hosts, and the existing in-memory filter keeps
rows whose `host` is in that set. The findings code learns one new input (an
allowed host set) instead of six new fields. The CSV export gains trailing
columns `asset_criticality`, `asset_environment`, `asset_tags` and
`asset_responsible` (an email only for a team member, else the free-text
name), each through `csvCell()`.

`findingsView.ts`, `FindingsExplorer.tsx` and `src/pages/api/findings/index.ts`
are all changed by E-81 (branch `claude/finding-workflow-271ebc`). Phase 2
starts after E-81 merges and rebases onto it.

### 6.4 Threat Watch exposure engine

The register **is** Threat Watch's asset table:

- **Phase 2 of Threat Watch** references `assets(id)` from
  `threat_exposures.asset_id` instead of creating `threat_assets`. The engine
  calls the register's `ensureAsset(owner, kind, key, label)` for each
  observation, which upserts on the same unique key Threat Watch designed.
  - If register phase 1 merges first (recommended), Threat Watch phase 2 simply
    uses it.
  - If Threat Watch phase 2 merges first, register phase 1's migration
    absorbs `threat_assets`: same columns and key, so it renames the table
    to `assets`, adds the context columns and leaves a `threat_assets` view
    for one release.
- **Phase 7a of Threat Watch** drops its planned `threat_assets.tags`,
  `criticality` and `environment` columns (THREAT-WATCH.md §4.5) and reads
  them from the register. Its "websites read from `monitored_targets`" note
  becomes "every asset reads from the register".
- **Priority.** `threatPriority()` applies `estatePriority.ts`'s multipliers
  using the register's criticality and environment for every kind, plus the
  effective internet-facing value (§4.3) where it is `true`, as the
  ×1.3 factor ("internet-facing device"). Unknown never moves it.
- **Coverage panel.** "What we can't see" lists register assets whose status
  is `unknown`, so the register and the panel use one staleness rule.
- **`serves` relations combine evidence.** When a device with a confirmed
  `serves` relation reports positive fix evidence (Threat Watch phase 4: a
  .NET KB present), the engine may use it to settle the web host's Possibly
  exposed verdict ("Not seen: the server behind this site has the December
  update"), with the relation shown as part of the evidence. Without a
  confirmed relation it never does.
- **Retired assets.** The engine still evaluates a retired asset that is
  seen again (evidence first), but alerts for it say it was marked retired.
  This is noted for Threat Watch phase 2 to confirm.

THREAT-WATCH.md §4.2, §4.5 and §16 get pointers to this document once it is
accepted. That edit waits for E-81 to merge, because E-81 also edits
THREAT-WATCH.md.

### 6.5 One tag vocabulary and one saved-view design

Three pieces of work touch tags, statuses and saved views. They share one
design rather than three:

- **Statuses.** E-81 (migration 091, `findingStatus.ts`) defines the finding
  status vocabulary, and Threat Watch maps onto it through
  `THREAT_EXPOSURE_STATUS_ALIGNMENT`. Asset status (`active`, `retired`,
  `unknown`) is about the asset, not the work, so it is a separate field and
  never appears as a board column.
- **Tags.** `account_tags` is the **only** tag vocabulary. Assets are tagged
  directly (`asset_tags`). E-81 adds no tags. If findings or exposures are
  ever tagged directly, they get their own link tables (`finding_tags`,
  `threat_exposure_tags`) pointing at the same `account_tags` ids, never a
  second vocabulary or a `text[]` of names. Until then, a tag filter on
  findings or exposures means "on an asset with this tag".
- **Saved views.** Threat Watch phase 7a's `threat_saved_views` is built
  instead as `saved_views` with a `scope` (`findings`, `threat_exposures`,
  `assets`) and one zod filter schema per scope. The schemas share one
  definition of the common keys (tag ids, criticality, environment,
  internet-facing, asset kind, asset status, responsible person) so a filter
  means the same thing on every page. The table, RLS and starter-view design
  are otherwise THREAT-WATCH.md §4.5's, unchanged.

Whichever of register phase 4 and Threat Watch phase 7a comes first builds
`saved_views`; the other adds its scope. Threat Watch phase 7a came first
(migration 101): the table allows all three scopes, and only
`threat_exposures` is used so far.

### 6.6 Moving Threat Watch and the estate map onto the register

**Status (2026-12-25): built, switched off.** Each move is made in steps that
can be undone.

- **Tie.** `threat_assets.register_asset_id` (migration 124) points each
  Threat Watch row at its register asset. A service has no register entry, so
  it points at its website's. The engine keeps the links right on every run,
  whether or not anything is switched on.
- **Compare.** `npm run assets:compare` runs nightly after the reconcile and
  records, per account and list, how many assets were compared and how many
  differ (`asset_list_checks`). `src/lib/assetRegister/compare.ts` gives every
  difference a reason. Some are expected and count as explained: a site never
  scanned, a device that has never reported, a retired asset, a plan without
  devices, anything under a day old. The rest are unexplained. The log is
  public, so it prints counts and account ids only. A list that couldn't be read
  is a failed check, and that day doesn't count as clean.
- **Switch.** `ONE_ASSET_LIST` names the readers on the register:
  `threat_watch` (a repository variable) and `estate_map` (a site setting).
  Removing a name switches that reader back, because the older lists are still
  written. After switching back, an asset nothing has seen lately keeps its
  register name until it is seen again.
- **Retire.** Not built. The older lists can stop being written only after 30
  days with no unexplained difference, and dropping anything is a separate
  release. Both need the owner's approval on the day.

What changes when a reader is switched on:

- **Threat Watch** takes each asset's name from the register, so a name set
  there shows on the board and in alerts and tickets ("Shop
  (www.example.com)"). It adds an asset the register lacks, and an unreadable
  register fails the run, which is retried. What was found on an asset is kept in
  `threat_assets` and doesn't depend on the switch, so verdicts don't either
  (`registerList.test.ts` compares both lists, with every benchmark case).
- **The estate map** lists the register's websites, less retired ones, those
  with no source left, and any host the customer said isn't theirs. It adds
  monitored sites that haven't been scanned yet.

The review of found hosts (migration 122) still lives on `asset_inventory`. The
register has no ownership states yet, so "confirmed" below means a current
ownership proof in `verifications`.

**Exploit scope.** The admin's scope form offers the customer's register
websites whose ownership proof is current. Adding one goes through the same
check as a typed host. The scope keeps its own copy of the hostname;
`engagement_scope_hosts.asset_id` is a reference only, so no edit to the
register can change what was signed.

## 7. Keeping it current

### 7.1 Event hooks (fast path)

Each existing writer gets one best-effort call after its own write succeeds.
A failure is logged and left to the reconcile job; it never fails the scan,
the agent report or the kit edit (the same "never load-bearing" contract as
`syncAssetInventory()`).

| Hook | Upserts |
|---|---|
| `syncAssetInventory()` (after each scan) | `web_host` assets for the root and every subdomain, `scan_inventory` sources |
| `runEasmDiscovery()` (per scan and sweep) | `web_host` assets, `easm` sources with `discovered_via` |
| Lifecycle sync after a scan | `service` assets for open-port findings, `scan_finding` sources (phase 3) |
| `POST /api/agent/devices`, `POST /api/agent/inventory`, `DELETE` (revoke) | the `device` asset, its source, `last_seen_at`, revocation |
| `/api/kit-watch` create, update, delete | the `kit_item` asset and its source |
| Monitored target add, delete, criticality edit | the `web_host` asset, its `monitored_target` source, the mirrored context (§4.2) |

The decision logic is one pure function, `planAssetSync(existing,
observations, now)`, which returns the upserts, source changes, status changes
and events. The hooks and the reconcile job both call it, so they can't drift.

### 7.2 Reconcile job (slow path)

`src/scripts/reconcile-asset-register.ts` (client from
`createScriptSupabase()`, rule 32) runs daily from an existing scheduled
workflow. Per owner and per source it reads the full source set, then calls
`planAssetSync()`:

- links new rows, marks missing rows `removed_at`, applies the 14-day and 7-day
  staleness rules and recomputes the derived internet-facing value;
- **writes nothing for a source whose read failed** (rule 7), and records the
  failure in `asset_sync_runs`;
- is idempotent: a second run with no source change writes nothing;
- performs the **phase 1 back-fill** on its first run, per owner in batches,
  so the migration itself only creates tables and stays fast.

A run that fails for an owner three times in a row raises one Sentry event
(`workerSentry.ts`), not one per run.

### 7.3 Connected cloud accounts (SC-35, migration 187)

`src/lib/cloudSystems/` reads the lists a connected Azure, AWS or Cloudflare account keeps
of its own resources, and puts every one that is open to the internet on the
register as a `web_host`. It runs daily after the reconcile
(`npm run assets:cloud`), and when a customer connects an account or presses
"Check now" on Integrations (`POST /api/account/cloud-systems`). Agency plan.

- **Azure** (Reader role): public IP addresses and their names, App Service,
  Static Web Apps, Container Apps, Kubernetes API servers, Front Door and CDN,
  API Management, SQL, PostgreSQL and MySQL servers, and storage accounts that
  allow public files.
- **AWS** (the policy in `cloudSystems/types.ts`), in every region the account
  uses: EC2 instances and Elastic IPs in use, internet-facing load balancers,
  CloudFront, RDS instances marked public, S3 buckets open by policy or access
  list, and the names in Route 53's public zones that lead somewhere. An account
  connected before Route 53 was added needs the new policy; until then Route 53
  shows as not read.
- **Cloudflare** (a token with Zone Read and DNS Read, migration 219): every A,
  AAAA and CNAME name in each active zone, with what it points to. Wildcards,
  names with a label that starts with `_`, and names that point to a private
  address without Cloudflare in front are left out. A token that can see no zone
  counts as refused, so it never clears the list.
- **Not listed:** private systems, IPv6-only ones, Google Cloud, and AWS
  services other than these (API Gateway, Lambda URLs and Lightsail, for
  example). A host reached only through a public IP appears as that address.
- **Listing is not permission.** These assets start as "undecided" (§4.4a).
  They get no `monitored_targets` or `asset_inventory` row, so nothing scans
  them or checks their certificate until the customer adds the site.
- **A failed read removes nothing.** Refused details, a timeout or a service we
  aren't allowed to list leave that service's links as they were, and
  Integrations names what wasn't read. Only a service read in full, in every
  region, can mark its missing systems `source_removed`. Disconnecting an
  account ends its links; the assets stay.
- An AWS account connected by role is listed only by the daily job, which has
  the identity that role trusts.

## 8. Product

### 8.1 Register page (`/dashboard/assets/register`)

A tab beside the existing Assets page sections (domain verification,
monitored sites, estate map, discovered assets, lookalikes), which stay as
they are. The estate map remains the "what is each host doing" view; the
register is the "what do we have and who looks after it" view.

- **Columns:** name, kind, responsible, criticality, environment,
  internet-facing (Yes, No, Unknown, with a conflict marker), whose it is, status, tags,
  open findings (web hosts and services, from the estate map counts), last
  seen, seen by. Columns can be hidden.
- **Filters:** kind, status (retired hidden by default), criticality,
  environment, internet-facing, whose it is, responsible (including "Mine" and
  "Unassigned"), tag, seen by, last seen before a date, and a prefix search on
  the name.
- **Sort:** name, criticality, last seen, open findings. Cursor pagination,
  50 rows a page.
- **Summary strip:** counts by kind, and "unknown", "unassigned" and "no
  criticality set" counts, each a link to that filter.
- **Empty state:** "Nothing here yet. Add a site to monitor, list your office
  kit, or install the device agent." Each links to its page.

### 8.2 Asset detail (`/dashboard/assets/register/[id]`)

- **Context panel:** every §4 field, editable by those allowed (§10), with the
  internet-facing explanation in words ("Yes: our scan reached it from the
  internet on 3 December").
- **Seen by:** the provenance list (§4.6) with dates.
- **What we know:** for a web host, the estate map's card (web, certificate,
  exposed services) and its open findings, linking to the Explorer filtered to
  the host; for a device, OS, agent version, patch status and last report,
  linking to the device page; for kit, model, version, check status and
  end-of-life, linking to Kit Watch. These are read from the sources at
  request time, never copied.
- **Related:** `serves` and `replaces` relations, with suggestions to confirm
  or dismiss, and "Link to…" to make one by hand.
- **History:** `asset_events`, newest first.
- **Threat exposures:** once Threat Watch phase 2 is built, this asset's
  exposures.

### 8.3 Bulk edit (phase 2)

**Built 2026-12-28** as `POST /api/asset-register/bulk`, with checkboxes on
the register page: criticality, environment, responsible person (a team
member or nobody) and status, on up to 500 selected assets, sent 25 at a time.
Each asset goes through `editAsset`, so its roles, history and audit row are
those of a single edit. A refusal is listed with its reason and doesn't stop
the rest. It differs from the design below: no internet-facing, tags or
"every host under this domain" yet, and no extra audit row for the batch.

On a selection of at most 500 rows: set criticality, environment, responsible
person, internet-facing (manual), status (retire or reactivate), add or
remove tags. "Apply to every host under this domain" selects all `web_host`
assets whose key ends in `.<domain>`, plus the domain itself. The confirmation
names the number of assets and the change. Each asset changed gets its own
audit row and event (§11), as Threat Watch's bulk actions do.

### 8.4 CSV export (phase 2)

**Built 2026-12-24** as `GET /api/asset-register?format=csv`
(`src/lib/assetRegister/csv.ts`), with a download button on the register page.
It differs from the design below: no tags column yet, not streamed, and over
20,000 matches it refuses instead of cutting the list short.

`GET /api/assets/export?format=csv` with the page's current filters: one row
per asset with every §4 field, tag names joined by `; `, and the sources.
Built with the existing `csvCell()` (`src/lib/csv.ts`), which neutralises
spreadsheet formula injection. **CSV only: no XLSX, no new npm dependency**
(THREAT-WATCH.md §11: master's deploy size). Streamed, capped at 20,000 rows,
rate limited, and audited (`asset.exported`, with the filter and the row
count, never the rows).

### 8.4b When a website was last penetration tested

Built with batch 52 (`src/lib/assetRegister/lastTests.ts`): a column in the
list and the CSV, and a card on the asset's page. It is read from published
engagement reports, not stored: the newest one whose scope still included the
site, with its latest retest. A draft report, a system left out and one taken
out part-way don't count. We know only about our own tests, so the register
says "None with us", never "never tested", and a failed read says so.

### 8.4a Importing a list

**Built 2026-12-28** as `POST /api/asset-register/import`
(`src/lib/assetRegister/importList.ts` compares, `importStore.ts` saves), with
"Import a list" on the register page for anyone who may edit. An .xlsx or .csv
with a Name column, up to 5,000 rows. The page shows what each row would do
before anything is saved.

- **Matching** is by hostname, label or your own name, ignoring case. A name
  that fits two assets, or a second row for the same asset, is reported, never
  guessed.
- **Changing:** owner, your name, criticality, environment and notes, through
  the same `editAsset` as editing by hand, so roles, history, the audit log
  and the monitored-site mirror are the same. An empty cell changes nothing.
- **Adding** is office kit only, by the account owner on Pro and up, within
  Kit Watch's own limit. A website has to be proved and monitored first, and a
  device joins when its agent reports, so those rows say so.
- **Never taken from a file:** internet-facing, whose it is, status and dates.
  Those come from evidence.
- Importing the same file twice changes nothing the second time, so a list
  that stopped half-way is simply imported again.

### 8.5 UX

- **WCAG 2.2 AA:** status and internet-facing use an icon plus text, never
  colour alone; every control is keyboard-operable with a visible focus;
  targets are at least 24×24 px; the bulk-select checkbox column has a
  "Select all on this page" control with a live-region count.
- **Mobile:** the existing mobile table pattern (`ARCHITECTURE-NOTES.md`):
  cards under `md`, with name, kind and status on the first line.
- **Themes:** theme tokens only (`text-cybertext`, `cybermuted`, `danger`,
  `warning`), never `text-white`; rendered inside `AppShell` with no page
  chrome of its own; composed from `src/components/ui/`.
- **Plain English:** "Unknown: we haven't seen this site in a scan for 14
  days. It may be gone, or it may not have been scanned." Never "safe", never
  "offline".

## 9. Plans

Proposed split, for the owner to confirm (§17, question 3):

| Feature | Basic | Pro | Agency | Lookout Essentials | Lookout Assured |
|---|---|---|---|---|---|
| Register page, detail, single-asset edit (criticality, environment, responsible, status, notes) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Device and kit rows | follow the device agent and Kit Watch gates (Pro and above) |||||
| Tags, bulk edit, CSV export, asset filters in Fix First and the Explorer | – | ✓ | ✓ | ✓ | ✓ |
| Relations (`serves`, `replaces`) and services | – | ✓ | ✓ | ✓ | ✓ |
| Saved views | – | ✓ | ✓ | ✓ | ✓ |
| Register across clients (portfolio) | – | – | ✓ | – | ✓ |
| `GET /api/v1/assets` and context writes by API | – | – | ✓ | – | ✓ |

Basic gets the register because Basic can already set criticality and
environment on its monitored sites today: taking that away would be a
regression. The Pro and Agency rows follow Threat Watch §14's split (per-asset
tools on Pro and both Lookout plans, API on Agency and Lookout Assured), so
gating is `planGate(…, "basic" | "pro" | "agency")` through `planAccess.ts`
(rule 17) with no new tier. `src/lib/assetRegister/access.ts` wraps it, as Threat
Watch §12 plans for `threatWatch/access.ts`.

## 10. Tenancy, roles and RLS

### 10.1 Tenancy key

Every table carries `owner` and is filtered by it. Access goes through one SQL
helper and one TypeScript helper, the same ones Threat Watch §6.1 specifies:

- SQL: `public.caller_can_view_owner(owner uuid)`, `SECURITY DEFINER`,
  `stable`: true for the account itself or a member of its team. It reads
  `team_members` inside the function, never inline in a policy (rule 25).
  Whichever of register phase 1 and Threat Watch phase 2 merges first
  creates it; the other uses it.
- TS: `callerCanView` and `callerCanActFor` (`teamAccess.ts`).

When P2-6 (organisations and client workspaces) adds `workspace_id`, it
changes those two helpers. The register's policies and routes call only the
helpers, and its unique keys are `(owner, …)`, which P2-6 extends like every
other table's.

### 10.2 Roles

| Action | Account owner | Team admin | Team developer | Team member / auditor |
|---|---|---|---|---|
| View the register, detail and history | ✓ | ✓ | ✓ | ✓ |
| Edit criticality, environment, internet-facing, whose it is, status | ✓ | ✓ | – | – |
| Set the responsible person, tags, notes | ✓ | ✓ | ✓ | – |
| Bulk edit, confirm relations | ✓ | ✓ | – | – |
| Create, rename or delete tags | ✓ | ✓ | – | – |
| CSV export | ✓ | ✓ | ✓ | – |

Criticality and environment stay a business decision, as 067 made them
(owner only today); this widens them to team admins, and §17 question 4 asks
the owner to confirm. `callerCanActFor()` grants admin **and** developer, so
the register needs an admin-only check for the first and fourth rows.

### 10.3 Devices and team members

Devices are owner-only today (`/api/agent/devices` serves the account owner
alone, and `agent_devices` has no policies). Until the owner decides
otherwise (§17, question 5), **device assets are visible to the account owner
only**: the `assets` read policy is `caller_can_view_owner(owner) and (kind
<> 'device' or owner = auth.uid())`, and the routes apply the same rule.
`asset_sources.detail` never holds a token, token prefix or inventory.

### 10.4 RLS summary

- `assets`, `asset_sources`, `asset_events`, `account_tags`, `asset_tags`,
  `asset_relations`: `SELECT` through `caller_can_view_owner(owner)` (with the
  device rule above, applied to `asset_sources`, `asset_events`,
  `asset_tags` and `asset_relations` through a `SECURITY DEFINER`
  `caller_can_view_asset(asset_id)`, never an inline sub-select of `assets`,
  rule 25). No client write policies: writes go through API routes with the
  service role, after the role checks in §10.2.
- `asset_sync_runs`: service role only.
- Each gets an `rls.db.test.ts` entry with owner, team viewer, team admin and
  other-account cases, plus a device-row case for a team member.

## 11. Audit log

All writes go through `logAuditEvent` (`audit.ts`), best-effort, never gating
the action (rule 22), in the stable `"<resource>.<verb>"` form:

| Action | When |
|---|---|
| `asset.context_changed` | Criticality, environment, internet-facing (manual) or display name changed. Metadata: field, from, to |
| `asset.responsible_changed` | Responsible person set or cleared (metadata holds the user id or "free text", never the free-text value) |
| `asset.ownership_changed` | Whose a website is changed. Metadata: from, to |
| `asset.retired` / `asset.reactivated` | Status set or cleared by a person |
| `asset.tagged` / `asset.untagged` | A tag added or removed |
| `asset.related` / `asset.relation_dismissed` | A `serves` or `replaces` relation confirmed or dismissed |
| `asset.deleted` | An asset with no live source deleted |
| `asset.bulk_updated` | A bulk edit: one event listing the asset ids and the change, alongside one per-asset event above |
| `asset.exported` | CSV export: filter and row count |
| `asset_tag.created` / `asset_tag.renamed` / `asset_tag.deleted` | Tag vocabulary changes |

Sync-driven changes (`active` ↔ `unknown`, sources linked or removed) are
recorded in `asset_events` with `actor` null, not in the audit log, which
would otherwise fill with routine scan bookkeeping. `asset_events` is the
customer-visible history; the audit log is the record of what people did.

## 12. Erasure and retention

- **Account erasure** (`accountErasure.ts`) deletes the `auth.users` row;
  every register table cascades from `owner`, so nothing extra is needed. The
  erasure test gains an assertion that no register rows remain.
- **A team member's erasure** sets `responsible_user`, `retired_by`,
  `context_updated_by`, `tagged_by`, `decided_by` and `created_by` to null.
  `asset_events.actor` is also `on delete set null`. Their name is never
  copied anywhere.
- **Free text** (`responsible_name`, `notes`, `display_name`) may name a
  person. It is customer-entered account data, removed with the account. The
  privacy notice should say the register can hold such names (§17,
  question 7).
- **Retention:** `asset_events` keeps 13 months (`cleanup-retention.ts`).
  Assets and their sources are kept while the account exists; the system
  never deletes an asset on its own (§3.7).

## 13. Performance

Design target: 10,000 assets per account (`asset_inventory` can hold
thousands of subdomains for a large domain) and 50 accounts in an agency
portfolio.

- **Indexes:**
  - `assets (owner, kind, asset_key)` (the unique key);
  - `assets (owner, status, kind, label, id)` for the default list and its
    cursor;
  - `assets (owner, criticality)`, `assets (owner, responsible_user)`;
  - `asset_sources (owner, source, source_id)` for the hooks and reconcile;
  - `asset_sources (asset_id)`;
  - `asset_tags (owner, tag_id)` for tag filters;
  - `asset_events (asset_id, at desc)`;
  - `asset_relations (owner, state)` for suggestions.
- **Lists** are cursor-paginated and filter only on indexed columns. Search is
  a prefix match on `label`. A filter the schema can't serve from an index is
  refused rather than run slowly, as Threat Watch §11 does.
- **Open-finding counts** on the register come from the estate map's existing
  per-host counts for the page of rows shown, never a count over all
  findings per request.
- **Findings filters** (§6.3) resolve to a host set with one indexed query;
  the in-memory findings filter is unchanged.
- **The portfolio** groups counts by `(owner, status, kind)` per account from
  the index, one query for all accounts the caller can view.
- **Sync:** hooks upsert in one batch per call (a scan's whole subdomain list
  is one statement). The reconcile job works per owner, reads each source
  once, and writes only differences.
- **Acceptance numbers:** register list p95 under 300 ms at 10,000 assets;
  a bulk edit of 500 assets under 5 s; the portfolio under 1 s for 50
  accounts; a reconcile run with no changes writes nothing.
- **No new npm dependencies** (THREAT-WATCH.md §11). Each phase's PR states
  its built-size delta.

## 14. Security

| Rule | How the register follows it |
|---|---|
| 7: a failed lookup is `error` | A failed source read changes nothing; staleness and removal need a successful read (§3.7, §7.2) |
| 16: service-role key never client-side | All writes are API routes with `supabaseAdmin`. Pages read through RLS or through routes |
| 17: plan gating via `planAccess.ts` | `assetRegister/access.ts` wraps `planGate` with §9's tiers; never gates on `plan` alone |
| 18: `getClientIp` | Rate limits on edit, bulk edit and export |
| 20: stored secrets | No secrets. `asset_sources.detail` never holds device tokens or inventories |
| 22: audit vocabulary | `asset.*` and `asset_tag.*` (§11) |
| 23: RLS on every table | §10.4 |
| 24: idempotent migrations | `create … if not exists`, `add column if not exists`, `drop policy if exists` before `create policy` |
| 25: no self-referencing policy | `caller_can_view_owner()` and `caller_can_view_asset()` are `SECURITY DEFINER` |
| 31: `respondInternalError` | Every non-admin route |
| CSP nonce | No inline scripts; `csp.spec.ts` covers the new pages |

Also:

- **Input:** every route validates with zod (lengths and enums as in §5); tag
  and responsible-user ids must belong to the caller's account; unknown keys
  are dropped.
- **Output:** free text is rendered as text, never HTML. CSV cells go through
  `csvCell()`.
- **URLs:** filters in a URL use ids and fixed values only, never an email
  address or a tag name.
- **No new traffic:** the register adds no probing, discovery or scanning. A
  `serves` suggestion is a string comparison on data we already hold.

## 15. Testing

Coverage thresholds only go up (rule 4). Each phase includes:

- **Unit tests (Vitest), next to each module:** asset-key normalisation (case,
  trailing dot, port, punycode, `http`/`https` pairs);
  `planAssetSync()` (new, seen again, stale by window and kind, source
  removed, revoked, failed read changes nothing, retired never overridden,
  reappearance, idempotent re-run); `effectiveInternetFacing()` (every row of
  §4.3, including the conflict and stale evidence); relation suggestions
  (exact FQDN only, dismissed pairs not re-offered, `replaces` copying
  context); the filter schema (every filter, and refusal of unindexed ones);
  the role table in §10.2. API route tests go under `src/__tests__/api/`.
- **`estatePriority.test.ts`:** ranks from the register equal ranks from
  `monitored_targets` for the same inputs; a subdomain with `high`
  criticality now ranks higher; a failed register read gives `complete:
  false`.
- **DB and RLS tests (`tests/db/`):** each new table's owner, team viewer,
  team admin and other-account cases; device rows hidden from team members;
  no client writes; the migration re-applies idempotently; erasure leaves no
  rows.
- **E2E (Playwright, mocked Supabase, rule 30):** the register list, filters,
  detail, single edit, bulk edit and export on desktop and phone, dark theme,
  keyboard flow, empty and error states, and `csp.spec.ts` on the new pages.

## 16. Reuse map

| Existing | Used for |
|---|---|
| `monitored_targets` criticality and environment (067), `targetCriticality.ts` | Field values and the back-fill |
| `asset_inventory` (022, 049), `assetInventory.ts`, `easmDiscovery.ts`, `easmPipeline.ts` | `web_host` sources and the sync hooks |
| `estateMap.ts`, `GET /api/estate/map` | The "What we know" card and open-finding counts for web hosts |
| `estatePriority.ts` (`loadTargetContexts`, `buildTargetContexts`, `buildHostSignals`, the multipliers, `explainFactors`) | Context reader switch (§6.1), the "live" signal for derived internet-facing |
| `findingLifecycle.ts` (`hostOf`), `findingsView.ts`, `/api/findings` | Host keys, asset filters on findings (§6.3) |
| Device agent (086), `deviceAgent/access.ts`, `/api/agent/devices`, `/api/agent/inventory` | `device` sources, gate, owner-only visibility |
| Kit Watch (088), `kitWatch/`, `/api/kit-watch` | `kit_item` sources and gate |
| E-81 `findingStatus.ts` (branch `claude/finding-workflow-271ebc`) | The shared status vocabulary (§6.5) |
| Threat Watch §4.2, §4.5, §6, §11 | Asset kinds and keys, saved views, tenancy helpers, performance rules |
| `teamAccess.ts`, `planAccess.ts`, `audit.ts`, `csv.ts`, `rateLimit.ts`, `apiError.ts`, `scriptSupabase.ts`, `workerSentry.ts`, `cleanup-retention.ts`, `accountErasure.ts` | Platform plumbing |

## 17. Open questions for the owner

These are tracked together as OT-84 in the private repo's
`docs/OWNER-TODO.md`. Phase 1 can start once questions 1, 2 and 4 are
answered; the rest can be decided before the phase that needs them.

**Decisions (owner, 2026-12-14):** Q1 hybrid confirmed. Q2 Threat Watch
phase 2 goes first; the register absorbs `threat_assets` in register phase 3
(§6.4). Q4 the account owner and team admins may change criticality and
environment; viewers may not. Q3 and Q5 to Q10 are still open, and phase 1
uses this document's recommended defaults for them: every paid plan gets the
register and single edits (Q3), devices stay owner-only (Q5), fresh scan
evidence beats a manual "no" with the conflict shown (Q6), free-text
responsible names are allowed (Q7), no new kinds (Q8), no manual assets (Q9),
and a retired asset seen again is flagged on the register only, with no email
(Q10).

1. **Model.** Confirm the hybrid (§3.4): a register table that links to the
   sources rather than replacing them or being a view.
2. **Order with Threat Watch.** Build register phase 1 before Threat Watch
   phase 2, so Threat Watch uses `assets` from the start (recommended), or
   let Threat Watch phase 2 go first and absorb `threat_assets` later (§6.4)?
3. **Plan split.** Confirm §9: register and single edits on every paid plan;
   tags, bulk edit, export, filters, relations and saved views on Pro and up
   and both Lookout plans; portfolio and API on Agency and Lookout Assured.
4. **Who can change criticality and environment.** Today only the account
   owner can. Widen it to team admins (§10.2, recommended), or keep it
   owner-only?
5. **Devices for team members.** Devices are owner-only today. Keep device
   assets owner-only in the register (the default here), or show them to the
   team read-only?
6. **Internet-facing precedence.** Confirm §4.3: fresh scan evidence that an
   asset answered from the internet overrides a manual "not internet-facing",
   with the conflict shown.
7. **Names in free text.** The responsible person can be free text, which may
   name someone without a login. Confirm the privacy notice covers
   customer-entered names in account data, or should be updated.
8. **More kinds later.** Should Microsoft 365 and Google Workspace tenants,
   connected repositories and cloud accounts become asset kinds in a later
   phase? They are out of scope here (§20).
9. **Manual assets.** Should a customer be able to add an asset no source has
   seen (a server without the agent)? Such an asset could carry context and
   tags but would never be checked. Out of scope here unless you want it.
10. **A retired asset seen again.** Show it on the register only (the
    default), or also send an email, as new hostnames do today?

## 18. Phased plan

Four PRs, each shippable on its own behind `ASSET_REGISTER_ENABLED` (off by
default; the page and nav item are hidden while it is off, but the sync and
back-fill run, so the data is ready when it is switched on). Each runs the
full gate (rule 1), one build at a time (rule 5). Switching the flag on is an
owner step, raised as its own OT item when phase 1 is built.

### Phase 1: register foundation (M)

- **Scope:** migration `asset_register` (§5.1) and `caller_can_view_owner()`
  if Threat Watch hasn't created it; `src/lib/assetRegister/` (`keys.ts`,
  `sync.ts` with `planAssetSync()`, `internetFacing.ts`, `access.ts`,
  `store.ts`); hooks in the asset-inventory sync, EASM, device and kit
  routes (§7.1); the reconcile job with the back-fill (§7.2); `web_host`,
  `device` and `kit_item` kinds; criticality and environment moved to the
  register with mirroring onto `monitored_targets` (§4.2);
  `loadTargetContexts()` reading the register; the register page and detail
  with single-asset edits; `asset_events` history; `asset.*` audit; flag.
- **Acceptance:**
  - After the back-fill, every monitored site, inventory hostname, device and
    kit item has exactly one asset, and `http`/`https` pairs collapse to one.
  - Fix First ranks are unchanged for every existing account until someone
    edits context (snapshot test over fixtures).
  - Editing criticality on the register or on the monitored-sites card shows
    the same value in both places.
  - A failed source read leaves every asset and source unchanged.
  - A revoked device goes `unknown` with "Retire" offered; a host unseen for
    14 days goes `unknown`; a retired asset seen again stays retired and is
    flagged.
  - A team member can't see device assets (RLS test); viewers can't edit.
  - Register list p95 under 300 ms at 10,000 assets.
  - No new dependencies.
- **Depends on:** answers to §17 questions 1, 2 and 4.
- **Status (2026-12-14): built, behind the flag.** What landed:
  - Migration `asset_register` (`assets`, `asset_sources`, `asset_events`,
    `asset_sync_runs`, `caller_can_view_asset()`), reusing Threat Watch's
    `caller_can_view_owner()`.
  - `src/lib/assetRegister/`: `keys`, `sync` (`planAssetSync()`),
    `internetFacing`, `access`, `filters`, `labels`, `edit` (`planAssetEdit()`),
    `observe`, `store`, `hooks`, `service`, `http`.
  - Hooks in the scan's asset-inventory sync, EASM discovery, the device agent
    (enrol, inventory, revoke) and Kit Watch (add, edit, delete); the
    monitored-sites card notifies the register when a site is added or removed.
  - `npm run assets:reconcile` runs nightly in `data-retention-cleanup.yml`;
    its first run is the back-fill. A source that fails three runs in a row
    goes to Sentry.
  - `context_updated_at` is set only when a person changes criticality or
    environment. `loadTargetContexts()` lets the register override
    `monitored_targets` only where it is set, so Fix First ranks are unchanged
    until someone edits (`fixFirstParity.test.ts`).
  - The monitored-sites criticality card now saves through
    `PUT /api/asset-register/site`, the same write path as the register, so
    both always agree. It works with the flag off.
  - Pages `/dashboard/assets/register` and `/dashboard/assets/register/[id]`,
    and an Assets tab strip, all hidden while the flag is off.
  - Not in phase 1: sorting by open findings (the list shows the count, read
    from the estate map, for your own account only).

### Phase 2: tags, bulk edit, export and asset filters (M)

- **Scope:** migration `asset_tags_relations` (tags part); tag management;
  tags on the register and detail; bulk edit (§8.3); CSV export (§8.4);
  internet-facing manual value and conflict display; asset filters in Fix
  First, the Explorer, `GET /api/findings` and the findings CSV (§6.2, §6.3);
  Pro gating for these.
- **Acceptance:**
  - A tag renamed once shows the new name everywhere it is used.
  - A 21st tag on an asset is refused; a 201st tag on an account is refused.
  - A bulk edit of 500 assets writes 500 per-asset audit rows and one bulk
    row, in under 5 s.
  - The CSV opens in a spreadsheet with no formula executed (a cell starting
    `=` is neutralised).
  - Filtering findings by an asset tag returns exactly the findings on hosts
    carrying that tag, on the page, through the API and in the CSV.
  - Manual "not internet-facing" with fresh contrary scan evidence shows the
    conflict and keeps the effective value `true`.
- **Depends on:** phase 1; E-81 merged (it changes `findingsView.ts`,
  `FindingsExplorer.tsx` and `/api/findings`).

### Phase 3: services, relations and the Threat Watch hand-off (M)

- **Scope:** `service` assets from open-port findings with `parent_asset_id`;
  `asset_relations` (`serves`, `replaces`) with suggestions, confirm and
  dismiss, and context copy on `replaces`; derived internet-facing for devices
  through `serves`; `ensureAsset()` and the read API Threat Watch's engine
  uses; the THREAT-WATCH.md pointers (§6.4).
- **Acceptance:**
  - A closed open-port finding leaves its service asset, which goes `unknown`
    after 14 days.
  - A re-enrolled device with the same hostname and OS is suggested as
    replacing the revoked one; confirming copies context and retires the old
    asset.
  - A device and a web host are never linked without a person's
    confirmation (unit test over every suggestion path).
  - Threat Watch's engine can upsert and read assets by `(owner, kind,
    asset_key)` with no second asset table.
- **Depends on:** phase 2. Threat Watch phase 2 depends on this phase's
  `ensureAsset()` if §17 question 2 is answered "register first".

### Phase 4: saved views, portfolio and API (M)

Saved and starter views are built (`src/lib/assetRegister/views.ts`), on every
plan that has the register. The portfolio and the API are not.

- **Scope:** `saved_views` with scopes (§6.5), built with or after Threat
  Watch phase 7a; starter register views ("Mine", "Unassigned", "High
  criticality", "Unknown", "Internet-facing"); the portfolio register across
  viewable accounts (Agency); `GET /api/v1/assets` and context writes by API
  key with `assets:read` and `assets:write` scopes (Threat Watch §7.1's scoped
  keys); `docs/API.md`.
- **Acceptance:**
  - A saved view's filters give the same rows on the page and through the API.
  - A personal view is invisible to teammates (RLS test).
  - The portfolio loads 50 accounts in under 1 s and shows no other tenant's
    assets (three-account db test).
  - A key without `assets:write` gets `403`.
- **Depends on:** phase 3; Threat Watch phase 3 for scoped API keys.

**Order and size:** 1 (M) → 2 (M) → 3 (M) → 4 (M). Phase 1 can run before or
alongside E-81's merge (it touches none of E-81's files except reading
`findingsView.ts`). Phase 2 waits for E-81.

## 19. Risks

| Risk | Mitigation |
|---|---|
| Two copies of criticality and environment drift during the move | One write route updates both; a reconcile check reports any monitored target whose mirrored value differs; readers use the register only |
| A large domain's subdomains bloat the register | It mirrors `asset_inventory` one-to-one, which already holds them; lists are filtered and cursor-paginated on indexes; acceptance tested at 10,000 assets |
| A wrong cross-kind link spreads context | No automatic merges; `serves` suggested only on exact FQDN; every link confirmed by a person and reversible |
| Staleness marks a weekly-scanned Basic site `unknown` | The 14-day window covers two weekly scans; "unknown" is worded as "not seen", never "gone" |
| A false "gone" after a failed source read | Rule 7: no change without a successful read; `asset_sync_runs` records failures |
| Order with Threat Watch phase 2 | §6.4 covers both orders; §17 question 2 picks one |
| Conflicts with E-81 | This PR touches only this file and `ENHANCEMENTS.md`; phase 2 waits for E-81 and rebases onto it |
| Free text names people | Plain text, length-capped, removed with the account; §17 question 7 |
| Device visibility widened by accident | Owner-only device rows in RLS and routes, with a db test for a team member |
| Deploy size | No new dependencies; each phase states its built-size delta |

## 20. Not in scope

- **Scanner import** (Nessus, Defender, OpenVAS and similar; gap 3 of the
  2026-12-14 analysis). It is a separate positioning decision for the owner.
  The register would hold imported hosts as `web_host` or `device` assets if
  it is ever built, but nothing here depends on it.
- **New discovery.** No new probing, network sweeps from the agent, port
  scans or DNS brute force beyond what exists today and its current gates.
- **Asset kinds beyond the four.** Microsoft 365 and Google Workspace
  tenants, repositories, cloud accounts and manual assets (§17, questions 8
  and 9).
- **Automatic merging** across kinds, and automatic deletion of assets.
- **Sync with outside asset systems** (CMDBs, endpoint managers) in either
  direction.
- **Remote actions on devices.** The agent only reads.
- **Lookalike domains** (053): they belong to someone else, so they are not
  the customer's assets.
- **Exports other than CSV** (no XLSX or DOCX: each would need a dependency).
- **Pricing per asset** or any change to plan caps.
