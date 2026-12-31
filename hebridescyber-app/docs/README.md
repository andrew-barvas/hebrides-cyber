# Documentation map

> **Moved 2026-11-20:** `marketing/`, `legal/`, the competitor and strategy
> reviews, the Exploit, Lookout and sprint plans, the owner to-do list and
> setup runbook, the roadmap, product ideas and reviews, the gap analysis,
> the one-page overview and the audits are now in a private repo. Rows below
> marked "private" name the file there; see [`PRIVATE-DOCS.md`](PRIVATE-DOCS.md).

Which doc answers which question. No original content lives here — every
row links to the file that owns that topic; if you find the same fact
stated in two places, one of them is wrong and should be pointing here
instead.

## Two-root repo layout

`marketing/`, `action/`, and the primary `.github/workflows/` (including
`deploy.yml` and `scheduled-scans.yml`) live at the **git root**
(`hebrides-cyber/`), one level *above* this app (`hebridescyber-app/`),
which has its own `package.json` and this `docs/` folder. Every workflow,
including `on-demand-scan.yml`, is in the repo-root `.github/workflows/`
(listed in [`WORKFLOWS.md`](WORKFLOWS.md)); GitHub only executes workflows
from there. If something "isn't
there," check the other root before concluding it's missing — this has
caused a real mistake before (see the frozen engineering log's 16 Aug
entry).

## "I want to..."

| Question | Doc |
|---|---|
| ...get this running locally, deploy it, or set GitHub Secrets | [`../README.md`](../README.md) |
| ...understand what the product does, who it's for, and see user stories | [`USER-GUIDE.md`](USER-GUIDE.md) |
| ...get an executive summary and the detail of each product (Scanner, Lookout, Exploit) and what each is waiting on | [`PRODUCTS.md`](PRODUCTS.md) |
| ...see what changed since 2026-11-18, in plain English, by product | [`CHANGELOG-2026-11.md`](CHANGELOG-2026-11.md) |
| ...know what every GitHub Actions workflow does, its schedule, secrets, and what a failure means | [`WORKFLOWS.md`](WORKFLOWS.md) |
| ...see the high-level system picture / data flow | [`architecture.md`](architecture.md) |
| ...see architecture / workflow / data-model **diagrams** (Mermaid, renderable to SVG/PNG) | [`diagrams/`](diagrams/README.md) |
| ...see the data model, ER diagram and RLS/tenant-isolation tiers | [`DATA-MODEL.md`](DATA-MODEL.md) |
| ...hand a funder/buyer a one-page, claim-verified overview | `ONE-PAGE-OVERVIEW.md` ([private](PRIVATE-DOCS.md)) |
| ...see the scanner audit of 2026-12-31: versions, coverage gaps, tools considered, what changed | [`security/SCANNER-UPGRADE-REPORT.md`](security/SCANNER-UPGRADE-REPORT.md), then the [roadmap](roadmap/SCANNER-TOOLCHAIN-ROADMAP.md) |
| ...see how we compare with Burp Suite and why Burp MCP is not used | [`BURP-PARITY.md`](BURP-PARITY.md) |
| ...understand the AI triage layer, its limits and data handling | [`AI-TRIAGE-DESIGN.md`](AI-TRIAGE-DESIGN.md) |
| ...read the independent critical product/security/UX review (dated) | `PRODUCT-REVIEW-2026-10.md` ([private](PRIVATE-DOCS.md)) |
| ...understand the security model, threat handling, retention | [`security.md`](security.md) |
| ...use the public REST API or the packaged GitHub Action | [`API.md`](API.md) |
| ...see the penetration-test routes and webhook events, which are built but **not launched** | [`EXPLOIT-API.md`](EXPLOIT-API.md) |
| ...know exactly what exists, how it's triggered, and how it's *actually*
  gated by plan (as opposed to how it's advertised) | [`FUNCTIONALITY-MATRIX.md`](FUNCTIONALITY-MATRIX.md) |
| ...know how this compares to Intruder/Probely/Astra/etc., and where the
  real product gaps are | `COMPETITIVE-ANALYSIS.md` ([private](PRIVATE-DOCS.md)) |
| ...see the backlog of things that could be built, with reasoning and an
  ID to reference | [`ENHANCEMENTS.md`](ENHANCEMENTS.md) |
| ...weigh a new product or revenue line (who pays, effort, kill criteria), or log an emerging threat against product ideas | `PRODUCT-IDEAS.md` ([private](PRIVATE-DOCS.md)) |
| ...see the detailed design for the Lookout managed exposure review (P-06): tools, workflow, tiers, risks, owner decisions | `DEFENSIVE-ASSESSMENT-PLAN.md` ([private](PRIVATE-DOCS.md)) |
| ...see which other tools could feed Lookout: 50 candidates scored for fit, a top 10 and a test plan | [`LOOKOUT-TOOL-SHORTLIST.md`](LOOKOUT-TOOL-SHORTLIST.md) |
| ...see the design and phased build plan for Threat Watch, the per-threat "am I affected?" dashboard (built to phase 7b) | [`THREAT-WATCH.md`](THREAT-WATCH.md) |
| ...know what each number on the Overview's Pulse panel counts, and why there's no estate score | [`PULSE.md`](PULSE.md) |
| ...see the asset register's model, access rules and phases | [`ASSET-REGISTER.md`](ASSET-REGISTER.md) |
| ...see how the lookout./exploit. product sites are routed, the competitor page review behind them, and what Exploit needs before launch | [`PRODUCT-SITES.md`](PRODUCT-SITES.md) |
| ...see what's actually blocking this from being safe to sell/scale, with
  verifiable exit criteria | `ROADMAP.md` ([private](PRIVATE-DOCS.md)) |
| ...see what stands between this and a paid launch, with acceptance criteria | `LAUNCH-PRIORITY.md` ([private](PRIVATE-DOCS.md)) |
| ...pick up where the last session left off: current state, working rules, and the next five features with full briefs | [`NEXT-STEPS.md`](NEXT-STEPS.md) |
| ...know what to actually work on next, sprint by sprint | `SPRINT-PLAN.md` ([private](PRIVATE-DOCS.md)) |
| ...get oriented as a new contributor | [`ONBOARDING.md`](ONBOARDING.md) |
| ...know the rules for writing or extending a scanner check | [`SCANNER-CONVENTIONS.md`](SCANNER-CONVENTIONS.md) |
| ...read the Terms of Service, or see the reasoning behind it and what still needs solicitor review | live at `/terms` (`src/app/terms/page.tsx`); reasoning and open items in `legal/terms-of-service-draft.md` ([private](PRIVATE-DOCS.md)) — see `docs/ROADMAP.md` BETA-B1 |
| ...understand *why* a past architectural decision was made (BullMQ
  deletion, Azure Container Apps rejection, etc.) | [`decisions/ENGINEERING-LOG-2026-08.md`](decisions/ENGINEERING-LOG-2026-08.md) (frozen — historical only, see its own banner) |
| ...see day-to-day coding conventions and the deep technical reference | [`../CLAUDE.md`](../CLAUDE.md) |
| ...find consultancy service-line market pricing (pen tests, IR retainers,
  compliance advisory) — a different question from the product-competitor
  one above | `marketing/09-competitor-services-catalogue.md` ([private](PRIVATE-DOCS.md)) |

## Ownership rules (so nothing gets duplicated)

- **`FUNCTIONALITY-MATRIX.md`** owns *what exists and how it's gated*.
  **`USER-GUIDE.md`** owns *what a feature is for and how a customer uses
  it*. **`CLAUDE.md`** owns *how the code implements it*. Never restate one
  in another — link instead.
- **`ENHANCEMENTS.md`** owns *what could be built and why*, no commitment,
  no dates. **`ROADMAP.md`** owns *stage-gate readiness* (POC/Beta/Live exit
  criteria). **`SPRINT-PLAN.md`** owns *near-term execution ordering* — the
  next 3 sprints, concretely sequenced. All three reference `ENHANCEMENTS.md`
  items by `E-nn` ID only, never restating their content; where
  `SPRINT-PLAN.md` and `ROADMAP.md` conflict on priority, `ROADMAP.md`'s
  business-readiness blocks win.
- **`COMPETITIVE-ANALYSIS.md`** owns SaaS product comparison (Intruder,
  Probely, Astra, etc.). **`../../marketing/09-competitor-services-catalogue.md`**
  owns consultancy service-line market pricing (pen tests, IR retainers).
  Different questions; they cross-reference, never duplicate.
- **`decisions/ENGINEERING-LOG-2026-08.md`** owns *history*. It is frozen —
  nothing forward-looking gets written back into it, and nothing in it
  should be trusted as current without checking the file it points to
  instead.

## Standing rule for every doc in this folder

**Docs describe the system as it is, including what's broken or
unenforced.** Where the product doesn't yet do what it's sold to do (see
`FUNCTIONALITY-MATRIX.md` §5/§6 for the current list), say so plainly and
link the tracking item — don't silently describe the aspiration as if it
were shipped. The roadmap is where aspiration belongs; everything else
describes reality.
