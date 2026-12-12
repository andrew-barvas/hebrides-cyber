-- Migration 089: Phishing awareness — simulated phishing and staff training
-- (docs/PHISHING-AWARENESS-DESIGN.md §6.4, §6.7, §6.8).
--
-- A customer runs a simulated phishing email to their own staff, under a
-- written authorisation. Anyone who clicks sees a short lesson; training rules
-- can assign optional or required training afterwards.
--
--   phishing_authorizations  the customer's written authorisation: who signed,
--                            the staff email domains it covers, the sending
--                            window and its expiry
--   phishing_templates       versioned simulation emails: ours (owner null,
--                            the library) or a customer's own. draft →
--                            in_review → approved → retired. Every link is
--                            replaced at send time with the recipient's
--                            tracked lesson link, and check_results stores what
--                            the sanitiser removed and the brand check found
--   phishing_campaigns       one send of one template version to a list of
--                            staff, inside the authorisation's window
--   phishing_recipients      one person in one campaign; the token is stored
--                            only as a SHA-256 hash
--   phishing_events          scanned / clicked / submitted / reported, one row
--                            per recipient and type. No IP address and no
--                            typed field value is ever stored
--   training_rules           trigger (everyone / clicked / submitted / repeat),
--                            course, required, due date, reminders and the
--                            named compliance contact for escalation
--   training_assignments     one course for one person: assigned, due,
--                            completed, reminders, escalation and waiver
--
-- All service role only (RLS on, no policies), like finding_assignments
-- (078): every read and write goes through an API route or the scheduled job,
-- which apply the plan gate, the per-person visibility rule (§6.8) and the
-- PHISHING_ENABLED send guard. Everything cascades from auth.users, so account
-- erasure removes it. Retention (12 months, design ⚑ D7) is applied by
-- src/scripts/cleanup-retention.ts.
--
-- Idempotent — safe to re-run.

create table if not exists public.phishing_authorizations (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  authorised_by_name text not null check (length(authorised_by_name) between 1 and 120),
  authorised_by_email text not null check (length(authorised_by_email) between 3 and 254),
  -- The customer's own staff email domains, lowercased. A recipient outside
  -- them is refused at send time.
  domains text[] not null check (cardinality(domains) between 1 and 20),
  scope text not null default 'listed' check (scope in ('all_staff', 'listed')),
  window_start timestamptz not null,
  window_end timestamptz not null,
  signed_at timestamptz not null,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  revoked_reason text check (length(revoked_reason) <= 500),
  notes text check (length(notes) <= 1000),
  recorded_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  constraint phishing_authorizations_window check (window_end > window_start),
  constraint phishing_authorizations_expiry check (expires_at > signed_at)
);

create index if not exists phishing_authorizations_owner_idx
  on public.phishing_authorizations (owner, created_at desc);

create table if not exists public.phishing_templates (
  id uuid primary key default gen_random_uuid(),
  -- Null for our library templates.
  owner uuid references auth.users (id) on delete cascade,
  -- Every version of one template shares a family id.
  family_id uuid not null default gen_random_uuid(),
  version integer not null default 1 check (version between 1 and 10000),
  name text not null check (length(name) between 1 and 120),
  subject text not null check (length(subject) between 1 and 200),
  sender_name text not null check (length(sender_name) between 1 and 80),
  -- The part before the @. The domain is always one of our simulation
  -- domains, chosen at send time, never the author's.
  sender_local_part text not null check (sender_local_part ~ '^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$'),
  body_html text not null check (length(body_html) <= 100000),
  body_text text not null check (length(body_text) <= 50000),
  -- The two or three clues staff should have spotted, shown on the lesson page.
  lesson_clues text[] not null default '{}' check (cardinality(lesson_clues) <= 5),
  difficulty text not null default 'medium' check (difficulty in ('easy', 'medium', 'hard')),
  -- What the lesson page shows: the lesson straight away, or a generic
  -- sign-in form first that records only that it was submitted.
  landing text not null default 'lesson' check (landing in ('lesson', 'form')),
  status text not null default 'draft' check (status in ('draft', 'in_review', 'approved', 'retired')),
  -- The sanitiser's removals, merge-field, lesson and brand-check results
  -- (src/lib/phishing/templateChecks.ts).
  check_results jsonb not null default '{}'::jsonb,
  created_by uuid references auth.users (id) on delete set null,
  updated_by uuid references auth.users (id) on delete set null,
  -- The second person: a customer team admin, or (sole_approver) the only
  -- user on a single-user account.
  approved_by uuid references auth.users (id) on delete set null,
  approved_at timestamptz,
  sole_approver boolean not null default false,
  -- Our engineer's review, required for every customer template in phase 1.
  reviewed_by uuid references auth.users (id) on delete set null,
  reviewed_at timestamptz,
  retired_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint phishing_templates_family_version unique (family_id, version),
  -- Two people, unless the single-user exception was recorded.
  constraint phishing_templates_two_person check (
    approved_by is null or created_by is null or approved_by <> created_by or sole_approver
  ),
  constraint phishing_templates_approved_has_approver check (
    status <> 'approved' or approved_by is not null or sole_approver
  ),
  constraint phishing_templates_lesson_on_approval check (
    status not in ('in_review', 'approved') or cardinality(lesson_clues) >= 1
  )
);

create index if not exists phishing_templates_owner_idx on public.phishing_templates (owner, updated_at desc);
create index if not exists phishing_templates_family_idx on public.phishing_templates (family_id, version desc);

create table if not exists public.phishing_campaigns (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  authorization_id uuid not null references public.phishing_authorizations (id) on delete cascade,
  -- The exact template version sent, so later edits never change past results.
  template_id uuid not null references public.phishing_templates (id) on delete restrict,
  template_version integer not null,
  name text not null check (length(name) between 1 and 120),
  difficulty text not null default 'medium' check (difficulty in ('easy', 'medium', 'hard')),
  window_start timestamptz not null,
  window_end timestamptz not null,
  status text not null default 'draft'
    check (status in ('draft', 'scheduled', 'sending', 'paused', 'done', 'cancelled')),
  -- Filled once from the events before retention removes them, so trend
  -- lines survive (design ⚑ D7).
  summary jsonb,
  training_evaluated_at timestamptz,
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  completed_at timestamptz,
  constraint phishing_campaigns_window check (window_end > window_start)
);

create index if not exists phishing_campaigns_owner_idx on public.phishing_campaigns (owner, window_start desc);
create index if not exists phishing_campaigns_status_idx on public.phishing_campaigns (status) where status in ('scheduled', 'sending');

create table if not exists public.phishing_recipients (
  id uuid primary key default gen_random_uuid(),
  campaign_id uuid not null references public.phishing_campaigns (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  email text not null check (length(email) between 3 and 254),
  first_name text check (length(first_name) <= 80),
  last_name text check (length(last_name) <= 80),
  department text check (length(department) <= 80),
  -- SHA-256 hex of the signed link token; the token itself is never stored.
  token_hash text not null unique check (token_hash ~ '^[0-9a-f]{64}$'),
  -- When the scheduled job should send it, spread across the window.
  send_after timestamptz,
  sent_at timestamptz,
  delivery_status text not null default 'pending'
    check (delivery_status in ('pending', 'sent', 'failed', 'skipped')),
  delivery_error text check (length(delivery_error) <= 500),
  created_at timestamptz not null default now(),
  constraint phishing_recipients_campaign_email unique (campaign_id, email)
);

create index if not exists phishing_recipients_owner_email_idx on public.phishing_recipients (owner, email);
create index if not exists phishing_recipients_due_idx
  on public.phishing_recipients (send_after) where delivery_status = 'pending';

create table if not exists public.phishing_events (
  id uuid primary key default gen_random_uuid(),
  recipient_id uuid not null references public.phishing_recipients (id) on delete cascade,
  campaign_id uuid not null references public.phishing_campaigns (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  type text not null check (type in ('scanned', 'clicked', 'submitted', 'reported')),
  at timestamptz not null default now(),
  -- A class, never the user-agent string.
  ua_class text check (ua_class in ('desktop', 'mobile', 'scanner', 'unknown')),
  -- How a report arrived.
  source text check (source in ('lesson_page', 'report_address', 'engineer')),
  constraint phishing_events_once unique (recipient_id, type)
);

create index if not exists phishing_events_campaign_idx on public.phishing_events (campaign_id, type);

create table if not exists public.training_rules (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  trigger text not null check (trigger in ('everyone', 'clicked', 'submitted', 'repeat')),
  course_id text not null check (course_id ~ '^[a-z0-9-]{1,64}$'),
  required boolean not null default false,
  -- Required training has a due date; optional training does not.
  due_days integer check (due_days between 1 and 365),
  reminder_days integer[] not null default '{}' check (cardinality(reminder_days) <= 5),
  -- Reporting is the behaviour we want, so a rule can skip anyone who reported.
  skip_if_reported boolean not null default true,
  escalate_to_name text check (length(escalate_to_name) between 1 and 120),
  escalate_to_email text check (length(escalate_to_email) between 3 and 254),
  enabled boolean not null default true,
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint training_rules_required_due check (not required or due_days is not null)
);

create index if not exists training_rules_owner_idx on public.training_rules (owner, created_at);

create table if not exists public.training_assignments (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  recipient_email text not null check (length(recipient_email) between 3 and 254),
  recipient_name text check (length(recipient_name) <= 160),
  course_id text not null check (course_id ~ '^[a-z0-9-]{1,64}$'),
  -- Null when assigned by hand.
  rule_id uuid references public.training_rules (id) on delete set null,
  campaign_id uuid references public.phishing_campaigns (id) on delete set null,
  required boolean not null default false,
  assigned_by uuid references auth.users (id) on delete set null,
  assigned_at timestamptz not null default now(),
  due_at timestamptz,
  completed_at timestamptz,
  score integer check (score between 0 and 100),
  reminder_count integer not null default 0 check (reminder_count between 0 and 50),
  last_reminded_at timestamptz,
  escalated_at timestamptz,
  waived_by uuid references auth.users (id) on delete set null,
  waived_at timestamptz,
  waived_reason text check (length(waived_reason) between 5 and 500),
  -- SHA-256 hex of the signed course link token.
  token_hash text unique check (token_hash ~ '^[0-9a-f]{64}$'),
  constraint training_assignments_waiver check ((waived_at is null) = (waived_reason is null))
);

-- One open assignment per person and course.
create unique index if not exists training_assignments_open_idx
  on public.training_assignments (owner, lower(recipient_email), course_id)
  where completed_at is null and waived_at is null;
create index if not exists training_assignments_owner_idx on public.training_assignments (owner, assigned_at desc);

alter table public.phishing_authorizations enable row level security;
alter table public.phishing_templates enable row level security;
alter table public.phishing_campaigns enable row level security;
alter table public.phishing_recipients enable row level security;
alter table public.phishing_events enable row level security;
alter table public.training_rules enable row level security;
alter table public.training_assignments enable row level security;

-- No policies: service role only, through /api/admin/phishing, /api/phishing,
-- /api/awareness and src/scripts/run-phishing-jobs.ts.
