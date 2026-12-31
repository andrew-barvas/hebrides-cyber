-- Migration 191: say how a post was made, and show corrections (CM-03, CM-09).
--
--   made_by       'template' (put together from the sources by fixed rules) or
--                 'ai' (drafted by AI, then approved by a person). Null for a
--                 post a person wrote, and for every post from before this:
--                 it wasn't recorded, so the site doesn't guess.
--   correction    what was wrong and what it says now, in plain text, and
--   corrected_at  when it was added. Always both or neither.
--
-- All three are public on a published post, like the rest of the row.
--
-- To undo: drop the constraints and the columns.
--
-- Idempotent: safe to re-run.

alter table public.blog_posts
  add column if not exists made_by text,
  add column if not exists correction text,
  add column if not exists corrected_at timestamptz;

alter table public.blog_posts drop constraint if exists blog_posts_made_by_check;
alter table public.blog_posts add constraint blog_posts_made_by_check
  check (made_by in ('template', 'ai'));

alter table public.blog_posts drop constraint if exists blog_posts_correction_check;
alter table public.blog_posts add constraint blog_posts_correction_check
  check ((correction is null) = (corrected_at is null));
