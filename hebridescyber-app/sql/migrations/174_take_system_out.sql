-- Migration 174: taking one system out of a test that has already been
-- authorised, without stopping the rest (src/lib/engagements.ts,
-- docs/ARCHITECTURE-NOTES.md "Taking a system out of a test").
--
--   engagement_scope_hosts.taken_out_at / taken_out_reason
--       set on the row that now rules the system out. It was tested until then,
--       which is not the same as one that was agreed to be left out from the start.
--
--   take_system_out()  does it all in one transaction, so it can't land half
--       done: the system is ruled out, its authorisation for this engagement is
--       revoked, open plans that include it are withdrawn and the sign-ins the
--       customer gave us for it are erased. Passwords we found there stay, because
--       the customer still needs them to change them.
--
-- Only ever narrows. Nothing here puts a system back: that needs a new signature.
-- Service role only: the route decides who may ask. Idempotent.

alter table public.engagement_scope_hosts add column if not exists taken_out_at timestamptz;
alter table public.engagement_scope_hosts add column if not exists taken_out_reason text;
alter table public.engagement_scope_hosts drop constraint if exists engagement_scope_hosts_taken_out_check;
alter table public.engagement_scope_hosts add constraint engagement_scope_hosts_taken_out_check
  check ((taken_out_at is null or not included) and (taken_out_reason is null or (taken_out_at is not null and length(taken_out_reason) <= 500)));

create or replace function public.take_system_out(p_engagement_id uuid, p_host text, p_reason text, p_by uuid)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_state text;
  v_row engagement_scope_hosts%rowtype;
  v_revoked integer;
  v_withdrawn integer;
  v_erased integer;
begin
  select state into v_state from engagements where id = p_engagement_id for update;
  if not found then
    return jsonb_build_object('outcome', 'not_found');
  end if;
  if v_state not in ('authorised', 'in_window') then
    return jsonb_build_object('outcome', 'not_running', 'state', v_state);
  end if;

  select * into v_row from engagement_scope_hosts where engagement_id = p_engagement_id and host = p_host and removed_at is null;
  if not found then
    return jsonb_build_object('outcome', 'not_listed');
  end if;

  if v_row.included then
    update engagement_scope_hosts set removed_at = now() where id = v_row.id;
    insert into engagement_scope_hosts (engagement_id, owner, host, included, trust_group, added_by, asset_id, taken_out_at, taken_out_reason)
    values (p_engagement_id, v_row.owner, v_row.host, false, v_row.trust_group, p_by, v_row.asset_id, now(), p_reason);
  end if;

  update offensive_scan_authorizations set revoked_at = now()
  where engagement_id = p_engagement_id and target_host = p_host and revoked_at is null;
  get diagnostics v_revoked = row_count;

  update exploit_simulations set status = 'withdrawn', status_changed_at = now()
  where engagement_id = p_engagement_id and status in ('planned', 'accepted', 'validation_scheduled')
    and plan -> 'items' @> jsonb_build_array(jsonb_build_object('host', p_host));
  get diagnostics v_withdrawn = row_count;

  update engagement_secrets set secret_sealed = null, username_sealed = null, erased_at = now()
  where engagement_id = p_engagement_id and host = p_host and kind = 'for_testing' and erased_at is null;
  get diagnostics v_erased = row_count;

  return jsonb_build_object(
    'outcome', case when v_row.included then 'taken_out' else 'already_out' end,
    'authorisations_revoked', v_revoked,
    'simulations_withdrawn', v_withdrawn,
    'sign_ins_erased', v_erased
  );
end;
$$;

revoke all on function public.take_system_out(uuid, text, text, uuid) from public;
revoke all on function public.take_system_out(uuid, text, text, uuid) from anon, authenticated;
grant execute on function public.take_system_out(uuid, text, text, uuid) to service_role;
