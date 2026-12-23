-- TaskNova private admin dashboard data (read-only first release)
-- All access is checked inside the database; hiding the UI is not the security boundary.

create table if not exists public.tasknova_admin_audit (
  id uuid primary key default gen_random_uuid(),
  admin_user_id uuid not null references auth.users(id) on delete restrict,
  action text not null,
  target_type text,
  target_id text,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

alter table public.tasknova_admin_audit enable row level security;
revoke all on public.tasknova_admin_audit from anon, authenticated;

create or replace function public.tasknova_admin_dashboard_data()
returns jsonb
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
declare
  v_result jsonb;
begin
  if auth.uid() is null or not public.tasknova_is_admin() then
    raise exception 'Administrator access required.' using errcode = '42501';
  end if;

  select jsonb_build_object(
    'users', (select count(*) from public.profiles),
    'tasks', (select count(*) from public.tasks),
    'applications', (select count(*) from public.applications),
    'work_orders', (select count(*) from public.work_orders),
    'wallet_entries', (select count(*) from public.tasknova_wallet_entries),
    'payout_requests', (select count(*) from public.tasknova_payout_requests),
    'payout_queue', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', p.id,
        'user_id', p.user_id,
        'full_name', pr.full_name,
        'amount', p.amount,
        'currency', p.currency,
        'status', p.status,
        'created_at', p.created_at
      ) order by p.created_at desc)
      from (
        select * from public.tasknova_payout_requests
        order by created_at desc
        limit 30
      ) p
      left join public.profiles pr on pr.id = p.user_id
    ), '[]'::jsonb)
  ) into v_result;

  insert into public.tasknova_admin_audit(admin_user_id, action, target_type, details)
  values (auth.uid(), 'dashboard_viewed', 'dashboard', jsonb_build_object('read_only', true));

  return v_result;
end;
$$;

revoke all on function public.tasknova_admin_dashboard_data() from public;
grant execute on function public.tasknova_admin_dashboard_data() to authenticated;

comment on function public.tasknova_admin_dashboard_data() is
  'Returns read-only TaskNova platform counts and recent payout requests to explicitly allowlisted admins only.';
