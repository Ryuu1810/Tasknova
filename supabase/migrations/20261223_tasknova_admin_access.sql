-- TaskNova private admin access foundation
-- Admin membership is separate from public profile roles.
-- Bootstrap an administrator only by inserting their verified auth.users UUID
-- through the Supabase SQL Editor as the project owner.

create table if not exists public.tasknova_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  created_by uuid references auth.users(id) on delete set null
);

alter table public.tasknova_admins enable row level security;

-- No direct client-side reads or writes. Access is checked through the
-- security-definer function below, which exposes only a boolean for auth.uid().
revoke all on public.tasknova_admins from anon, authenticated;

create or replace function public.tasknova_is_admin()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1
    from public.tasknova_admins a
    where a.user_id = auth.uid()
  );
$$;

revoke all on function public.tasknova_is_admin() from public;
grant execute on function public.tasknova_is_admin() to authenticated;

comment on table public.tasknova_admins is
  'Private TaskNova administrator allowlist. Maintain only through trusted Supabase SQL/admin tooling.';
comment on function public.tasknova_is_admin() is
  'Returns whether the current authenticated user is explicitly listed as a TaskNova administrator.';
