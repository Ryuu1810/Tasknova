-- TaskNova wallet ledger and rolling payout request limit
-- This migration records wallet balances; it does not move money or connect a payment provider.

create table if not exists public.tasknova_wallet_entries (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  amount numeric(14,2) not null check (amount > 0),
  currency text not null check (currency in ('INR','USD','GBP','EUR','AED','CAD','AUD')),
  entry_type text not null check (entry_type in ('credit','debit')),
  status text not null default 'posted' check (status in ('pending','posted','reversed')),
  description text,
  provider_reference text unique,
  created_at timestamptz not null default now()
);

create index if not exists tasknova_wallet_entries_user_created_idx
  on public.tasknova_wallet_entries(user_id, created_at desc);

create table if not exists public.tasknova_payout_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  amount numeric(14,2) not null check (amount > 0),
  currency text not null check (currency in ('INR','USD','GBP','EUR','AED','CAD','AUD')),
  status text not null default 'requested'
    check (status in ('requested','processing','paid','failed','cancelled')),
  provider_reference text unique,
  failure_reason text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists tasknova_payout_requests_user_created_idx
  on public.tasknova_payout_requests(user_id, created_at desc);

alter table public.tasknova_wallet_entries enable row level security;
alter table public.tasknova_payout_requests enable row level security;

drop policy if exists "Users can read their own wallet entries" on public.tasknova_wallet_entries;
create policy "Users can read their own wallet entries"
  on public.tasknova_wallet_entries for select
  to authenticated using (auth.uid() = user_id);

drop policy if exists "Users can read their own payout requests" on public.tasknova_payout_requests;
create policy "Users can read their own payout requests"
  on public.tasknova_payout_requests for select
  to authenticated using (auth.uid() = user_id);

revoke insert, update, delete on public.tasknova_wallet_entries from anon, authenticated;
revoke insert, update, delete on public.tasknova_payout_requests from anon, authenticated;
grant select on public.tasknova_wallet_entries, public.tasknova_payout_requests to authenticated;

create or replace function public.tasknova_request_payout(
  p_amount numeric,
  p_currency text
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_request_count integer;
  v_available numeric(14,2);
  v_request_id uuid;
begin
  if v_user_id is null then
    raise exception 'You must be signed in to request a payout.';
  end if;

  if p_amount is null or p_amount <= 0 or p_amount > 10000000 then
    raise exception 'Enter a valid payout amount.';
  end if;

  if p_currency not in ('INR','USD','GBP','EUR','AED','CAD','AUD') then
    raise exception 'Unsupported payout currency.';
  end if;

  -- Serialise requests per user so simultaneous clicks cannot bypass the limit.
  perform pg_advisory_xact_lock(hashtextextended(v_user_id::text, 0));

  select count(*) into v_request_count
  from public.tasknova_payout_requests
  where user_id = v_user_id
    and created_at > now() - interval '7 days';

  if v_request_count >= 2 then
    raise exception 'You have used both payout requests available in the last 7 days.';
  end if;

  select
    coalesce(sum(case when entry_type = 'credit' and status = 'posted' then amount else 0 end), 0)
    - coalesce(sum(case when entry_type = 'debit' and status = 'posted' then amount else 0 end), 0)
    - coalesce((
        select sum(amount)
        from public.tasknova_payout_requests
        where user_id = v_user_id
          and currency = p_currency
          and status in ('requested','processing')
      ), 0)
  into v_available
  from public.tasknova_wallet_entries
  where user_id = v_user_id and currency = p_currency;

  if v_available < p_amount then
    raise exception 'Insufficient available wallet balance for this currency.';
  end if;

  insert into public.tasknova_payout_requests(user_id, amount, currency)
  values (v_user_id, round(p_amount, 2), p_currency)
  returning id into v_request_id;

  return jsonb_build_object(
    'request_id', v_request_id,
    'status', 'requested',
    'requests_remaining', greatest(0, 1 - v_request_count)
  );
end;
$$;

revoke all on function public.tasknova_request_payout(numeric, text) from public;
grant execute on function public.tasknova_request_payout(numeric, text) to authenticated;

comment on table public.tasknova_wallet_entries is
  'Append-only wallet ledger. Only trusted server-side payment/admin operations should add entries.';
comment on table public.tasknova_payout_requests is
  'Tasker payout requests. Provider transfer processing is a separate integration.';
