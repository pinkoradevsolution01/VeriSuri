-- Moderator-confirmed URL behaviour patterns. This table deliberately stores
-- only a one-way hash of the host: no raw URL, query string, reporter identity,
-- report narrative, or evidence becomes public matching data.

create table if not exists public.report_url_patterns (
  id uuid primary key default gen_random_uuid(),
  report_id uuid not null unique references public.scam_reports(id) on delete cascade,
  host_hash text not null,
  pattern text not null check (pattern in ('unsolicited_app_download')),
  status public.report_status not null default 'pending',
  confirmed_by uuid references auth.users(id),
  confirmed_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists report_url_patterns_confirmed_host_idx
  on public.report_url_patterns(host_hash)
  where status = 'confirmed';

alter table public.report_url_patterns enable row level security;

drop policy if exists "staff_report_url_patterns" on public.report_url_patterns;
create policy "staff_report_url_patterns" on public.report_url_patterns
  for all using (public.is_staff()) with check (public.is_staff());
