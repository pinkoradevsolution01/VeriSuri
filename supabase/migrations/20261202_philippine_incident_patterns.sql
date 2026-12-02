-- Moderator-only local scam-pattern taxonomy. It tracks trends without
-- publishing a reporter, account, URL, narrative, or evidence. A pattern has
-- no automatic matching effect; report confirmation remains the boundary.

alter table public.scam_reports
  add column if not exists incident_pattern text not null default 'none';

alter table public.scam_reports
  drop constraint if exists scam_reports_incident_pattern_check;

alter table public.scam_reports
  add constraint scam_reports_incident_pattern_check
  check (incident_pattern in (
    'none',
    'mule_account',
    'fake_job_offer',
    'lending_scam',
    'delivery_fee_scam',
    'unsolicited_app_download'
  ));

create index if not exists scam_reports_incident_pattern_idx
  on public.scam_reports (incident_pattern, status, created_at desc)
  where incident_pattern <> 'none';
