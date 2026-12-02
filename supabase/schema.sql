-- PhishGuard AI 2.0 — Supabase PostgreSQL Schema with Row Level Security
-- Covers Users, Investigations, Scanned URLs, Providers, API Health Checks,
-- Cached Intelligence Results, Technical Indicators, Risk Assessments,
-- Investigator Hypotheses, Investigation Hints, Reports, and Audit Events.

create table if not exists public.users (
  id serial primary key,
  uid text not null unique,
  email text not null,
  display_name text,
  created_at timestamptz not null default now()
);

create table if not exists public.phish_investigations (
  id serial primary key,
  investigation_code text not null unique,
  user_id integer not null references public.users(id) on delete cascade,
  title text not null,
  status text not null default 'open' check (status in ('open', 'in_review', 'closed')),
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.phish_scans (
  id serial primary key,
  scan_code text not null unique,
  investigation_id integer references public.phish_investigations(id) on delete set null,
  user_id integer not null references public.users(id) on delete cascade,
  submitted_url text not null,
  normalized_url text not null,
  domain text not null,
  url_sha256 text not null,
  risk_score integer not null check (risk_score between 0 and 100),
  risk_category text not null check (
    risk_category in ('Very Low Observed Risk', 'Low Risk', 'Moderate Risk', 'High Risk', 'Critical Risk')
  ),
  verdict text not null check (
    verdict in (
      'CONFIRMED PHISHING MATCH',
      'KNOWN MALWARE URL',
      'HIGH-RISK / STRONGLY SUSPICIOUS',
      'SUSPICIOUS',
      'LOW OBSERVED RISK',
      'INCONCLUSIVE'
    )
  ),
  confidence_percent integer not null check (confidence_percent between 0 and 100),
  url_analysis_json jsonb not null,
  domain_intel_json jsonb not null,
  threat_intel_json jsonb not null,
  inspection_json jsonb not null,
  risk_breakdown_json jsonb not null,
  ai_summary_json jsonb not null,
  conclusion_json jsonb not null,
  investigator_remarks text,
  reviewed_by text,
  reviewed_at timestamptz,
  created_at timestamptz not null default now()
);

-- Server-only threat intelligence provider diagnostics (no secrets stored!)
create table if not exists public.threat_intel_providers (
  id serial primary key,
  provider_key text not null unique,
  display_name text not null,
  env_var_name text not null,
  status text not null default 'NOT CONFIGURED',
  is_configured boolean not null default false,
  requests_performed integer not null default 0,
  last_successful_check timestamptz,
  last_error text,
  last_response_time_ms integer,
  quota_info text,
  updated_at timestamptz not null default now()
);

create table if not exists public.api_health_checks (
  id serial primary key,
  provider_key text not null,
  status text not null,
  response_time_ms integer,
  error_message text,
  checked_at timestamptz not null default now()
);

create table if not exists public.intelligence_results (
  id serial primary key,
  scan_id integer references public.phish_scans(id) on delete cascade,
  cache_key text not null,
  provider_key text not null,
  lookup_status text not null,
  classification text not null,
  detections_count integer,
  response_time_ms integer,
  raw_payload_json jsonb not null,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create table if not exists public.technical_indicators (
  id serial primary key,
  scan_id integer not null references public.phish_scans(id) on delete cascade,
  indicator_code text not null,
  layer text not null,
  severity text not null,
  polarity text not null,
  title text not null,
  description text not null,
  source text not null,
  matched_value text,
  created_at timestamptz not null default now()
);

create table if not exists public.risk_assessments (
  id serial primary key,
  scan_id integer not null references public.phish_scans(id) on delete cascade,
  overall_score integer not null,
  risk_category text not null,
  confidence_percent integer not null,
  confidence_level text not null,
  verdict text not null,
  breakdown_json jsonb not null,
  created_at timestamptz not null default now()
);

create table if not exists public.investigator_hypotheses (
  id serial primary key,
  scan_id integer not null references public.phish_scans(id) on delete cascade,
  user_id integer not null references public.users(id) on delete cascade,
  hypothesis_text text not null,
  evaluation_status text not null,
  evaluation_json jsonb not null,
  created_at timestamptz not null default now()
);

create table if not exists public.investigation_hints (
  id serial primary key,
  scan_id integer not null references public.phish_scans(id) on delete cascade,
  hint_code text not null,
  priority text not null,
  title text not null,
  steps_json jsonb not null,
  created_at timestamptz not null default now()
);

create table if not exists public.phish_reports (
  id serial primary key,
  report_code text not null unique,
  scan_id integer not null references public.phish_scans(id) on delete cascade,
  user_id integer not null references public.users(id) on delete cascade,
  approved_by text,
  approved_at timestamptz,
  report_summary_json jsonb not null,
  created_at timestamptz not null default now()
);

create table if not exists public.audit_events (
  id serial primary key,
  user_id integer references public.users(id) on delete set null,
  event_type text not null,
  target_ref text,
  detail_json jsonb,
  created_at timestamptz not null default now()
);

create index if not exists idx_phish_inv_user on public.phish_investigations(user_id);
create index if not exists idx_phish_scans_user on public.phish_scans(user_id);
create index if not exists idx_phish_scans_domain on public.phish_scans(domain);
create index if not exists idx_intel_cache_key on public.intelligence_results(cache_key, provider_key);
create index if not exists idx_hypotheses_scan on public.investigator_hypotheses(scan_id);

-- Row Level Security
alter table public.users enable row level security;
alter table public.phish_investigations enable row level security;
alter table public.phish_scans enable row level security;
alter table public.threat_intel_providers enable row level security;
alter table public.api_health_checks enable row level security;
alter table public.intelligence_results enable row level security;
alter table public.technical_indicators enable row level security;
alter table public.risk_assessments enable row level security;
alter table public.investigator_hypotheses enable row level security;
alter table public.investigation_hints enable row level security;
alter table public.phish_reports enable row level security;
alter table public.audit_events enable row level security;

create policy "Investigators read own profile"
  on public.users for select using (auth.uid()::text = uid);

create policy "Investigators manage own investigations"
  on public.phish_investigations for all
  using (user_id in (select id from public.users where uid = auth.uid()::text));

create policy "Investigators manage own scans"
  on public.phish_scans for all
  using (user_id in (select id from public.users where uid = auth.uid()::text));

create policy "Authenticated analysts read provider health"
  on public.threat_intel_providers for select to authenticated using (true);

create policy "Authenticated analysts read health logs"
  on public.api_health_checks for select to authenticated using (true);

create policy "Investigators read own scan indicators"
  on public.technical_indicators for select
  using (scan_id in (select id from public.phish_scans where user_id in (select id from public.users where uid = auth.uid()::text)));

create policy "Investigators read own risk assessments"
  on public.risk_assessments for select
  using (scan_id in (select id from public.phish_scans where user_id in (select id from public.users where uid = auth.uid()::text)));

create policy "Investigators manage own hypotheses"
  on public.investigator_hypotheses for all
  using (user_id in (select id from public.users where uid = auth.uid()::text));

create policy "Investigators read own hints"
  on public.investigation_hints for select
  using (scan_id in (select id from public.phish_scans where user_id in (select id from public.users where uid = auth.uid()::text)));

create policy "Investigators manage own reports"
  on public.phish_reports for all
  using (user_id in (select id from public.users where uid = auth.uid()::text));
