-- Jalankan skrip ini 1x di Supabase SQL Editor (Gratis Free Tier 500 MB)
-- Opsional: hanya jika kamu ingin sinkronisasi hasil audit ke cloud database Supabase.

create table if not exists public.audit_projects (
  slug text primary key,
  name text not null,
  color text not null default 'blue',
  repo_url text not null default '',
  is_locked boolean not null default false,
  password text not null default '',
  latest_score integer,
  latest_grade text not null default '',
  updated_at timestamptz not null default now()
);

create table if not exists public.audit_reports (
  report_key text primary key,
  project_slug text not null references public.audit_projects(slug) on delete cascade,
  title text not null,
  mode text not null default 'quick',
  score integer not null default 0,
  grade text not null default 'C',
  summary_json jsonb not null default '{}'::jsonb,
  html_zlib_b64 text not null,
  created_at timestamptz not null default now()
);

create index if not exists idx_audit_reports_project_slug on public.audit_reports(project_slug);

-- PENTING: Aktifkan RLS dan gunakan Service Role Key (atau policy khusus milikmu sendiri)
-- agar tabel audit_projects (yang menyimpan password Master Admin) tidak bisa dibaca publik!
alter table public.audit_projects enable row level security;
alter table public.audit_reports enable row level security;
