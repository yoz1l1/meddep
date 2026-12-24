create table public.med_users (
  id uuid primary key default gen_random_uuid(),
  nick text not null,
  nick_norm text not null unique,
  role text not null,
  dept text,
  created_at timestamptz not null default now(),
  blocked boolean not null default false
);
create table public.med_access_keys (
  role text primary key,
  salt text not null,
  key_hash text not null,
  iterations integer not null default 200000,
  updated_at timestamptz not null default now()
);
create table public.med_personal_codes (
  role text not null,
  nick_norm text not null,
  salt text not null,
  code_hash text not null,
  iterations integer not null default 200000,
  updated_at timestamptz not null default now(),
  primary key (role, nick_norm)
);
create table public.med_sessions (
  token_hash text primary key,
  user_id uuid not null references public.med_users(id) on delete cascade,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index med_sessions_expiry_idx on public.med_sessions(expires_at);
create table public.med_archives (
  id bigint generated always as identity primary key,
  dept text not null,
  dept_name text not null,
  title text not null,
  author text not null,
  author_id uuid not null references public.med_users(id),
  role_name text not null,
  created_at timestamptz not null default now(),
  values jsonb not null default '[]'::jsonb,
  status text not null default 'pending' check (status in ('pending','sent','failed')),
  error text not null default '',
  sent_at timestamptz
);
create index med_archives_dept_id_idx on public.med_archives(dept, id desc);
create table public.med_webhooks (
  dept text primary key,
  url text not null,
  updated_at timestamptz not null default now()
);
create table public.med_setup (
  id boolean primary key default true check (id = true),
  salt text not null,
  token_hash text not null,
  iterations integer not null default 200000,
  consumed_at timestamptz
);
alter table public.med_users enable row level security;
alter table public.med_access_keys enable row level security;
alter table public.med_personal_codes enable row level security;
alter table public.med_sessions enable row level security;
alter table public.med_archives enable row level security;
alter table public.med_webhooks enable row level security;
alter table public.med_setup enable row level security;
revoke all on public.med_users, public.med_access_keys, public.med_personal_codes,
  public.med_sessions, public.med_archives, public.med_webhooks, public.med_setup
  from anon, authenticated;
grant all on public.med_users, public.med_access_keys, public.med_personal_codes,
  public.med_sessions, public.med_archives, public.med_webhooks, public.med_setup
  to service_role;
grant usage, select on all sequences in schema public to service_role;
insert into public.med_setup (id, salt, token_hash, iterations)
values (true, 'YcPoG4vdvnsfU9FVGi4hsg==',
  '8b6e9fc6269e873dc6268f759bfdbc76bae225bd34b30c7b520bf0ca541736e9', 200000);
