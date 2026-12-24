create unique index if not exists med_one_chief_idx on public.med_users(role) where role = 'chief';
create index if not exists med_archives_author_id_idx on public.med_archives(author_id);
create index if not exists med_sessions_user_id_idx on public.med_sessions(user_id);
