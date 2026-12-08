-- Run this once in the Supabase SQL Editor.
-- Create the admin user in Authentication first, then add their email:
-- insert into public.site_admins (email) values (lower('admin@example.com'));
-- Keep public sign-ups disabled and never put a service_role key in the HTML.
-- Host index.html over HTTPS, allow its URL in Auth settings, and set the
-- project URL plus its publishable/anon key in the frontend configuration.

create table public.site_admins (
  email text primary key check (email = lower(email)),
  created_at timestamptz not null default now()
);

alter table public.site_admins enable row level security;
grant select on public.site_admins to authenticated;

create policy "Admins can read their own allowlist entry"
  on public.site_admins
  for select
  to authenticated
  using (lower(email) = lower(coalesce(auth.jwt() ->> 'email', '')));

create or replace function public.is_site_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.site_admins
    where lower(email) = lower(coalesce(auth.jwt() ->> 'email', ''))
  );
$$;

revoke all on function public.is_site_admin() from public;
grant execute on function public.is_site_admin() to authenticated;

create table public.memories (
  id uuid primary key default gen_random_uuid(),
  storage_path text not null unique,
  caption text not null default '',
  created_at timestamptz not null default now()
);

alter table public.memories enable row level security;
grant select on public.memories to anon, authenticated;
grant insert, update, delete on public.memories to authenticated;

create policy "Anyone can view memories"
  on public.memories
  for select
  to anon, authenticated
  using (true);

create policy "Admins can add memories"
  on public.memories
  for insert
  to authenticated
  with check (public.is_site_admin());

create policy "Admins can edit memories"
  on public.memories
  for update
  to authenticated
  using (public.is_site_admin())
  with check (public.is_site_admin());

create policy "Admins can delete memories"
  on public.memories
  for delete
  to authenticated
  using (public.is_site_admin());

create table public.event_date (
  id smallint primary key check (id = 1),
  event_date date not null,
  updated_at timestamptz not null default now()
);

alter table public.event_date enable row level security;
grant select on public.event_date to anon, authenticated;
grant insert, update, delete on public.event_date to authenticated;

create policy "Anyone can view the event date"
  on public.event_date
  for select
  to anon, authenticated
  using (true);

create policy "Admins can add the event date"
  on public.event_date
  for insert
  to authenticated
  with check (public.is_site_admin());

create policy "Admins can update the event date"
  on public.event_date
  for update
  to authenticated
  using (public.is_site_admin())
  with check (public.is_site_admin());

create policy "Admins can delete the event date"
  on public.event_date
  for delete
  to authenticated
  using (public.is_site_admin());

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'memories',
  'memories',
  true,
  10485760,
  array['image/jpeg', 'image/png', 'image/webp', 'image/gif']
);

create policy "Anyone can view memory images"
  on storage.objects
  for select
  to anon, authenticated
  using (bucket_id = 'memories');

create policy "Admins can upload memory images"
  on storage.objects
  for insert
  to authenticated
  with check (bucket_id = 'memories' and public.is_site_admin());

create policy "Admins can update memory images"
  on storage.objects
  for update
  to authenticated
  using (bucket_id = 'memories' and public.is_site_admin())
  with check (bucket_id = 'memories' and public.is_site_admin());

create policy "Admins can delete memory images"
  on storage.objects
  for delete
  to authenticated
  using (bucket_id = 'memories' and public.is_site_admin());
