-- =====================================================
-- StudyTrack - setup Supabase (jalankan SEKALI di SQL Editor)
-- =====================================================

-- 1. Daftar nama OSIS (otomatis jadi admin saat daftar dengan nama ini)
create table if not exists public.osis_names (name text primary key);
insert into public.osis_names (name) values
  ('FAIQ FAHREZI TSAQIF SYARIFUDIN'),
  ('JESICCA'),
  ('ARINA MANASIKANA'),
  ('DEVI AYU SUNDARI')
on conflict do nothing;
alter table public.osis_names enable row level security;  -- tanpa policy = tidak bisa diakses dari browser

-- 2. Tabel
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null unique,
  kelas text not null,
  gender text check (gender in ('L','P')),
  bio text check (char_length(bio) <= 150),
  pp text,
  ok boolean not null default false,
  is_osis boolean not null default false,
  hide boolean not null default false,
  ui jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.logs (
  id bigint generated always as identity primary key,
  pid uuid not null references public.profiles(id) on delete cascade,
  d date not null,
  subject text not null check (char_length(subject) between 1 and 80),
  topic text not null check (char_length(topic) between 1 and 200),
  note text not null check (char_length(note) between 5 and 500),
  img text not null,
  st text not null default 'pending' check (st in ('pending','verified','rejected')),
  reason text,
  appeal boolean not null default false,
  created_at timestamptz not null default now(),
  unique (pid, d)
);

create table if not exists public.comments (
  id bigint generated always as identity primary key,
  pid uuid not null references public.profiles(id) on delete cascade,
  txt text not null check (char_length(txt) between 1 and 200),
  created_at timestamptz not null default now()
);

-- View tanggal + status saja (dipakai leaderboard/streak, tanpa isi catatan)
create or replace view public.log_days as
  select id, pid, d, st from public.logs;

-- 3. Fungsi bantu
create or replace function public.is_osis() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select is_osis from public.profiles where id = auth.uid()), false)
$$;

create or replace function public.is_approved() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select ok from public.profiles where id = auth.uid()), false)
$$;

create or replace function public.today_wib() returns date
language sql stable as $$ select (now() at time zone 'Asia/Jakarta')::date $$;

-- 4. Profil dibuat otomatis saat daftar
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare nm text; o boolean;
begin
  nm := upper(btrim(regexp_replace(coalesce(new.raw_user_meta_data->>'name',''), '\s+', ' ', 'g')));
  if nm = '' then raise exception 'Nama kosong'; end if;
  o := exists (select 1 from public.osis_names where name = nm);
  insert into public.profiles (id, name, kelas, gender, ok, is_osis)
  values (new.id, nm, coalesce(new.raw_user_meta_data->>'kelas','-'),
          nullif(new.raw_user_meta_data->>'gender',''), o, o);
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- 5. Hak akses tabel
revoke all on public.profiles, public.logs, public.comments, public.log_days from anon, authenticated;
grant select on public.profiles, public.comments, public.log_days to anon, authenticated;
grant select on public.logs to authenticated;
grant update (kelas, gender, bio, pp, hide, ui) on public.profiles to authenticated;
grant insert (pid, d, subject, topic, note, img) on public.logs to authenticated;
grant update (st, reason, appeal) on public.logs to authenticated;
grant delete on public.logs, public.comments to authenticated;
grant insert (pid, txt) on public.comments to authenticated;

-- 6. RLS
alter table public.profiles enable row level security;
alter table public.logs enable row level security;
alter table public.comments enable row level security;

drop policy if exists profiles_read on public.profiles;
create policy profiles_read on public.profiles for select to anon, authenticated using (true);
drop policy if exists profiles_update_own on public.profiles;
create policy profiles_update_own on public.profiles for update to authenticated
  using (id = auth.uid()) with check (id = auth.uid());

drop policy if exists logs_read on public.logs;
create policy logs_read on public.logs for select to authenticated using (
  pid = auth.uid() or public.is_osis()
  or exists (select 1 from public.profiles p where p.id = logs.pid and not p.hide)
);
drop policy if exists logs_insert on public.logs;
create policy logs_insert on public.logs for insert to authenticated
  with check (pid = auth.uid() and d = public.today_wib() and public.is_approved());
drop policy if exists logs_update_osis on public.logs;
create policy logs_update_osis on public.logs for update to authenticated
  using (public.is_osis()) with check (public.is_osis());
drop policy if exists logs_delete on public.logs;
create policy logs_delete on public.logs for delete to authenticated
  using (public.is_osis() or (pid = auth.uid() and d = public.today_wib()));

drop policy if exists comments_read on public.comments;
create policy comments_read on public.comments for select to anon, authenticated using (true);
drop policy if exists comments_insert on public.comments;
create policy comments_insert on public.comments for insert to authenticated
  with check (pid = auth.uid() and public.is_approved());
drop policy if exists comments_delete on public.comments;
create policy comments_delete on public.comments for delete to authenticated
  using (pid = auth.uid() or public.is_osis());

-- 7. Fungsi aksi (RPC)
create or replace function public.approve_user(uid uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_osis() then raise exception 'Hanya OSIS'; end if;
  update public.profiles set ok = true where id = uid;
end $$;

create or replace function public.delete_user(uid uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_osis() then raise exception 'Hanya OSIS'; end if;
  if exists (select 1 from public.profiles where id = uid and is_osis) then
    raise exception 'Akun OSIS tidak dapat dihapus oleh OSIS lain';
  end if;
  delete from auth.users where id = uid;
end $$;

create or replace function public.delete_me() returns void
language plpgsql security definer set search_path = public as $$
begin
  delete from auth.users where id = auth.uid();
end $$;

create or replace function public.appeal_log(lid bigint) returns void
language plpgsql security definer set search_path = public as $$
begin
  update public.logs set st = 'pending', appeal = true
  where id = lid and pid = auth.uid() and st = 'rejected';
end $$;

revoke execute on function public.approve_user(uuid), public.delete_user(uuid),
  public.delete_me(), public.appeal_log(bigint) from public, anon;
grant execute on function public.approve_user(uuid), public.delete_user(uuid),
  public.delete_me(), public.appeal_log(bigint) to authenticated;

-- 8. Storage untuk foto
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('studytrack', 'studytrack', true, 2097152, array['image/jpeg','image/png','image/webp'])
on conflict (id) do nothing;

drop policy if exists st_upload_own on storage.objects;
create policy st_upload_own on storage.objects for insert to authenticated
  with check (bucket_id = 'studytrack' and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists st_delete_own on storage.objects;
create policy st_delete_own on storage.objects for delete to authenticated
  using (bucket_id = 'studytrack' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_osis()));
