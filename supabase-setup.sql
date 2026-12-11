-- =====================================================================
-- Dart Scorer: Server-Einrichtung (Supabase)
-- Einmal im Supabase-Dashboard unter "SQL Editor" einfügen und "Run" klicken.
-- Die App greift NUR über die unten angelegten Funktionen zu. Die Tabellen
-- selbst sind für Fremde gesperrt (Row Level Security ohne Regeln).
-- PINs werden nie im Klartext gespeichert (bcrypt-Hash).
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- Tabellen ----------
create table if not exists public.dart_players (
  id           uuid primary key default gen_random_uuid(),
  name         text not null,
  pin_hash     text not null,
  is_public    boolean not null default false,
  stats        jsonb not null default '{}'::jsonb,
  hist         jsonb not null default '[]'::jsonb,
  games        jsonb not null default '[]'::jsonb,
  fails        int not null default 0,
  locked_until timestamptz,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);
create unique index if not exists dart_players_name_key on public.dart_players (lower(name));

create table if not exists public.dart_sessions (
  token      uuid primary key default gen_random_uuid(),
  player_id  uuid not null references public.dart_players(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.dart_players  enable row level security;
alter table public.dart_sessions enable row level security;
revoke all on public.dart_players  from anon, authenticated;
revoke all on public.dart_sessions from anon, authenticated;

-- ---------- Hilfsfunktion (nicht von außen aufrufbar) ----------
create or replace function public.dart_player_from_token(p_token uuid)
returns uuid language sql security definer set search_path = public as $$
  select player_id from public.dart_sessions
  where token = p_token
$$;
revoke all on function public.dart_player_from_token(uuid) from public, anon, authenticated;

-- ---------- Registrieren ----------
create or replace function public.dart_register(p_name text, p_pin text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_name text := btrim(coalesce(p_name, '')); v_id uuid; v_tok uuid;
begin
  if char_length(v_name) < 2 or char_length(v_name) > 16 then return jsonb_build_object('error','bad_name'); end if;
  if p_pin is null or p_pin !~ '^[0-9]{6}$' then return jsonb_build_object('error','bad_pin'); end if;
  if exists (select 1 from public.dart_players where lower(name) = lower(v_name)) then
    return jsonb_build_object('error','name_taken');
  end if;
  insert into public.dart_players (name, pin_hash) values (v_name, crypt(p_pin, gen_salt('bf')))
    returning id into v_id;
  insert into public.dart_sessions (player_id) values (v_id) returning token into v_tok;
  return jsonb_build_object('id', v_id, 'name', v_name, 'token', v_tok, 'public', false);
exception when unique_violation then
  return jsonb_build_object('error','name_taken');
end $$;

-- ---------- Anmelden (5 Fehlversuche = 15 Minuten gesperrt) ----------
create or replace function public.dart_login(p_name text, p_pin text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare r public.dart_players%rowtype; v_tok uuid;
begin
  select * into r from public.dart_players where lower(name) = lower(btrim(coalesce(p_name, '')));
  if not found then
    perform pg_sleep(0.4);
    return jsonb_build_object('error','bad_login');
  end if;
  if r.locked_until is not null and r.locked_until > now() then
    return jsonb_build_object('error','locked');
  end if;
  if p_pin is null or r.pin_hash <> crypt(p_pin, r.pin_hash) then
    update public.dart_players set
      fails        = case when fails + 1 >= 5 then 0 else fails + 1 end,
      locked_until = case when fails + 1 >= 5 then now() + interval '15 minutes' else locked_until end
    where id = r.id;
    return jsonb_build_object('error','bad_login');
  end if;
  update public.dart_players set fails = 0, locked_until = null where id = r.id;
  insert into public.dart_sessions (player_id) values (r.id) returning token into v_tok;
  return jsonb_build_object('id', r.id, 'name', r.name, 'token', v_tok, 'public', r.is_public);
end $$;

-- ---------- Eigenes Profil abrufen ----------
create or replace function public.dart_me(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id uuid := public.dart_player_from_token(p_token); r public.dart_players%rowtype;
begin
  if v_id is null then return jsonb_build_object('error','no_session'); end if;
  select * into r from public.dart_players where id = v_id;
  return jsonb_build_object('id', r.id, 'name', r.name, 'public', r.is_public,
                            'stats', r.stats, 'hist', r.hist, 'games', r.games);
end $$;

-- ---------- Statistik hochladen ----------
create or replace function public.dart_push(p_token uuid, p_stats jsonb, p_hist jsonb, p_games jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id uuid := public.dart_player_from_token(p_token);
begin
  if v_id is null then return jsonb_build_object('error','no_session'); end if;
  if jsonb_typeof(p_stats) <> 'object' or jsonb_typeof(p_hist) <> 'array' or jsonb_typeof(p_games) <> 'array' then
    return jsonb_build_object('error','bad_data');
  end if;
  if length(p_stats::text) > 20000 or length(p_hist::text) > 400000 or length(p_games::text) > 20000 then
    return jsonb_build_object('error','too_big');
  end if;
  update public.dart_players
     set stats = p_stats, hist = p_hist, games = p_games, updated_at = now()
   where id = v_id;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- Profil öffentlich / privat ----------
create or replace function public.dart_set_public(p_token uuid, p_public boolean)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id uuid := public.dart_player_from_token(p_token);
begin
  if v_id is null then return jsonb_build_object('error','no_session'); end if;
  update public.dart_players set is_public = coalesce(p_public, false) where id = v_id;
  return jsonb_build_object('ok', true, 'public', coalesce(p_public, false));
end $$;

-- ---------- Liste aller öffentlichen Profile ----------
create or replace function public.dart_list_public()
returns jsonb language sql security definer set search_path = public as $$
  select coalesce(jsonb_agg(x order by lower(x->>'name')), '[]'::jsonb) from (
    select jsonb_build_object('id', id, 'name', name, 'x01', stats->'x01', 'updated', updated_at) as x
    from public.dart_players where is_public order by lower(name) limit 200
  ) t
$$;

-- ---------- Ein Profil ansehen (öffentlich, oder das eigene) ----------
create or replace function public.dart_get_profile(p_id uuid, p_token uuid default null)
returns jsonb language plpgsql security definer set search_path = public as $$
declare r public.dart_players%rowtype; v_me uuid := public.dart_player_from_token(p_token);
begin
  select * into r from public.dart_players where id = p_id;
  if not found or not (r.is_public or coalesce(v_me = r.id, false)) then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('id', r.id, 'name', r.name, 'public', r.is_public,
                            'stats', r.stats, 'hist', r.hist, 'games', r.games);
end $$;

-- ---------- PIN ändern ----------
create or replace function public.dart_change_pin(p_token uuid, p_old text, p_new text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare v_id uuid := public.dart_player_from_token(p_token); r public.dart_players%rowtype;
begin
  if v_id is null then return jsonb_build_object('error','no_session'); end if;
  if p_new is null or p_new !~ '^[0-9]{6}$' then return jsonb_build_object('error','bad_pin'); end if;
  select * into r from public.dart_players where id = v_id;
  if r.locked_until is not null and r.locked_until > now() then return jsonb_build_object('error','locked'); end if;
  if p_old is null or r.pin_hash <> crypt(p_old, r.pin_hash) then
    update public.dart_players set
      fails        = case when fails + 1 >= 5 then 0 else fails + 1 end,
      locked_until = case when fails + 1 >= 5 then now() + interval '15 minutes' else locked_until end
    where id = v_id;
    return jsonb_build_object('error','bad_login');
  end if;
  update public.dart_players set pin_hash = crypt(p_new, gen_salt('bf')), fails = 0 where id = v_id;
  delete from public.dart_sessions where player_id = v_id and token <> p_token;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- Abmelden ----------
create or replace function public.dart_logout(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  delete from public.dart_sessions where token = p_token;
  return jsonb_build_object('ok', true);
end $$;

-- ---------- PIN-Reset durch den Administrator (nur im SQL Editor aufrufbar) ----------
-- Beispiel:  select public.dart_admin_reset_pin('Max', '123456');
create or replace function public.dart_admin_reset_pin(p_name text, p_pin text)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare v_id uuid;
begin
  if p_pin is null or p_pin !~ '^[0-9]{6}$' then raise exception 'PIN muss aus genau 6 Ziffern bestehen'; end if;
  select id into v_id from public.dart_players where lower(name) = lower(btrim(p_name));
  if v_id is null then raise exception 'Benutzer nicht gefunden'; end if;
  update public.dart_players set pin_hash = crypt(p_pin, gen_salt('bf')), fails = 0, locked_until = null where id = v_id;
  delete from public.dart_sessions where player_id = v_id;
  return 'PIN zurückgesetzt für ' || p_name;
end $$;
revoke all on function public.dart_admin_reset_pin(text, text) from public, anon, authenticated;

-- ---------- Rechte: die App darf nur diese Funktionen aufrufen ----------
grant execute on function public.dart_register(text, text)                    to anon, authenticated;
grant execute on function public.dart_login(text, text)                       to anon, authenticated;
grant execute on function public.dart_me(uuid)                                to anon, authenticated;
grant execute on function public.dart_push(uuid, jsonb, jsonb, jsonb)         to anon, authenticated;
grant execute on function public.dart_set_public(uuid, boolean)               to anon, authenticated;
grant execute on function public.dart_list_public()                           to anon, authenticated;
grant execute on function public.dart_get_profile(uuid, uuid)                 to anon, authenticated;
grant execute on function public.dart_change_pin(uuid, text, text)            to anon, authenticated;
grant execute on function public.dart_logout(uuid)                            to anon, authenticated;


-- =====================================================================
-- ERWEITERUNG 2: Charakter, Battle Pass und "The 100"
-- (darf mehrfach ausgeführt werden)
-- =====================================================================

-- ---------- Charakter und Battle Pass pro Konto ----------
alter table public.dart_players add column if not exists skin jsonb not null default '{}'::jsonb;
alter table public.dart_players add column if not exists bp   jsonb not null default '{}'::jsonb;

create or replace function public.dart_me(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id uuid := public.dart_player_from_token(p_token); r public.dart_players%rowtype;
begin
  if v_id is null then return jsonb_build_object('error','no_session'); end if;
  select * into r from public.dart_players where id = v_id;
  return jsonb_build_object('id', r.id, 'name', r.name, 'public', r.is_public,
                            'stats', r.stats, 'hist', r.hist, 'games', r.games,
                            'skin', r.skin, 'bp', r.bp);
end $$;

create or replace function public.dart_push_char(p_token uuid, p_skin jsonb, p_bp jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id uuid := public.dart_player_from_token(p_token);
begin
  if v_id is null then return jsonb_build_object('error','no_session'); end if;
  if jsonb_typeof(p_skin) <> 'object' or jsonb_typeof(p_bp) <> 'object' then return jsonb_build_object('error','bad_data'); end if;
  if length(p_skin::text) > 2000 or length(p_bp::text) > 4000 then return jsonb_build_object('error','too_big'); end if;
  update public.dart_players set skin = p_skin, bp = p_bp where id = v_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.dart_get_profile(p_id uuid, p_token uuid default null)
returns jsonb language plpgsql security definer set search_path = public as $$
declare r public.dart_players%rowtype; v_me uuid := public.dart_player_from_token(p_token);
begin
  select * into r from public.dart_players where id = p_id;
  if not found or not (r.is_public or coalesce(v_me = r.id, false)) then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('id', r.id, 'name', r.name, 'public', r.is_public,
                            'stats', r.stats, 'hist', r.hist, 'games', r.games,
                            'skin', r.skin, 'bp', jsonb_build_object('pts', coalesce(r.bp->'pts', '0'::jsonb)));
end $$;

grant execute on function public.dart_push_char(uuid, jsonb, jsonb) to anon, authenticated;

-- ---------- The 100: Tabelle ----------
create table if not exists public.dart100_runs (
  id           bigserial primary key,
  player_id    uuid not null references public.dart_players(id) on delete cascade,
  day          date not null,
  kind         text not null,
  targets      jsonb not null,
  started_at   timestamptz not null default now(),
  submitted_at timestamptz,
  result       jsonb,
  score        int,
  darts        int,
  secs         int,
  unique (player_id, day)
);
alter table public.dart100_runs enable row level security;
revoke all on public.dart100_runs from anon, authenticated;

-- ---------- The 100: Hilfsfunktionen (nicht von außen aufrufbar) ----------
-- Zeitfenster: Starten kann man jeden Tag zwischen 12:00 und 23:59 Uhr (deutsche Zeit).
-- Ab dem Start hat jeder Spieler genau eine Stunde am Stück (siehe dart100_start / dart100_submit).
create or replace function public.dart100_now() returns timestamptz
language sql stable as $$ select now() $$;

create or replace function public.dart100_today() returns date
language sql stable as $$ select (public.dart100_now() at time zone 'Europe/Berlin')::date $$;

create or replace function public.dart100_opens(p_day date) returns timestamptz
language sql immutable as $$ select ((p_day + time '12:00') at time zone 'Europe/Berlin') $$;

create or replace function public.dart100_closes(p_day date) returns timestamptz
language sql immutable as $$ select (((p_day + 1) + time '00:00') at time zone 'Europe/Berlin') $$;

-- Ab hier ist der Tag endgültig gewertet (letzter Start 23:59 + eine Stunde)
create or replace function public.dart100_final(p_day date) returns timestamptz
language sql immutable as $$ select public.dart100_closes(p_day) + interval '1 hour' $$;

-- Spielart des Tages: Finish-Folge, Score-Jagd, Doppel-Training im Wechsel
-- Jeder Block aus 19 Tagen enthält alle 19 Spielarten genau einmal, in jedem Block neu gemischt.
create or replace function public.dart100_kind(p_day date) returns text
language sql immutable as $$
  select k from unnest(array['finish','score','doubles','finish_low','finish_high','finish_odd','finish_two',
                             'doubles_low','doubles_high','doubles_one','bull','score_seg','score_bull',
                             'finish_hard','finish_mid','finish_bull','clock','triples','score_ton']) k
   order by md5(((p_day - date '2025-01-01') / 19)::text || ':' || k)
   offset ((p_day - date '2025-01-01') % 19) limit 1 $$;

-- Aufgaben des Tages (für alle gleich, aus dem Datum abgeleitet)
create or replace function public.dart100_targets(p_day date) returns jsonb
language plpgsql immutable as $$
declare k text := public.dart100_kind(p_day); pools int[][] ; out jsonb := '[]'::jsonb; i int; v int;
begin
  if k = 'finish' then
    pools := array[
      array[24,28,32,36,40], array[44,48,52,56,60], array[61,64,66,68,70], array[72,74,76,78,80],
      array[81,84,86,88,90], array[92,94,96,98,100], array[101,104,106,108,110], array[112,114,116,118,120],
      array[121,124,126,128,130], array[132,136,140,144,150]];
    for i in 1..10 loop
      v := pools[i][1 + (get_byte(decode(md5(p_day::text || ':' || i), 'hex'), 0) % 5)];
      out := out || to_jsonb(v);
    end loop;
  elsif k = 'doubles' then
    select coalesce(jsonb_agg(d order by h), '[]'::jsonb) into out from (
      select d, md5(p_day::text || ':' || d) as h from unnest(array[2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,50]) d
      order by md5(p_day::text || ':' || d) limit 10) t;
  elsif k in ('finish_low','finish_high','finish_odd','finish_two') then
    select coalesce(jsonb_agg(x order by x), '[]'::jsonb) into out from (
      select x from generate_series(2,170) x
       where case k
               when 'finish_low'  then x between 2 and 60
               when 'finish_high' then x between 101 and 170
               when 'finish_odd'  then x between 41 and 99 and x % 2 = 1
               else x between 41 and 110 and public.dart100_min_darts(x) = 2 end
         and public.dart100_min_darts(x) <= 3
       order by md5(p_day::text || ':' || k || ':' || x) limit 10) t;
  elsif k in ('finish_hard','finish_mid','finish_bull') then
    select coalesce(jsonb_agg(x order by x), '[]'::jsonb) into out from (
      select x from generate_series(2,170) x
       where case k
               when 'finish_hard' then x between 56 and 140 and public.dart100_min_darts(x) = 3
               when 'finish_mid'  then x between 61 and 100
               else x between 51 and 110 and (x - 50) = any(array[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,22,24,26,28,30,32,34,36,38,40,42,45,48,51,54,57,60]) end
         and public.dart100_min_darts(x) <= 3
       order by md5(p_day::text || ':' || k || ':' || x) limit 10) t;
  elsif k in ('clock','triples') then
    select coalesce(jsonb_agg(n order by h), '[]'::jsonb) into out from (
      select n, md5(p_day::text || ':' || k || ':' || n) as h from generate_series(1,20) n order by md5(p_day::text || ':' || k || ':' || n) limit 10) t;
  elsif k = 'doubles_low' then
    select jsonb_agg(d order by md5(p_day::text || ':' || d)) into out from generate_series(2,20,2) d;
  elsif k = 'doubles_high' then
    select jsonb_agg(d order by md5(p_day::text || ':' || d)) into out from generate_series(22,40,2) d;
  elsif k = 'doubles_one' then
    v := (array[2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,50])[1 + (get_byte(decode(md5(p_day::text || ':one'), 'hex'), 0) % 21)];
    select jsonb_agg(v) into out from generate_series(1,10);
  elsif k = 'bull' then
    out := '[50,50,50,50,50,50,50,50,50,50]'::jsonb;
  elsif k = 'score_seg' then
    v := 13 + (get_byte(decode(md5(p_day::text || ':seg'), 'hex'), 0) % 8);
    select jsonb_agg(v) into out from generate_series(1,10);
  elsif k = 'score_bull' then
    out := '[25,25,25,25,25,25,25,25,25,25]'::jsonb;
  else
    out := '[0,0,0,0,0,0,0,0,0,0]'::jsonb;  -- Score-Jagd: 10 Aufnahmen
  end if;
  return out;
end $$;

-- Wie viele Darts braucht man mindestens für dieses Finish? (3 = alles bis 170)
create or replace function public.dart100_min_darts(p_s int) returns int
language sql immutable as $$
  with v as (select x from unnest(array[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,25,
        2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,50,
        3,6,9,12,15,18,21,24,27,30,33,36,39,42,45,48,51,54,57,60]) x group by x),
       d as (select x from v where x in (2,4,6,8,10,12,14,16,18,20,22,24,26,28,30,32,34,36,38,40,50))
  select case
    when p_s in (select x from d) then 1
    when exists (select 1 from v, d where v.x + d.x = p_s) then 2
    when p_s between 3 and 170 and exists (select 1 from v a, v b, d where a.x + b.x + d.x = p_s) then 3
    else 99 end
$$;

-- Unmögliche 3-Dart-Scores
create or replace function public.dart100_score_ok(p_s int) returns boolean
language sql immutable as $$ select p_s between 0 and 180 and p_s <> all (array[163,166,169,172,173,175,176,178,179]) $$;

-- Punkte pro Tag (nur für beendete Tage): Platz 1 = 100, Platz 2 = 99, ... bis 0
create or replace function public.dart100_points_all()
returns table(day date, player_id uuid, rk bigint, pts int)
language sql stable as $$
  select r.day, r.player_id, r.rk, greatest(0, 101 - r.rk::int)
  from (select x.day, x.player_id,
               row_number() over (partition by x.day order by x.score desc, x.darts asc, x.secs asc, x.submitted_at asc) as rk
        from public.dart100_runs x
        where x.submitted_at is not null and public.dart100_final(x.day) <= public.dart100_now()) r
$$;

revoke all on function public.dart100_now(), public.dart100_today(), public.dart100_opens(date), public.dart100_closes(date),
  public.dart100_final(date), public.dart100_kind(date), public.dart100_targets(date), public.dart100_min_darts(int), public.dart100_score_ok(int),
  public.dart100_points_all() from public, anon, authenticated;

-- ---------- The 100: Stand abrufen (Zeitfenster, Rangliste, mein Ergebnis) ----------
create or replace function public.dart100_status(p_token uuid default null)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_me uuid := public.dart_player_from_token(p_token);
  v_now timestamptz := public.dart100_now(); v_day date := public.dart100_today();
  v_open timestamptz := public.dart100_opens(v_day); v_close timestamptz := public.dart100_closes(v_day);
  v_state text; v_run public.dart100_runs%rowtype; v_my jsonb := 'null'::jsonb;
  v_lb jsonb; v_month jsonb; v_mm jsonb := 'null'::jsonb; v_ms date := date_trunc('month', v_day)::date;
begin
  v_state := case when v_now < v_open then 'before' when v_now < v_close then 'open' else 'closed' end;
  if v_me is not null then
    select * into v_run from public.dart100_runs
     where player_id = v_me and submitted_at is null and started_at > v_now - interval '1 hour'
     order by started_at desc limit 1;
    if not found then
      select * into v_run from public.dart100_runs where player_id = v_me and day = v_day;
    end if;
    if found then
      v_my := jsonb_build_object('day', v_run.day, 'started', true, 'submitted', v_run.submitted_at is not null,
                                 'score', v_run.score, 'darts', v_run.darts, 'secs', v_run.secs,
                                 'started_at', v_run.started_at, 'ends_at', v_run.started_at + interval '1 hour');
    else v_my := jsonb_build_object('started', false, 'submitted', false);
    end if;
  end if;
  -- Tagesrangliste (vorläufig, solange das Fenster offen ist)
  select coalesce(jsonb_agg(jsonb_build_object('rank', rk, 'name', name, 'score', score, 'darts', darts, 'secs', secs,
                   'pts', greatest(0, 101 - rk), 'me', pid = v_me) order by rk), '[]'::jsonb) into v_lb from (
    select row_number() over (order by x.score desc, x.darts asc, x.secs asc, x.submitted_at asc) as rk,
           p.name, x.score, x.darts, x.secs, x.player_id as pid
    from public.dart100_runs x join public.dart_players p on p.id = x.player_id
    where x.day = v_day and x.submitted_at is not null limit 30) t;
  -- Monatswertung (nur beendete Tage)
  with m as (select a.player_id, sum(a.pts)::int as pts, count(*)::int as days, count(*) filter (where a.rk = 1)::int as wins
             from public.dart100_points_all() a
             where a.day >= v_ms and a.day < (v_ms + interval '1 month')::date group by a.player_id),
       rk as (select m.*, p.name, row_number() over (order by m.pts desc, m.wins desc, p.name) as pos
              from m join public.dart_players p on p.id = m.player_id)
  select coalesce(jsonb_agg(jsonb_build_object('rank', pos, 'name', name, 'pts', pts, 'days', days, 'wins', wins, 'me', player_id = v_me) order by pos)
                  filter (where pos <= 30), '[]'::jsonb),
         coalesce((select jsonb_build_object('rank', pos, 'pts', pts, 'days', days) from rk where player_id = v_me), 'null'::jsonb)
    into v_month, v_mm from rk;
  return jsonb_build_object('now', v_now, 'day', v_day, 'opens', v_open, 'closes', v_close, 'state', v_state,
    'kind', public.dart100_kind(v_day), 't0', (public.dart100_targets(v_day) ->> 0)::int, 'opens_txt', to_char(v_open at time zone 'Europe/Berlin', 'HH24:MI'),
    'closes_txt', to_char((v_close - interval '1 minute') at time zone 'Europe/Berlin', 'HH24:MI'),
    'month', to_char(v_ms, 'YYYY-MM'), 'my', v_my, 'lb', v_lb, 'ranking', v_month, 'my_month', v_mm);
end $$;

-- ---------- The 100: Versuch starten (pro Tag nur einmal, nur im Zeitfenster) ----------
create or replace function public.dart100_start(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); v_now timestamptz := public.dart100_now();
        v_day date := public.dart100_today(); v_run public.dart100_runs%rowtype;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  -- laufender Versuch (auch über Mitternacht hinweg)? Dann einfach fortsetzen
  select * into v_run from public.dart100_runs
   where player_id = v_me and submitted_at is null and started_at > v_now - interval '1 hour'
   order by started_at desc limit 1;
  if found then
    return jsonb_build_object('ok', true, 'resume', true, 'day', v_run.day, 'kind', v_run.kind, 'targets', v_run.targets,
                              'now', v_now, 'started_at', v_run.started_at, 'ends_at', v_run.started_at + interval '1 hour');
  end if;
  select * into v_run from public.dart100_runs where player_id = v_me and day = v_day;
  if found then
    if v_run.submitted_at is not null then return jsonb_build_object('error','already_done'); end if;
    return jsonb_build_object('error','expired');
  end if;
  if v_now < public.dart100_opens(v_day) then return jsonb_build_object('error','too_early'); end if;
  if v_now >= public.dart100_closes(v_day) then return jsonb_build_object('error','closed'); end if;
  insert into public.dart100_runs (player_id, day, kind, targets, started_at)
    values (v_me, v_day, public.dart100_kind(v_day), public.dart100_targets(v_day), v_now)
    returning * into v_run;
  return jsonb_build_object('ok', true, 'resume', false, 'day', v_run.day, 'kind', v_run.kind, 'targets', v_run.targets,
                            'now', v_now, 'started_at', v_run.started_at, 'ends_at', v_run.started_at + interval '1 hour');
end $$;

-- ---------- The 100: Ergebnis abgeben (wird auf Plausibilität geprüft) ----------
-- finish/doubles: [{"h":true,"d":2}, ...] (10 Einträge)   score: [60,100,...] (10 Aufnahmen)
create or replace function public.dart100_submit(p_token uuid, p_result jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); v_now timestamptz := public.dart100_now();
        v_run public.dart100_runs%rowtype; i int; e jsonb; t int; d int; v_score int := 0; v_darts int := 0; v_secs int;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  select * into v_run from public.dart100_runs
   where player_id = v_me and submitted_at is null order by started_at desc limit 1 for update;
  if not found then
    if exists (select 1 from public.dart100_runs where player_id = v_me and day = public.dart100_today()) then
      return jsonb_build_object('error','already_done'); end if;
    return jsonb_build_object('error','no_run');
  end if;
  if v_now > v_run.started_at + interval '1 hour' then return jsonb_build_object('error','expired'); end if;
  if jsonb_typeof(p_result) <> 'array' or jsonb_array_length(p_result) <> 10 then return jsonb_build_object('error','bad_result'); end if;
  for i in 0..9 loop
    e := p_result -> i;
    if v_run.kind in ('score','score_seg','score_bull','score_ton') then
      if jsonb_typeof(e) <> 'number' then return jsonb_build_object('error','bad_result'); end if;
      t := (e #>> '{}')::numeric::int;
      if (e #>> '{}')::numeric <> t or not public.dart100_score_ok(t) then return jsonb_build_object('error','bad_result'); end if;
      if v_run.kind = 'score_seg' and (t % (v_run.targets ->> 0)::int <> 0 or t > 9 * (v_run.targets ->> 0)::int) then
        return jsonb_build_object('error','bad_result'); end if;
      if v_run.kind = 'score_bull' and (t % 25 <> 0 or t > 150) then return jsonb_build_object('error','bad_result'); end if;
      if v_run.kind = 'score_ton' then v_score := v_score + (case when t >= 100 then 1 else 0 end); else v_score := v_score + t; end if;
      v_darts := v_darts + 3;
    else
      if jsonb_typeof(e) <> 'object' or jsonb_typeof(e->'h') <> 'boolean' or jsonb_typeof(e->'d') <> 'number' then
        return jsonb_build_object('error','bad_result'); end if;
      d := (e->>'d')::numeric::int; t := (v_run.targets ->> i)::int;
      if d < 1 or d > 3 then return jsonb_build_object('error','bad_result'); end if;
      if (e->>'h')::boolean then
        if v_run.kind not in ('clock','triples') and d < public.dart100_min_darts(t) then return jsonb_build_object('error','bad_result'); end if;
        v_score := v_score + 1;
      elsif d <> 3 then return jsonb_build_object('error','bad_result');
      end if;
      v_darts := v_darts + d;
    end if;
  end loop;
  v_secs := greatest(1, extract(epoch from (v_now - v_run.started_at))::int);
  if v_secs < v_darts * 4 then return jsonb_build_object('error','too_fast'); end if;
  update public.dart100_runs set submitted_at = v_now, result = p_result, score = v_score, darts = v_darts, secs = v_secs
   where id = v_run.id;
  return jsonb_build_object('ok', true, 'score', v_score, 'darts', v_darts, 'secs', v_secs);
end $$;

-- ---------- The 100: Monatsbelohnungen (Platz 1 bis 3 der abgeschlossenen Monate) ----------
create or replace function public.dart100_rewards(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); out jsonb;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  with m as (select date_trunc('month', a.day)::date as mon, a.player_id, sum(a.pts)::int as pts, count(*) filter (where a.rk = 1) as wins
             from public.dart100_points_all() a group by 1, 2),
       r as (select mon, player_id, pts, row_number() over (partition by mon order by pts desc, wins desc, player_id) as pos from m)
  select coalesce(jsonb_agg(jsonb_build_object('month', to_char(mon, 'YYYY-MM'), 'rank', pos, 'pts', pts) order by mon), '[]'::jsonb)
    into out from r
   where player_id = v_me and pos <= 3 and mon < date_trunc('month', public.dart100_today())::date;
  return jsonb_build_object('ok', true, 'rewards', out);
end $$;

grant execute on function public.dart100_status(uuid)         to anon, authenticated;
grant execute on function public.dart100_start(uuid)          to anon, authenticated;
grant execute on function public.dart100_submit(uuid, jsonb)  to anon, authenticated;
grant execute on function public.dart100_rewards(uuid)        to anon, authenticated;


-- =====================================================================
-- ERWEITERUNG 3: Admin-Bereich, Profilliste mit Figuren, Shop-Daten
-- (darf mehrfach ausgeführt werden)
-- =====================================================================

alter table public.dart_players add column if not exists frozen boolean not null default false;

create table if not exists public.dart_admins (
  player_id uuid primary key references public.dart_players(id) on delete cascade
);
alter table public.dart_admins enable row level security;
revoke all on public.dart_admins from anon, authenticated;

create or replace function public.dart_is_admin(p_token uuid)
returns boolean language sql security definer set search_path = public as $$
  select exists (select 1 from public.dart_admins a where a.player_id = public.dart_player_from_token(p_token))
$$;
revoke all on function public.dart_is_admin(uuid) from public, anon, authenticated;

-- eigenes Konto: jetzt mit Admin-Kennzeichen
create or replace function public.dart_me(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id uuid := public.dart_player_from_token(p_token); r public.dart_players%rowtype;
begin
  if v_id is null then return jsonb_build_object('error','no_session'); end if;
  select * into r from public.dart_players where id = v_id;
  return jsonb_build_object('id', r.id, 'name', r.name, 'public', r.is_public,
                            'stats', r.stats, 'hist', r.hist, 'games', r.games,
                            'skin', r.skin, 'bp', r.bp,
                            'admin', exists (select 1 from public.dart_admins a where a.player_id = v_id));
end $$;

-- Summe aller Spiele einer Statistik (Hilfsfunktion, nicht von außen aufrufbar)
create or replace function public.dart_total_games(p_stats jsonb)
returns bigint language sql immutable as $$
  select coalesce(sum(case when jsonb_typeof(p_stats->k) = 'object' and (p_stats->k->>'games') ~ '^[0-9]+$' then (p_stats->k->>'games')::bigint else 0 end), 0)
  from unnest(array['x01','c121','cricket','clock','killer','hs']) as k
$$;
revoke all on function public.dart_total_games(jsonb) from public, anon, authenticated;

-- gesperrte Konten können keine Statistik mehr hochladen (Antwort wie bei Erfolg)
create or replace function public.dart_push(p_token uuid, p_stats jsonb, p_hist jsonb, p_games jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id uuid := public.dart_player_from_token(p_token); v_frozen boolean;
begin
  if v_id is null then return jsonb_build_object('error','no_session'); end if;
  if jsonb_typeof(p_stats) <> 'object' or jsonb_typeof(p_hist) <> 'array' or jsonb_typeof(p_games) <> 'array' then
    return jsonb_build_object('error','bad_data');
  end if;
  if length(p_stats::text) > 20000 or length(p_hist::text) > 400000 or length(p_games::text) > 20000 then
    return jsonb_build_object('error','too_big');
  end if;
  select frozen into v_frozen from public.dart_players where id = v_id;
  if coalesce(v_frozen, false) then return jsonb_build_object('ok', true, 'frozen', true); end if;
  -- Schutz: Ein Stand mit weniger Spielen als der gespeicherte überschreibt nichts (z. B. ein leeres, neu angelegtes Profil)
  if public.dart_total_games(p_stats) < public.dart_total_games((select stats from public.dart_players where id = v_id)) then
    return jsonb_build_object('ok', true, 'kept', true);
  end if;
  update public.dart_players
     set stats = p_stats, hist = p_hist, games = p_games, updated_at = now()
   where id = v_id;
  return jsonb_build_object('ok', true);
end $$;

-- Charakterdaten dürfen jetzt auch Coins und gekaufte Teile enthalten
create or replace function public.dart_push_char(p_token uuid, p_skin jsonb, p_bp jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id uuid := public.dart_player_from_token(p_token);
begin
  if v_id is null then return jsonb_build_object('error','no_session'); end if;
  if jsonb_typeof(p_skin) <> 'object' or jsonb_typeof(p_bp) <> 'object' then return jsonb_build_object('error','bad_data'); end if;
  if length(p_skin::text) > 2000 or length(p_bp::text) > 12000 then return jsonb_build_object('error','too_big'); end if;
  update public.dart_players set skin = p_skin, bp = p_bp where id = v_id;
  return jsonb_build_object('ok', true);
end $$;

-- Profilliste: mit Figur und Battle-Pass-Punkten
create or replace function public.dart_list_public()
returns jsonb language sql security definer set search_path = public as $$
  select coalesce(jsonb_agg(x order by lower(x->>'name')), '[]'::jsonb) from (
    select jsonb_build_object('id', id, 'name', name, 'x01', stats->'x01', 'updated', updated_at,
                              'skin', skin, 'pts', coalesce(bp->'pts', '0'::jsonb)) as x
    from public.dart_players where is_public order by lower(name) limit 200
  ) t
$$;

-- ---------- Admin-Funktionen (nur für Konten in dart_admins) ----------
create or replace function public.dart_admin_list(p_token uuid, p_q text default '')
returns jsonb language plpgsql security definer set search_path = public as $$
declare out jsonb;
begin
  if not public.dart_is_admin(p_token) then return jsonb_build_object('error','forbidden'); end if;
  select coalesce(jsonb_agg(x order by lower(x->>'name')), '[]'::jsonb) into out from (
    select jsonb_build_object('id', p.id, 'name', p.name, 'public', p.is_public, 'frozen', p.frozen,
                              'stats', p.stats, 'updated', p.updated_at,
                              'admin', exists (select 1 from public.dart_admins a where a.player_id = p.id),
                              'h100', (select count(*) from public.dart100_runs r where r.player_id = p.id and r.submitted_at is not null)) as x
    from public.dart_players p
    where coalesce(p_q, '') = '' or p.name ilike '%' || replace(replace(p_q, '%', ''), '_', '') || '%'
    order by p.updated_at desc limit 300
  ) t;
  return out;
end $$;

create or replace function public.dart_admin_reset_stats(p_token uuid, p_id uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not public.dart_is_admin(p_token) then return jsonb_build_object('error','forbidden'); end if;
  update public.dart_players set stats = '{}'::jsonb, hist = '[]'::jsonb, games = '[]'::jsonb, frozen = true, updated_at = now() where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.dart_admin_unfreeze(p_token uuid, p_id uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not public.dart_is_admin(p_token) then return jsonb_build_object('error','forbidden'); end if;
  update public.dart_players set frozen = false where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.dart_admin_delete_h100(p_token uuid, p_id uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not public.dart_is_admin(p_token) then return jsonb_build_object('error','forbidden'); end if;
  delete from public.dart100_runs where player_id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.dart_admin_delete_player(p_token uuid, p_id uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  if not public.dart_is_admin(p_token) then return jsonb_build_object('error','forbidden'); end if;
  if p_id = public.dart_player_from_token(p_token) then return jsonb_build_object('error','bad_data'); end if;
  delete from public.dart_players where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

grant execute on function public.dart_me(uuid)                       to anon, authenticated;
grant execute on function public.dart_push(uuid, jsonb, jsonb, jsonb) to anon, authenticated;
grant execute on function public.dart_push_char(uuid, jsonb, jsonb)  to anon, authenticated;
grant execute on function public.dart_list_public()                  to anon, authenticated;
grant execute on function public.dart_admin_list(uuid, text)         to anon, authenticated;
grant execute on function public.dart_admin_reset_stats(uuid, uuid)  to anon, authenticated;
grant execute on function public.dart_admin_unfreeze(uuid, uuid)     to anon, authenticated;
grant execute on function public.dart_admin_delete_h100(uuid, uuid)  to anon, authenticated;
grant execute on function public.dart_admin_delete_player(uuid, uuid) to anon, authenticated;

-- =====================================================================
-- ERWEITERUNG 4: Fernduelle (Leg für Leg, ohne dass beide gleichzeitig online sein müssen)
-- (darf mehrfach ausgeführt werden)
-- Ablauf: Spieler A nimmt ein Leg allein auf. Spieler B spielt später gegen diese Aufnahme ("Geist").
-- Danach nimmt B das nächste Leg auf, und A spielt gegen B, usw. bis einer genug Legs hat.
-- =====================================================================
create table if not exists public.dart_duels (
  id         uuid primary key default gen_random_uuid(),
  a          uuid not null references public.dart_players(id) on delete cascade,
  b          uuid not null references public.dart_players(id) on delete cascade,
  cfg        jsonb not null,
  legs       jsonb not null default '[]'::jsonb,
  turn       uuid,
  status     text not null default 'open',
  winner     uuid,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.dart_duels enable row level security;
revoke all on public.dart_duels from anon, authenticated;
create index if not exists dart_duels_a_idx on public.dart_duels (a, updated_at desc);
create index if not exists dart_duels_b_idx on public.dart_duels (b, updated_at desc);

-- Prüft eine Aufnahme: Liste von Aufnahmen, je 1 bis 3 Darts [Feld 0-25, Faktor 0-3]
create or replace function public.dart_duel_rec_ok(p_rec jsonb)
returns boolean language plpgsql immutable as $$
declare v jsonb; d jsonb; n int := 0;
begin
  if p_rec is null or jsonb_typeof(p_rec) <> 'array' then return false; end if;
  if jsonb_array_length(p_rec) < 1 or jsonb_array_length(p_rec) > 60 then return false; end if;
  for v in select * from jsonb_array_elements(p_rec) loop
    if jsonb_typeof(v) <> 'array' or jsonb_array_length(v) < 1 or jsonb_array_length(v) > 3 then return false; end if;
    for d in select * from jsonb_array_elements(v) loop
      if jsonb_typeof(d) <> 'array' or jsonb_array_length(d) <> 2
         or jsonb_typeof(d->0) <> 'number' or jsonb_typeof(d->1) <> 'number'
         or (d->>0)::numeric not between 0 and 25 or (d->>1)::numeric not between 0 and 3 then return false; end if;
      n := n + 1;
    end loop;
  end loop;
  return n >= 3;
end $$;
revoke all on function public.dart_duel_rec_ok(jsonb) from public, anon, authenticated;

-- Gemeinsame Sicht auf ein Duell für den anfragenden Spieler
create or replace function public.dart_duel_view(p_me uuid, p_d public.dart_duels)
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare v_side int; v_opp uuid; v_wa int := 0; v_wb int := 0; l jsonb; v_last jsonb; v_n int; v_phase text := 'wait'; v_opp_name text; v_opp_skin jsonb;
begin
  v_side := case when p_d.a = p_me then 0 else 1 end;
  v_opp := case when v_side = 0 then p_d.b else p_d.a end;
  select name, skin into v_opp_name, v_opp_skin from public.dart_players where id = v_opp;
  for l in select * from jsonb_array_elements(p_d.legs) loop
    if l->>'w' is not null and jsonb_typeof(l->'w') = 'number' then
      if (l->>'w')::int = 0 then v_wa := v_wa + 1; else v_wb := v_wb + 1; end if;
    end if;
  end loop;
  v_n := jsonb_array_length(p_d.legs);
  v_last := p_d.legs -> (v_n - 1);
  if p_d.status = 'open' and p_d.turn = p_me then
    if jsonb_typeof(v_last->'rec') = 'null' then v_phase := 'record'; else v_phase := 'respond'; end if;
  end if;
  return jsonb_build_object('id', p_d.id, 'opp', v_opp_name, 'opp_skin', coalesce(v_opp_skin, '{}'::jsonb), 'side', v_side,
    'cfg', p_d.cfg, 'wa', v_wa, 'wb', v_wb, 'status', p_d.status, 'phase', v_phase,
    'leg', v_n, 'rec', case when v_phase = 'respond' then v_last->'rec' else null end,
    'starter', (v_last->>'s')::int, 'win_side', case when p_d.winner is null then null when p_d.winner = p_d.a then 0 else 1 end,
    'updated', p_d.updated_at);
end $$;
revoke all on function public.dart_duel_view(uuid, public.dart_duels) from public, anon, authenticated;

-- Neues Duell: Der Herausforderer schickt gleich sein erstes aufgenommenes Leg mit
create or replace function public.dart_duel_create(p_token uuid, p_opp text, p_cfg jsonb, p_rec jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); v_b uuid; v_d public.dart_duels%rowtype;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  select id into v_b from public.dart_players where lower(name) = lower(btrim(coalesce(p_opp,'')));
  if v_b is null then return jsonb_build_object('error','no_opponent'); end if;
  if v_b = v_me then return jsonb_build_object('error','self'); end if;
  if jsonb_typeof(p_cfg) <> 'object' or (p_cfg->>'mode') not in ('301','501','701') or (p_cfg->>'legs') not in ('1','3','5') then
    return jsonb_build_object('error','bad_cfg');
  end if;
  if not public.dart_duel_rec_ok(p_rec) then return jsonb_build_object('error','bad_rec'); end if;
  if (select count(*) from public.dart_duels where status = 'open' and (a = v_me or b = v_me)) >= 12 then
    return jsonb_build_object('error','too_many');
  end if;
  insert into public.dart_duels (a, b, cfg, legs, turn)
    values (v_me, v_b, jsonb_build_object('mode', p_cfg->>'mode', 'legs', (p_cfg->>'legs')::int),
            jsonb_build_array(jsonb_build_object('s', 0, 'rec', p_rec, 'w', null)), v_b)
    returning * into v_d;
  return jsonb_build_object('ok', true, 'duel', public.dart_duel_view(v_me, v_d));
end $$;

-- Meine Duelle (zuletzt geänderte zuerst)
create or replace function public.dart_duel_list(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); r jsonb;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  select coalesce(jsonb_agg(public.dart_duel_view(v_me, d) order by d.updated_at desc), '[]'::jsonb) into r
    from (select * from public.dart_duels where (a = v_me or b = v_me) and status <> 'declined' order by updated_at desc limit 30) d;
  return jsonb_build_object('ok', true, 'duels', r);
end $$;

-- Ich habe gegen den Geist gespielt: p_win = Seite des Siegers (0 = Spieler a, 1 = Spieler b)
create or replace function public.dart_duel_respond(p_token uuid, p_id uuid, p_win int)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); v_d public.dart_duels%rowtype; v_side int; v_n int; v_last jsonb;
        v_wa int := 0; v_wb int := 0; l jsonb; v_need int;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  select * into v_d from public.dart_duels where id = p_id for update;
  if not found or (v_d.a <> v_me and v_d.b <> v_me) then return jsonb_build_object('error','not_found'); end if;
  if v_d.status <> 'open' or v_d.turn <> v_me then return jsonb_build_object('error','not_your_turn'); end if;
  if p_win not in (0,1) then return jsonb_build_object('error','bad_data'); end if;
  v_side := case when v_d.a = v_me then 0 else 1 end;
  v_n := jsonb_array_length(v_d.legs);
  v_last := v_d.legs -> (v_n - 1);
  if jsonb_typeof(v_last->'rec') = 'null' or (v_last->>'s')::int = v_side then return jsonb_build_object('error','not_your_turn'); end if;
  v_d.legs := jsonb_set(v_d.legs, array[(v_n - 1)::text, 'w'], to_jsonb(p_win));
  for l in select * from jsonb_array_elements(v_d.legs) loop
    if jsonb_typeof(l->'w') = 'number' then if (l->>'w')::int = 0 then v_wa := v_wa + 1; else v_wb := v_wb + 1; end if; end if;
  end loop;
  v_need := ((v_d.cfg->>'legs')::int + 1) / 2;
  if v_wa >= v_need or v_wb >= v_need then
    update public.dart_duels set legs = v_d.legs, status = 'done', turn = null,
           winner = case when v_wa >= v_need then a else b end, updated_at = now() where id = p_id returning * into v_d;
  else
    -- nächstes Leg beginnt die andere Seite (also ich), und ich nehme es auf
    v_d.legs := v_d.legs || jsonb_build_array(jsonb_build_object('s', v_side, 'rec', null, 'w', null));
    update public.dart_duels set legs = v_d.legs, turn = v_me, updated_at = now() where id = p_id returning * into v_d;
  end if;
  return jsonb_build_object('ok', true, 'duel', public.dart_duel_view(v_me, v_d));
end $$;

-- Ich nehme das nächste Leg auf
create or replace function public.dart_duel_record(p_token uuid, p_id uuid, p_rec jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); v_d public.dart_duels%rowtype; v_side int; v_n int; v_last jsonb; v_other uuid;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  select * into v_d from public.dart_duels where id = p_id for update;
  if not found or (v_d.a <> v_me and v_d.b <> v_me) then return jsonb_build_object('error','not_found'); end if;
  if v_d.status <> 'open' or v_d.turn <> v_me then return jsonb_build_object('error','not_your_turn'); end if;
  if not public.dart_duel_rec_ok(p_rec) then return jsonb_build_object('error','bad_rec'); end if;
  v_side := case when v_d.a = v_me then 0 else 1 end;
  v_other := case when v_side = 0 then v_d.b else v_d.a end;
  v_n := jsonb_array_length(v_d.legs);
  v_last := v_d.legs -> (v_n - 1);
  if jsonb_typeof(v_last->'rec') <> 'null' or (v_last->>'s')::int <> v_side then return jsonb_build_object('error','not_your_turn'); end if;
  update public.dart_duels set legs = jsonb_set(legs, array[(v_n - 1)::text, 'rec'], p_rec), turn = v_other, updated_at = now()
   where id = p_id returning * into v_d;
  return jsonb_build_object('ok', true, 'duel', public.dart_duel_view(v_me, v_d));
end $$;

-- Duell abbrechen oder ablehnen (nur solange es offen ist)
create or replace function public.dart_duel_cancel(p_token uuid, p_id uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token);
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  update public.dart_duels set status = 'declined', turn = null, updated_at = now()
   where id = p_id and status = 'open' and (a = v_me or b = v_me);
  return jsonb_build_object('ok', true);
end $$;

grant execute on function public.dart_duel_create(uuid, text, jsonb, jsonb) to anon, authenticated;
grant execute on function public.dart_duel_list(uuid) to anon, authenticated;
grant execute on function public.dart_duel_respond(uuid, uuid, int) to anon, authenticated;
grant execute on function public.dart_duel_record(uuid, uuid, jsonb) to anon, authenticated;
grant execute on function public.dart_duel_cancel(uuid, uuid) to anon, authenticated;

-- =====================================================================
-- ERWEITERUNG 5: Wochen-Challenge (Rangliste) und Chat bei Fernduellen
-- (darf mehrfach ausgeführt werden)
-- =====================================================================
create table if not exists public.dart_weekly (
  week       text not null,
  player     uuid not null references public.dart_players(id) on delete cascade,
  score      int  not null,
  tries      int  not null default 1,
  updated_at timestamptz not null default now(),
  primary key (week, player)
);
alter table public.dart_weekly enable row level security;
revoke all on public.dart_weekly from anon, authenticated;

create or replace function public.dart_weekly_week(p_back int default 0) returns text
language sql stable set search_path = public as $$
  select to_char(((now() at time zone 'Europe/Berlin')::date - p_back * 7), 'IYYY-"W"IW')
$$;
revoke all on function public.dart_weekly_week(int) from public, anon, authenticated;

-- Höchstmögliche Punktzahl der Woche (Aufgabe richtet sich nach der Kalenderwoche, wie in der App)
create or replace function public.dart_weekly_max(p_week text) returns int
language plpgsql immutable set search_path = public as $$
declare w int := substr(p_week, 7)::int;
begin
  return (array[1800, 30, 1500, 1710, 1719, 30, 1620, 30])[(w % 8) + 1];
end $$;
revoke all on function public.dart_weekly_max(text) from public, anon, authenticated;

create or replace function public.dart_weekly_submit(p_token uuid, p_week text, p_score int)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); v_best int; v_rank int; v_total int;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  if p_week is distinct from public.dart_weekly_week(0) then return jsonb_build_object('error','bad_week'); end if;
  if p_score is null or p_score < 0 or p_score > public.dart_weekly_max(p_week) then return jsonb_build_object('error','bad_data'); end if;
  insert into public.dart_weekly (week, player, score) values (p_week, v_me, p_score)
  on conflict (week, player) do update
     set score = greatest(public.dart_weekly.score, excluded.score), tries = public.dart_weekly.tries + 1, updated_at = now();
  select score into v_best from public.dart_weekly where week = p_week and player = v_me;
  select count(*) + 1 into v_rank from public.dart_weekly where week = p_week and score > v_best;
  select count(*) into v_total from public.dart_weekly where week = p_week;
  return jsonb_build_object('ok', true, 'week', p_week, 'best', v_best, 'rank', v_rank, 'total', v_total);
end $$;

create or replace function public.dart_weekly_board(p_token uuid, p_back int default 0)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); v_week text; v_rows jsonb; v_mine jsonb; v_total int;
begin
  if p_back < 0 or p_back > 1 then p_back := 0; end if;
  v_week := public.dart_weekly_week(p_back);
  select count(*) into v_total from public.dart_weekly where week = v_week;
  select coalesce(jsonb_agg(jsonb_build_object('rank', r.rank, 'name', r.name, 'score', r.score, 'me', r.player = v_me) order by r.rank, r.name), '[]'::jsonb) into v_rows
    from (select w.player, p.name, w.score, rank() over (order by w.score desc) as rank
            from public.dart_weekly w join public.dart_players p on p.id = w.player where w.week = v_week) r
   where r.rank <= 20;
  select jsonb_build_object('rank', r.rank, 'score', r.score) into v_mine
    from (select w.player, w.score, rank() over (order by w.score desc) as rank from public.dart_weekly w where w.week = v_week) r
   where r.player = v_me;
  return jsonb_build_object('ok', true, 'week', v_week, 'total', v_total, 'rows', v_rows, 'mine', v_mine);
end $$;

-- Chat zu einem Fernduell (nur die beiden Spieler des Duells)
create table if not exists public.dart_chat (
  id         bigserial primary key,
  duel       uuid not null references public.dart_duels(id) on delete cascade,
  sender     uuid not null references public.dart_players(id) on delete cascade,
  msg        text not null,
  created_at timestamptz not null default now()
);
alter table public.dart_chat enable row level security;
revoke all on public.dart_chat from anon, authenticated;
create index if not exists dart_chat_duel_idx on public.dart_chat (duel, id);

create or replace function public.dart_chat_send(p_token uuid, p_duel uuid, p_msg text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); v_msg text;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  if not exists (select 1 from public.dart_duels where id = p_duel and (a = v_me or b = v_me)) then return jsonb_build_object('error','not_found'); end if;
  v_msg := btrim(regexp_replace(coalesce(p_msg, ''), '[[:cntrl:]]+', ' ', 'g'));
  if char_length(v_msg) < 1 or char_length(v_msg) > 200 then return jsonb_build_object('error','bad_msg'); end if;
  if exists (select 1 from public.dart_chat where sender = v_me and created_at > now() - interval '1 second') then return jsonb_build_object('error','rate'); end if;
  insert into public.dart_chat (duel, sender, msg) values (p_duel, v_me, v_msg);
  delete from public.dart_chat where duel = p_duel and id <= (select coalesce(max(id), 0) - 200 from public.dart_chat where duel = p_duel);
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.dart_chat_list(p_token uuid, p_duel uuid, p_after bigint default 0)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_me uuid := public.dart_player_from_token(p_token); r jsonb;
begin
  if v_me is null then return jsonb_build_object('error','no_session'); end if;
  if not exists (select 1 from public.dart_duels where id = p_duel and (a = v_me or b = v_me)) then return jsonb_build_object('error','not_found'); end if;
  select coalesce(jsonb_agg(jsonb_build_object('id', c.id, 'me', c.sender = v_me, 'n', p.name, 'x', c.msg, 't', c.created_at) order by c.id), '[]'::jsonb) into r
    from (select * from public.dart_chat where duel = p_duel and id > coalesce(p_after, 0) order by id desc limit 100) c
    join public.dart_players p on p.id = c.sender;
  return jsonb_build_object('ok', true, 'msgs', r);
end $$;

grant execute on function public.dart_weekly_submit(uuid, text, int) to anon, authenticated;
grant execute on function public.dart_weekly_board(uuid, int) to anon, authenticated;
grant execute on function public.dart_chat_send(uuid, uuid, text) to anon, authenticated;
grant execute on function public.dart_chat_list(uuid, uuid, bigint) to anon, authenticated;
