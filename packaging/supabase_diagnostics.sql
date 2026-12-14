-- HookIP diagnostics - storage control and the reporting endpoint.
--
-- Run this in Supabase: Dashboard -> SQL Editor -> New query.
-- It is IDEMPOTENT: running it again repairs, never duplicates.
--
--
-- ===========================================================================
-- WHAT THIS FILE GUARANTEES
-- ===========================================================================
--
--  1. ONE ROW PER DISTINCT FAILURE. The app already merges repeats (a
--     sentence repeated during one outage arrives as "... (x7)"), so a
--     machine that is offline for an hour no longer writes 20 rows.
--  2. NOTHING OLDER THAN 24 HOURS. The purge below deletes by AGE, and runs
--     itself every hour on the hour once pg_cron is scheduled. No manual
--     clicking in the Table Editor.
--  3. A SMALL, PERMANENT HISTORY. `hookip_diag_daily` keeps one compact line
--     per day (rows, installs, worst level) forever: it answers "how many
--     reports did we get yesterday" without keeping the reports themselves,
--     which is what actually saves the free plan's storage.
--  4. NOBODY BUT YOU CAN READ IT, and the app can only INSERT.
--
-- WHY NOT "clear the table in the Table Editor": deleting rows does not
-- return storage to the free plan - a deleted row leaves dead tuples behind
-- until the table is autovacuumed. The cron job below deletes aged rows every
-- hour, and Postgres then reuses that space for new rows, so the table
-- oscillates around one day of traffic instead of growing.
--
-- WHAT "CLEAR" MEANS HERE: 24 hours. If you would rather keep 7 days, change
-- the one number in `hookip_purge_expired` below (RETENTION_HOURS) and the
-- interval in the cron.schedule line. Nothing else depends on it.
--
--
-- ===========================================================================
-- SEEING TIMES AS "Sun Dec 13, 2026 08:16:51 PM" - THE HONEST ANSWER
-- ===========================================================================
--
-- The Table Editor renders a `timestamptz` column as UTC and says so in the
-- column header; setting the database time zone does NOT change the editor.
-- So HookIP sends its own reading time: `occurred_at`, TEXT, shown verbatim.
--
--     alter database postgres set timezone = 'America/New_York';
--
-- affects the SQL queries below, not the editor's rendering.
--
--
-- ===========================================================================
-- SEEING THE REPORTS YOU RECEIVE (owner only - the app's key cannot read)
-- ===========================================================================
--
--     select to_char(created_at, 'Dy Mon DD, YYYY HH12:MI:SS AM') as "when",
--            app_version, level, exc, msg, redactions, context
--       from public.hookip_diagnostics
--      order by created_at desc
--      limit 200;
--
--   -- the same failure across installs
--     select exc, level, count(*) as hits, count(distinct install_id) as installs
--       from public.hookip_diagnostics
--      group by exc, level
--      order by hits desc;
--
--   -- how many reports per install (a noisy build shows up here)
--     select install_id, count(*) as rows,
--            min(created_at) as first_seen, max(created_at) as last_seen
--       from public.hookip_diagnostics
--      group by install_id
--      order by rows desc;
--
-- NOTE: "Logs" in the sidebar is Supabase's OWN server log (checkpoints,
-- WAL). HookIP reports never appear there.


-- ===========================================================================
-- 1. THE TABLE
-- ===========================================================================
create table if not exists public.hookip_diagnostics (
  id           bigserial primary key,
  -- occurred_at is TEXT on purpose: the Table Editor shows a text column
  -- verbatim ("Sun Dec 13, 2026 09:05:52 PM EST") but re-renders a
  -- timestamptz as UTC, which is what made every report look 5 hours old.
  occurred_at  text,
  created_at   timestamptz not null default now(),
  app_version  text        not null,
  level        text        not null check (level in ('WARN', 'ERROR')),
  exc          text,
  msg          text        not null,      -- already tokenised by diagscrub
  redactions   int         not null default 0,
  install_id   text        not null,      -- random per install, not a fingerprint
  context      text,                      -- strategy/mode/doh, bare nouns only
  -- repeats: how many times this exact line occurred before it was sent. The
  -- APP counts them (a repeat is merged into the row it already holds), so a
  -- long outage arrives as ONE row that says x14 instead of fourteen rows.
  repeats      integer     not null default 1,
  -- client_ts is the machine's own clock, sent alongside the text stamp so
  -- the rollup can file a row under the DAY THE USER SAW IT, not the day the
  -- queue happened to drain.
  client_ts    timestamptz,
  expires_at   timestamptz not null default now() + interval '24 hours'
);

-- THE DEFAULTS ARE LOAD-BEARING - AND THEY KEEP VANISHING.
--
-- `created_at` lost its `default now()` TWICE on the live project:
--
--   * before the first repair (all rows read "2026-12-13 00:00:00+00" and
--     the purge never matched);
--   * again by 2026-12-14 03:00:30 UTC, when every insert failed with
--     23502 "null value in column created_at".
--
-- The app cannot cause this: it only ever sends POST. The change came from a
-- schema edit, a restore, or the table being recreated. So the repair below
-- re-asserts them every time this file runs, and the audit records the
-- culprit if it happens a third time.
alter table public.hookip_diagnostics
  alter column created_at set default now(),
  -- 24 hours, not 30 days: the table is a live alarm, not an archive.
  alter column expires_at set default now() + interval '24 hours',
  add column if not exists context text,
  add column if not exists occurred_at text,
  add column if not exists repeats integer not null default 1,
  add column if not exists client_ts timestamptz;

-- An old row that was written under the 30-day default would otherwise sit
-- there until next month. Harmless on a fresh project, correct on an old one.
update public.hookip_diagnostics
   set expires_at = created_at + interval '24 hours'
 where expires_at is null
    or expires_at > created_at + interval '24 hours';

-- WHO DROPPED THE DEFAULT? One row per schema change on this table (the
-- session user and the command), so a third disappearance names its culprit.
create table if not exists public.hookip_schema_audit (
  id        bigserial primary key,
  at        timestamptz not null default now(),
  who       text,
  command   text
);

create or replace function public.hookip_audit_ddl()
returns event_trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  obj record;
begin
  for obj in select * from pg_event_trigger_ddl_commands() loop
    if obj.object_identity like '%hookip_diagnostics%' then
      begin
        insert into public.hookip_schema_audit (who, command)
        values (session_user,
                left(obj.command_tag || ' ' || obj.object_type || ' '
                     || obj.object_identity, 400));
      exception when others then
        null;      -- the audit must never block a schema change
      end;
    end if;
  end loop;
end;
$$;

drop event trigger if exists hookip_ddl_audit;
create event trigger hookip_ddl_audit
  on ddl_command_end
  execute function public.hookip_audit_ddl();


-- ===========================================================================
-- 2. THE RETENTION PURGE (24 hours)
-- ===========================================================================
-- IS NOT SECURITY DEFINER BY DEFAULT. The cron job runs as `postgres`, which
-- can delete regardless; keeping this function on the caller's own rights
-- means no role other than the owner can use it to bypass row-level
-- security. Expiry is checked, not trusted: a row is deleted when it is past
-- `expires_at` OR older than the retention window, so a hand-edited row
-- cannot hide from the purge.
create or replace function public.hookip_purge_expired(retention_hours int default 24)
returns integer
language plpgsql
security invoker
set search_path = public
as $$
declare removed integer;
begin
  delete from public.hookip_diagnostics
   where expires_at < now()
      or created_at < now() - make_interval(hours => retention_hours);
  get diagnostics removed = row_count;

  -- KEEP THE SEQUENCE IN STEP WITH THE TABLE. bigint never runs out in
  -- practice, but a sequence that has burned far past the row count is a
  -- quiet signal that something is inserting and deleting in a loop; leaving
  -- it honest makes that visible instead of hidden behind a huge id.
  if not exists (select 1 from public.hookip_diagnostics) then
    perform setval('public.hookip_diagnostics_id_seq', 1, false);
  end if;
  return removed;
end;
$$;

revoke all on function public.hookip_purge_expired(int) from anon, authenticated;


-- ===========================================================================
-- 3. THE PERMANENT, TINY HISTORY (one row per day, forever)
-- ===========================================================================
-- The free plan's storage limit is why the reports themselves expire. This
-- keeps the answer to "how bad was yesterday" in ~100 bytes a day: at that
-- size a year of history is a few dozen kilobytes.
create table if not exists public.hookip_diag_daily (
  day         date primary key,
  rows_seen   int not null default 0,
  installs    int not null default 0,
  errors      int not null default 0,
  warns       int not null default 0,
  versions    text,
  notes       text,
  -- true once a rollup has written this day from client clocks; a manual
  -- note-only row (written by hand) keeps it false.
  client_clock boolean not null default false
);

-- THE PROOF, NOT JUST THE COUNT. One row per distinct failure per day, with
-- how many times it actually happened (hits = the app's own repeat counts,
-- summed). This is the anti-spam record: if the number of REPORTING INSTALLS
-- stays small while hits keep climbing, you are being hammered by a few
-- machines with one recurring failure, not by a flood of users - and you can
-- see which sentence it is without keeping thousands of identical rows.
create table if not exists public.hookip_diag_repeats (
  day         date not null,
  repeat_key  text not null,          -- md5(msg | exc | context)
  level       text,
  hits        int  not null default 0,
  installs    int  not null default 0,
  first_seen  timestamptz,
  last_seen   timestamptz,
  samples     text[],                 -- up to three example messages
  client_clock boolean not null default false,
  primary key (day, repeat_key)
);

-- the stable identity of one sentence, so the same failure groups across
-- installs and across the day whatever its punctuation-free variant
create or replace function public.hookip_repeats_key(msg text, exc text, context text)
returns text language sql immutable as $$
  select md5(coalesce(msg,'') || E'\x01' || coalesce(exc,'') || E'\x01' || coalesce(context,''))
$$;

create or replace function public.hookip_rollup_daily()
returns integer
language plpgsql
security invoker
set search_path = public
as $$
declare touched integer := 0;
begin
  with agg as (
    select coalesce(client_ts at time zone 'UTC', created_at at time zone 'UTC')::date as day,
           count(*) as rows_seen,
           count(distinct install_id) as installs,
           count(*) filter (where level = 'ERROR') as errors,
           count(*) filter (where level = 'WARN')  as warns,
           string_agg(distinct app_version, ',') as versions
      from public.hookip_diagnostics
     group by 1
  )
  insert into public.hookip_diag_daily
        (day, rows_seen, installs, errors, warns, versions, client_clock)
  select day, rows_seen, installs, errors, warns, versions, true from agg
  on conflict (day) do update
    -- greatest(): the hourly purge may already have removed the oldest rows
    -- of that day, and a later rollup must not SHRINK what we recorded.
    set rows_seen = greatest(public.hookip_diag_daily.rows_seen, excluded.rows_seen),
        installs  = greatest(public.hookip_diag_daily.installs,  excluded.installs),
        errors    = greatest(public.hookip_diag_daily.errors,    excluded.errors),
        warns     = greatest(public.hookip_diag_daily.warns,     excluded.warns),
        versions  = coalesce(excluded.versions, public.hookip_diag_daily.versions);

  with rep as (
    select coalesce(client_ts at time zone 'UTC', created_at at time zone 'UTC')::date as day,
           public.hookip_repeats_key(msg, exc, context) as repeat_key,
           level,
           coalesce(sum(repeats), count(*))::int as hits,
           count(distinct install_id)::int as installs,
           min(coalesce(client_ts, created_at)) as first_seen,
           max(coalesce(client_ts, created_at)) as last_seen,
           (array_agg(msg order by coalesce(client_ts, created_at) desc))[1:3] as samples
      from public.hookip_diagnostics
     group by 1, 2, 3
  )
  insert into public.hookip_diag_repeats
        (day, repeat_key, level, hits, installs, first_seen, last_seen, samples)
  select day, repeat_key, level, hits, installs, first_seen, last_seen, samples from rep
  on conflict (day, repeat_key) do update
    set hits     = greatest(coalesce(public.hookip_diag_repeats.hits, 0),     excluded.hits),
        installs = greatest(coalesce(public.hookip_diag_repeats.installs, 0), excluded.installs),
        last_seen = greatest(public.hookip_diag_repeats.last_seen, excluded.last_seen);

  get diagnostics touched = row_count;
  return touched;
end;
$$;

revoke all on function public.hookip_rollup_daily() from anon, authenticated;
revoke all on function public.hookip_repeats_key(text, text, text) from anon, authenticated;


-- ===========================================================================
-- 4. GRANTS - the publishable key may INSERT and nothing else
-- ===========================================================================
-- Postgres checks table privileges BEFORE row-level security. Without this the
-- publishable key gets 42501 "permission denied" on INSERT and no diagnostic
-- can ever be recorded.
grant insert on public.hookip_diagnostics to anon;
-- and the sequence behind the bigserial id: INSERT alone is not enough, it
-- fails with "permission denied for sequence ..._id_seq".
grant usage, select on sequence public.hookip_diagnostics_id_seq to anon;

-- ...and NOTHING else. Revoke anything a previous attempt may have added.
--
-- TRUNCATE IS THE DANGEROUS ONE: it is NOT filtered by row-level security, so
-- an anon role holding it can empty the whole table with one statement.
-- Measured on the live project: anon held select, update, delete, truncate,
-- references and trigger until they were revoked here.
revoke select, update, delete, truncate, references, trigger
  on public.hookip_diagnostics from anon;
-- THE `authenticated` ROLE NEEDS THE INSERT TOO, OR INGESTION IS DEAD.
-- A request carrying a publishable (`sb_publishable_...`) key AND a bearer
-- token is evaluated by PostgREST as role `authenticated`; `anon` is only
-- used when no token is sent. This line used to revoke ALL from
-- `authenticated`, so every report the shipped app sent was refused before
-- row-level security was even consulted. Measured on the live project
-- before the fix: an INSERT with the exact headers the app builds
-- (apikey + "Authorization: Bearer <same key>") returned
--   HTTP 401 / 42501 "permission denied for table hookip_diagnostics"
-- for EVERY row - the one channel that reports every other bug was dead.
-- It also forbade INSERT writes, yet refused them at the privilege level,
-- which is why re-running the repair never helped.
-- The row-level policy below stays the actual gate on WHAT may be written.
revoke select, update, delete, truncate, references, trigger
  on public.hookip_diagnostics from authenticated;
grant insert on public.hookip_diagnostics to authenticated;
grant usage, select on sequence public.hookip_diagnostics_id_seq
  to authenticated;
revoke truncate, references, trigger
  on public.hookip_diagnostics from service_role;

-- THE SCHEMA AUDIT IS OWNER-ONLY. It was left with row-level security
-- DISABLED, and a table with RLS off is readable by the `anon` role that
-- every published key carries - it named the session user and the command of
-- every schema change. RLS on + no policy + no grant = invisible to anon,
-- while the SQL editor (the owner) still reads it.
alter table public.hookip_schema_audit enable row level security;
revoke all on public.hookip_schema_audit from anon, authenticated;
revoke all on sequence public.hookip_schema_audit_id_seq from anon, authenticated;

alter table public.hookip_diag_daily enable row level security;
revoke all on public.hookip_diag_daily from anon, authenticated;

alter table public.hookip_diag_repeats enable row level security;
revoke all on public.hookip_diag_repeats from anon, authenticated;

alter table public.hookip_diagnostics enable row level security;

drop policy if exists "append only" on public.hookip_diagnostics;
create policy "append only" on public.hookip_diagnostics
  for insert to anon with check (true);

-- No select policy exists: with the published key, nobody can read this
-- table. You read it as the owner (SQL editor or service_role).

create index if not exists hookip_diagnostics_created_idx
  on public.hookip_diagnostics (created_at desc);

create index if not exists hookip_diagnostics_expiry_idx
  on public.hookip_diagnostics (expires_at);

-- NO EXECUTE FOR THE PUBLIC KEY. The helper functions above are
-- housekeeping, not an API: hookip_purge_expired(int) DELETES every
-- detail row, and it was executable by `anon` - the published key -
-- because PostgreSQL grants EXECUTE on a new function to PUBLIC.
-- Measured before the fix: has_function_privilege('anon',
-- 'hookip_purge_expired(int)', 'execute') was true, so anyone holding
-- the shipped key could have wiped the table. Only the owner (the SQL
-- editor and the cron job) may run them; `postgres` is a member of
-- anon, so its own access does not depend on these grants.
revoke execute on function public.hookip_purge_expired(int) from public, anon, authenticated;
revoke execute on function public.hookip_rollup_daily() from public, anon, authenticated;
revoke execute on function public.hookip_audit_ddl() from public, anon, authenticated;
revoke execute on function public.hookip_repeats_key(text, text, text) from public, anon, authenticated;


-- ===========================================================================
-- 5. THE SCHEDULE - today's rollup, then purge, every hour
-- ===========================================================================
-- pg_cron is a normal Supabase extension: enable it once in
-- Dashboard -> Database -> Extensions -> pg_cron.
--
-- '17 * * * *' = once an hour at minute 17. Hourly, not daily, on purpose:
-- a daily-only purge would let one day of rows accumulate before each
-- deletion, which is exactly the peak the free plan feels. Hourly keeps the
-- table near one day of traffic and lets Postgres reuse the space.
--
-- Rollup runs FIRST so the day's summary is computed from rows that still
-- exist, then the purge removes yesterday's detail.
do $$
begin
  if not exists (select 1 from pg_extension where extname = 'pg_cron') then
    -- Not fatal: the functions above still work when called by hand.
    raise notice 'pg_cron is not enabled - enable it in Database -> Extensions, then re-run section 5.';
    return;
  end if;

  perform cron.unschedule(jobid)
     from cron.job where jobname in ('hookip-rollup+purge', 'hookip-purge');

  perform cron.schedule('hookip-rollup+purge', '17 * * * *', $cron$
    select public.hookip_rollup_daily();
    select public.hookip_purge_expired(24);
  $cron$);
end
$$;


-- ===========================================================================
-- 6. VERIFY - do not assume. Every row must read "ok".
-- ===========================================================================
-- POSTGRES RENDERS AN INTERVAL DEFAULT AS A CAST, not as the text
-- `interval '24 hours'`: the live project stores
-- `(now() + '24:00:00'::interval)`, so a check that only looked for
-- '24 hours' reported a correct schema as UNEXPECTED. Match the
-- rendered hours, both spellings.
select
  'column default' as what,
  c.column_name    as name,
  case when c.column_default is null then 'BROKEN - run section 1 again'
       when c.column_name = 'created_at'
            and c.column_default like '%now()%' then 'ok'
       when c.column_name = 'expires_at'
            and c.column_default like '%24%' then 'ok'
       else 'unexpected: ' || c.column_default end as status
from information_schema.columns c
where c.table_schema = 'public'
  and c.table_name = 'hookip_diagnostics'
  and c.column_name in ('created_at', 'expires_at');

select
  'row level security' as what,
  c.relname           as name,
  case when c.relrowsecurity then 'ok' else 'BROKEN - anon can read it' end as status
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public'
  and c.relname in ('hookip_diagnostics', 'hookip_schema_audit', 'hookip_diag_daily');

select
  'anon privileges' as what,
  p.table_name      as name,
  case when exists (
         select 1 from information_schema.role_table_grants g
          where g.table_schema = 'public' and g.table_name = p.table_name
            and g.grantee = 'anon'
            and g.privilege_type in ('SELECT', 'UPDATE', 'DELETE', 'TRUNCATE')
       ) then 'BROKEN - anon holds more than INSERT' else 'ok' end as status
from pg_tables p
where p.schemaname = 'public'
  and p.tablename like 'hookip%';

-- THE STORAGE HEADROOM. The free plan counts database size, and the
-- whole promise of a 24-hour detailed window is that old rows leave on
-- schedule - so "is there room" is a check, not a diagram to watch.
-- Rows are inspected here ONLY as counts and sizes: never the text.
select
  'function privileges' as what,
  p.proname as name,
  case when has_function_privilege('anon', p.oid, 'execute')
       then 'BROKEN - the published key can run it; run section 1'
       else 'ok' end as status
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public' and p.proname like 'hookip%'
union all
select
  'storage headroom' as what,
  pg_size_pretty(pg_database_size(current_database())) as name,
  case when pg_database_size(current_database())
            > 400 * 1024 * 1024 then
       'BROKEN - over 400 MB, the free plan pauses writes next'
       else
       'ok (free plan: 500 MB)' end as status
union all
select 'detail rows held' as what,
       count(*)::text || ' row(s)' as name,
       case when count(*) > 200000 then
            'BROKEN - the purge is not deleting; press Run on job hookip-rollup+purge'
            else
            'ok (24 h window)' end as status
  from public.hookip_diagnostics
union all
select 'rows past retention' as what,
       count(*)::text as name,
       case when count(*) > 0 then
            'BROKEN - expired rows survive; the purge has not run'
            else 'ok' end as status
  from public.hookip_diagnostics
  where created_at < now() - interval '26 hours';

-- THE SCHEDULE MUST BE ALIVE. A job that exists but has not succeeded
-- for hours is the same as no job: rows pile up and nothing says so.
select
  'the schedule' as what,
  coalesce(jobname, '(none)') as name,
  coalesce(schedule, 'BROKEN - enable pg_cron, then re-run section 5') as status,
  coalesce(active::text, '') as extra
from cron.job where jobname = 'hookip-rollup+purge'
union all
select
  'last successful run' as what,
  'hookip-rollup+purge' as name,
  case
    when not exists (select 1 from cron.job where jobname = 'hookip-rollup+purge')
      then 'not scheduled - run section 5'
    when (select max(start_time) from cron.job_run_details d
           join cron.job j on j.jobid = d.jobid
          where j.jobname = 'hookip-rollup+purge' and d.status = 'succeeded')
         is null
      then 'BROKEN - never succeeded'
    when (select max(start_time) from cron.job_run_details d
           join cron.job j on j.jobid = d.jobid
          where j.jobname = 'hookip-rollup+purge' and d.status = 'succeeded')
         < now() - interval '3 hours'
      then 'BROKEN - stale, older than 3 hours'
    else 'ok (within the last 3 hours)' end as status,
  coalesce((select max(start_time)::text from cron.job_run_details d
             join cron.job j on j.jobid = d.jobid
            where j.jobname = 'hookip-rollup+purge' and d.status = 'succeeded'),
           '') as extra
union all
select 'pg_cron installed' as what, 'pg_cron' as name,
       case when exists (select 1 from pg_extension where extname = 'pg_cron')
            then 'ok' else 'MISSING - Database -> Extensions' end as status,
       '' as extra;
