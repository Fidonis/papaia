-- ═══════════════════════════════════════════════════════════════════════════
-- papAIa — upkeep of agentgateway's database (maintain.sh runs it)
-- by Fidonis GmbH · https://fidonis.de
-- ═══════════════════════════════════════════════════════════════════════════
-- Idempotent. `days` comes from the command line. Answers `t` when the request log exists,
-- `f` while agentgateway has not made it yet.
\set ON_ERROR_STOP on
\o /dev/null
\i /opt/papaia-db/scrub.sql

-- The role papaia-replay signs in with: read and delete rows of the request log, nothing
-- else. Its password is read from the file, never passed on a command line.
\set replay_password `cat /run/secrets/agentgateway_replay_password`
SELECT 'CREATE ROLE papaia_replay'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'papaia_replay') \gexec
ALTER ROLE papaia_replay LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
  PASSWORD :'replay_password';

SELECT to_regclass('public.request_logs') IS NOT NULL AS ready \gset
\if :ready
  GRANT SELECT, DELETE ON public.request_logs TO papaia_replay;
  -- A row from before the trigger was there (the trigger rewrites it).
  UPDATE public.request_logs SET user_agent_name = NULL WHERE user_agent_name IS NOT NULL;
  -- The retention: rows go with their payload rows (ON DELETE CASCADE).
  DELETE FROM public.request_logs WHERE completed_at < now() - make_interval(days => :days);
\endif
\o
\echo :ready
