-- ═══════════════════════════════════════════════════════════════════════════
-- papAIa — roles and ownership of agentgateway's database
-- by Fidonis GmbH · https://fidonis.de
-- ═══════════════════════════════════════════════════════════════════════════
-- Run by maintain.sh as the superuser, before every run of maintain.sql. Idempotent.
--
--   agentgateway          the superuser of the image: this file alone
--   agentgateway_server   the gateway: owns its tables, no other right. maintain.sql and
--                         papaia-ctl read and delete rows as this role too: a trigger or a
--                         view of the owner then runs with the owner's rights, never with
--                         the superuser's
--   papaia_replay         papaia-replay: reads and deletes rows of the request log
--
-- The passwords are read from their files, never passed on a command line. This file runs
-- no statement that reads or writes a row of a table of the gateway.
\set ON_ERROR_STOP on
\o /dev/null
SET search_path = pg_catalog;
\i /opt/papaia-db/scrub.sql

\set server_password `cat /run/secrets/agentgateway_server_password`
SELECT 'CREATE ROLE agentgateway_server'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentgateway_server') \gexec
ALTER ROLE agentgateway_server LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
  NOREPLICATION NOBYPASSRLS PASSWORD :'server_password';
-- agentgateway makes its tables itself, at every start when a release brings new ones.
GRANT USAGE, CREATE ON SCHEMA public TO agentgateway_server;
-- What it made while it signed in as the superuser becomes its own. A sequence of a column
-- follows its table.
SELECT format('ALTER TABLE public.%I OWNER TO agentgateway_server', c.relname)
  FROM pg_class AS c
 WHERE c.relnamespace = 'public'::regnamespace
   AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
   AND pg_get_userbyid(c.relowner) <> 'agentgateway_server'
   AND NOT EXISTS (SELECT 1 FROM pg_depend AS d
                    WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                      AND c.relkind = 'S' AND d.deptype IN ('a', 'i')) \gexec

SELECT 'CREATE ROLE papaia_replay'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'papaia_replay') \gexec
\set replay_password `cat /run/secrets/agentgateway_replay_password`
ALTER ROLE papaia_replay LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT
  PASSWORD :'replay_password';
-- The owner of the trigger's table may have switched it off or removed it: again in place.
SELECT public.papaia_attach_scrub();
