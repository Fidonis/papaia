-- ═══════════════════════════════════════════════════════════════════════════
-- papAIa — the request log of agentgateway holds metadata only
-- by Fidonis GmbH · https://fidonis.de
-- ═══════════════════════════════════════════════════════════════════════════
-- agentgateway writes one row per model request into public.request_logs. The message of
-- an error quotes values of the request and of the model's answer, and the column is filled
-- whatever the access log settings say (v1.8.1). The trigger below rewrites every row
-- before it is stored:
--   error            the reason code of the gateway ('InvalidRequest', ...), or 'error'
--   user_agent_name  nothing: the header is the client's
--   attributes_json  the keys listed here and the token counts, nothing else, and of
--                    http.method only a method of HTTP
-- A person stands in it as `agentgateway_user`, a pseudonym (model-guard).
--
-- The role papaia-replay signs in with (setup.sql makes it) gets its rights with them.
--
-- Applied when the database is made (docker-entrypoint-initdb.d) and by every run of
-- setup.sql. The event trigger attaches the trigger as soon as agentgateway creates the
-- table, so no row is stored without it, and again when the table is altered or a trigger
-- is dropped: agentgateway owns its table and could switch the trigger off.

CREATE OR REPLACE FUNCTION public.papaia_scrub() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $scrub$
DECLARE
  kept constant text[] := ARRAY[
    'gateway', 'listener', 'route', 'endpoint', 'protocol', 'duration', 'reason',
    'src.addr', 'http.method', 'http.status', 'http.version',
    'agw.api_key.name', 'agw.ai.original_model', 'agw.ai.time_to_first_token',
    'agentgateway.user', 'agentgateway.group',
    'gen_ai.operation.name', 'gen_ai.provider.name', 'gen_ai.request.model',
    'gen_ai.response.model'];
BEGIN
  NEW.user_agent_name := NULL;
  IF NEW.error IS NOT NULL THEN
    -- The reason is one of the gateway's own codes; anything else is not kept.
    NEW.error := CASE WHEN NEW.attributes_json->>'reason' ~ '^[A-Za-z]{1,64}$'
                      THEN NEW.attributes_json->>'reason' ELSE 'error' END;
  END IF;
  NEW.attributes_json := coalesce(
    (SELECT jsonb_object_agg(e.key, e.value)
       FROM jsonb_each(CASE WHEN jsonb_typeof(NEW.attributes_json) = 'object'
                            THEN NEW.attributes_json ELSE '{}'::jsonb END) AS e
      WHERE e.key = ANY (kept) OR e.key LIKE 'gen\_ai.usage.%'),
    '{}'::jsonb);
  -- The method is whatever the client wrote: only a method of HTTP stays.
  IF NEW.attributes_json->>'http.method' NOT IN
     ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'CONNECT', 'TRACE') THEN
    NEW.attributes_json := NEW.attributes_json - 'http.method';
  END IF;
  RETURN NEW;
END
$scrub$;

CREATE OR REPLACE FUNCTION public.papaia_attach_scrub() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog AS $attach$
BEGIN
  IF to_regclass('public.request_logs') IS NOT NULL THEN
    CREATE OR REPLACE TRIGGER papaia_scrub BEFORE INSERT OR UPDATE ON public.request_logs
      FOR EACH ROW EXECUTE FUNCTION public.papaia_scrub();
    -- Only when it is off: the statement is itself one that runs this function.
    IF EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'papaia_scrub' AND tgenabled <> 'O'
                AND tgrelid = 'public.request_logs'::regclass) THEN
      ALTER TABLE public.request_logs ENABLE TRIGGER papaia_scrub;
    END IF;
    -- Here as well as in maintain.sql, so that papaia-replay may delete as soon as the
    -- table is there.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'papaia_replay') THEN
      GRANT SELECT, DELETE ON public.request_logs TO papaia_replay;
    END IF;
  END IF;
END
$attach$;

CREATE OR REPLACE FUNCTION public.papaia_on_table() RETURNS event_trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $on_table$
BEGIN
  -- A dropped trigger is not listed among the commands.
  IF tg_tag = 'DROP TRIGGER' OR EXISTS (SELECT 1 FROM pg_event_trigger_ddl_commands()
              WHERE object_identity = 'public.request_logs') THEN
    PERFORM public.papaia_attach_scrub();
  END IF;
END
$on_table$;

DROP EVENT TRIGGER IF EXISTS papaia_scrub_attach;
CREATE EVENT TRIGGER papaia_scrub_attach ON ddl_command_end
  WHEN TAG IN ('CREATE TABLE', 'CREATE TABLE AS', 'SELECT INTO', 'ALTER TABLE', 'DROP TRIGGER')
  EXECUTE FUNCTION public.papaia_on_table();

SELECT public.papaia_attach_scrub();
