-- papaia-memory store (docs/adr/0050). The schema step runs it once, in one transaction,
-- as the database owner, when the schema memory does not exist yet.
--
-- Three service roles, none of which owns anything:
--   memory_person     the entries and settings of ONE person per transaction. Row level
--                     security compares every row with the setting memory.sub, which the
--                     service sets from a verified token (SET LOCAL). Without it, no row.
--   memory_company    the company entries; no right on any table of a person.
--   memory_lifecycle  export and erasure of one named person, through two functions only.
-- No role reads the entries of several persons. The database owner is outside this
-- protection: whoever administers the host can read the volume.

REVOKE ALL ON DATABASE memory FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE ROLE memory_person LOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE memory_company LOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE memory_lifecycle LOGIN NOINHERIT NOBYPASSRLS;
GRANT CONNECT ON DATABASE memory TO memory_person, memory_company, memory_lifecycle;

CREATE SCHEMA memory;
GRANT USAGE ON SCHEMA memory TO memory_person, memory_company, memory_lifecycle;

-- The person of the transaction; NULL when none is set, which matches no row.
CREATE FUNCTION memory.current_sub() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT nullif(current_setting('memory.sub', true), '')
$$;

CREATE FUNCTION memory.valid_text(p_text text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    -- One line of visible text. Refused are control characters, line separators and the
    -- characters a page does not show but a model reads: zero-width marks, direction
    -- overrides and Unicode tags. What a person sees is what the model gets.
    SELECT char_length(p_text) BETWEEN 1 AND 500
       AND btrim(p_text) = p_text
       AND p_text !~ ('[\u0001-\u001f\u007f-\u009f' ||
                      '\u00ad\u200b\u200e\u200f\u2028-\u202e' ||
                      '\u2060-\u206f\ufeff\U000e0000-\U000e007f]')
$$;

-- ── Person ─────────────────────────────────────────────────────────────────

CREATE TABLE memory.entry (
    id          uuid           NOT NULL DEFAULT gen_random_uuid(),
    sub         text           NOT NULL CHECK (char_length(sub) BETWEEN 1 AND 255),
    -- NULL: shared by all modules; else the one module that receives the entry.
    module      text           CHECK (module ~ '^[a-z][a-z0-9-]{0,39}$'),
    kind        text           NOT NULL CHECK (kind IN ('rule', 'fact')),
    text        text           NOT NULL CHECK (memory.valid_text(text)),
    origin      text           NOT NULL CHECK (origin IN ('manual', 'said', 'learned')),
    source_ref  text           CHECK (char_length(source_ref) BETWEEN 1 AND 128),
    state       text           NOT NULL DEFAULT 'active'
                               CHECK (state IN ('active', 'proposed', 'replaced')),
    -- The entry a proposal would replace, and the entry that replaced this one.
    replaces    uuid,
    replaced_by uuid,
    -- Whether the person confirmed a learned entry.
    confirmed   boolean        NOT NULL DEFAULT false,
    valid_until timestamptz(3),
    created_at  timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    changed_at  timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    version     integer        NOT NULL DEFAULT 1,
    PRIMARY KEY (id),
    UNIQUE (sub, id),
    -- With the person in the key, no reference reaches the entry of somebody else and
    -- none tells whether it exists.
    FOREIGN KEY (sub, replaces) REFERENCES memory.entry (sub, id)
        ON DELETE SET NULL (replaces),
    FOREIGN KEY (sub, replaced_by) REFERENCES memory.entry (sub, id)
        ON DELETE SET NULL (replaced_by),
    CHECK (state = 'replaced' OR replaced_by IS NULL),
    CHECK (state = 'proposed' OR replaces IS NULL),
    CHECK (state <> 'proposed' OR (origin = 'learned' AND NOT confirmed)),
    -- A learned entry that nobody confirmed never counts without an end.
    CHECK (origin <> 'learned' OR state <> 'active' OR confirmed OR valid_until IS NOT NULL)
);
CREATE INDEX entry_person ON memory.entry (sub, state);

CREATE TABLE memory.person_setting (
    sub              text           PRIMARY KEY CHECK (char_length(sub) BETWEEN 1 AND 255),
    enabled          boolean        NOT NULL DEFAULT true,
    learning         text           NOT NULL DEFAULT 'ask'
                                    CHECK (learning IN ('off', 'ask', 'silent')),
    modules_off      text[]         NOT NULL DEFAULT '{}'
                                    CHECK (cardinality(modules_off) <= 64),
    -- Whether chats of this person may count towards patterns for company proposals.
    company_patterns boolean        NOT NULL DEFAULT true,
    changed_at       timestamptz(3) NOT NULL DEFAULT clock_timestamp()
);

-- Limits per person, checked in the database so that parallel writes cannot pass them:
-- 100 active entries with 6000 characters together, 50 open proposals.
CREATE FUNCTION memory.entry_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_count bigint;
    v_chars bigint;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        NEW.version := OLD.version + 1;
        NEW.changed_at := clock_timestamp();
    ELSE
        NEW.version := 1;
        NEW.created_at := clock_timestamp();
        NEW.changed_at := NEW.created_at;
    END IF;
    IF NEW.state = 'replaced' THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.entry:' || NEW.sub, 0));
    SELECT count(*), coalesce(sum(char_length(e.text)), 0) INTO v_count, v_chars
      FROM memory.entry e
     WHERE e.sub = NEW.sub AND e.state = NEW.state AND e.id <> NEW.id;
    IF NEW.state = 'active' AND (v_count >= 100 OR v_chars + char_length(NEW.text) > 6000) THEN
        RAISE EXCEPTION 'memory is full' USING ERRCODE = 'PM001';
    END IF;
    IF NEW.state = 'proposed' AND v_count >= 50 THEN
        RAISE EXCEPTION 'too many open proposals' USING ERRCODE = 'PM002';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER entry_guard BEFORE INSERT OR UPDATE ON memory.entry
    FOR EACH ROW EXECUTE FUNCTION memory.entry_guard();

-- A repeated request (Idempotency-Key) gets the answer of the first one. The answer is
-- built again from the entry, so that no text outlives its deletion here.
CREATE TABLE memory.request (
    sub          text           NOT NULL,
    key          uuid           NOT NULL,
    route        text           NOT NULL CHECK (char_length(route) <= 200),
    body_hash    bytea          NOT NULL CHECK (octet_length(body_hash) = 32),
    operation_id uuid           NOT NULL,
    entry_id     uuid,
    deleted      integer,
    created_at   timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (sub, key)
);

-- papaia.audit/1 rows, written in the transaction of the change they describe and taken
-- by the delivery. They name the operation and the entry's id, never its text.
CREATE TABLE memory.audit_outbox (
    id  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    row jsonb  NOT NULL CHECK (row ->> 'format' = 'papaia.audit/1')
);

ALTER TABLE memory.entry ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.entry FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.person_setting ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.person_setting FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.request ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.request FORCE ROW LEVEL SECURITY;
CREATE POLICY own_entries ON memory.entry TO memory_person
    USING (sub = memory.current_sub()) WITH CHECK (sub = memory.current_sub());
CREATE POLICY own_setting ON memory.person_setting TO memory_person
    USING (sub = memory.current_sub()) WITH CHECK (sub = memory.current_sub());
CREATE POLICY own_requests ON memory.request TO memory_person
    USING (sub = memory.current_sub()) WITH CHECK (sub = memory.current_sub());

-- id, version and the times are the database's; person, origin and source never change.
GRANT SELECT, DELETE ON memory.entry TO memory_person;
GRANT INSERT (sub, module, kind, text, origin, source_ref, state, replaces, valid_until)
    ON memory.entry TO memory_person;
GRANT UPDATE (module, kind, text, state, replaces, replaced_by, confirmed, valid_until)
    ON memory.entry TO memory_person;
GRANT SELECT, INSERT, DELETE ON memory.person_setting TO memory_person;
GRANT UPDATE (enabled, learning, modules_off, company_patterns, changed_at)
    ON memory.person_setting TO memory_person;
GRANT SELECT, INSERT, DELETE ON memory.request TO memory_person;
GRANT UPDATE (entry_id, deleted) ON memory.request TO memory_person;
-- An audit row is written and never read back by the role that writes it.
GRANT INSERT (row) ON memory.audit_outbox TO memory_person;

-- ── Company ────────────────────────────────────────────────────────────────
-- Append-only versions: a change or a withdrawal is a new version with its author.

CREATE TABLE memory.company_version (
    entry_id    uuid           NOT NULL,
    version     integer        NOT NULL CHECK (version >= 1),
    kind        text           NOT NULL CHECK (kind IN ('rule', 'fact')),
    text        text           NOT NULL CHECK (memory.valid_text(text)),
    binding     boolean        NOT NULL DEFAULT false,
    data_class  text           NOT NULL DEFAULT 'internal'
                               CHECK (data_class IN ('public', 'internal', 'confidential')),
    withdrawn   boolean        NOT NULL DEFAULT false,
    author      text           NOT NULL CHECK (char_length(author) BETWEEN 1 AND 255),
    approved_by text           CHECK (char_length(approved_by) BETWEEN 1 AND 255),
    created_at  timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (entry_id, version),
    CHECK (kind = 'rule' OR NOT binding)
);

CREATE VIEW memory.company_entry AS
    SELECT DISTINCT ON (entry_id) entry_id, version, kind, text, binding, data_class,
           withdrawn, created_at
      FROM memory.company_version ORDER BY entry_id, version DESC;

CREATE FUNCTION memory.company_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_last  integer;
    v_count bigint;
    v_chars bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.company', 0));
    SELECT max(c.version) INTO v_last FROM memory.company_version c
     WHERE c.entry_id = NEW.entry_id;
    IF NEW.version <> coalesce(v_last, 0) + 1 THEN
        RAISE EXCEPTION 'the entry has changed' USING ERRCODE = 'PM003';
    END IF;
    IF NOT NEW.withdrawn THEN
        SELECT count(*), coalesce(sum(char_length(c.text)), 0) INTO v_count, v_chars
          FROM memory.company_entry c
         WHERE NOT c.withdrawn AND c.entry_id <> NEW.entry_id;
        IF v_count >= 100 OR v_chars + char_length(NEW.text) > 6000 THEN
            RAISE EXCEPTION 'memory is full' USING ERRCODE = 'PM001';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER company_guard BEFORE INSERT ON memory.company_version
    FOR EACH ROW EXECUTE FUNCTION memory.company_guard();

GRANT SELECT, INSERT ON memory.company_version TO memory_company;
GRANT SELECT ON memory.company_entry TO memory_company, memory_person;

-- ── Export and erasure of one person ───────────────────────────────────────

CREATE FUNCTION memory.person_export(p_sub text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object(
        'entries', coalesce((SELECT jsonb_agg(to_jsonb(e) - 'sub' ORDER BY e.created_at, e.id)
                               FROM memory.entry e WHERE e.sub = p_sub), '[]'::jsonb),
        'settings', (SELECT to_jsonb(s) - 'sub' FROM memory.person_setting s
                      WHERE s.sub = p_sub))
$$;

CREATE FUNCTION memory.person_erase(p_sub text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_count bigint;
BEGIN
    DELETE FROM memory.entry e WHERE e.sub = p_sub;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    DELETE FROM memory.person_setting s WHERE s.sub = p_sub;
    DELETE FROM memory.request r WHERE r.sub = p_sub;
    RETURN v_count;
END
$$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA memory FROM PUBLIC;
GRANT EXECUTE ON FUNCTION memory.current_sub(), memory.valid_text(text), memory.entry_guard()
    TO memory_person;
GRANT EXECUTE ON FUNCTION memory.valid_text(text), memory.company_guard() TO memory_company;
GRANT EXECUTE ON FUNCTION memory.person_export(text), memory.person_erase(text)
    TO memory_lifecycle;
