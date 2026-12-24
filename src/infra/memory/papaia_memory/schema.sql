-- papaia-memory store (docs/adr/0052). The schema step runs it once, in one transaction,
-- as the database owner, when the schema memory does not exist yet.
--
-- Four service roles, none of which owns anything:
--   memory_person     the entries and settings of ONE person per transaction. Row level
--                     security compares every row with the setting memory.sub, which the
--                     service sets from a verified token (SET LOCAL). Without it, no row.
--   memory_editor     the entries of the company and of the teams the transaction names
--                     (memory.scopes); no right on the memory of any person.
--   memory_lifecycle  export and erasure of one named person, through two functions only.
--   memory_audit      takes the audit rows to papaia-audit and the noted erasures to the
--                     erasure journal; neither holds a text or, in the journal, a person.
-- memory_module cannot sign in: memory_person takes it for a transaction without a person,
-- which then sees the entries of the company and no other row.
-- No role reads the entries of several persons. The database owner is outside this
-- protection: whoever administers the host can read the volume.

REVOKE ALL ON DATABASE memory FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE ROLE memory_person LOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE memory_editor LOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE memory_lifecycle LOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE memory_audit LOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE memory_module NOLOGIN NOINHERIT NOBYPASSRLS;
GRANT memory_module TO memory_person WITH INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE memory
    TO memory_person, memory_editor, memory_lifecycle, memory_audit;

CREATE SCHEMA memory;
GRANT USAGE ON SCHEMA memory
    TO memory_module, memory_person, memory_editor, memory_lifecycle, memory_audit;

-- The person of the transaction; NULL when none is set, which matches no row.
CREATE FUNCTION memory.current_sub() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT nullif(current_setting('memory.sub', true), '')
$$;

-- A list setting of the transaction: the teams of the person, the scopes she may edit.
CREATE FUNCTION memory.current_list(p_name text) RETURNS text[]
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(string_to_array(nullif(current_setting(p_name, true), ''), ','), '{}')
$$;

CREATE FUNCTION memory.valid_text(p_text text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    -- One line of visible text. Refused are control characters, line separators and the
    -- characters a page does not show but a model reads: zero-width marks, direction
    -- overrides and Unicode tags. What a person sees is what the model gets.
    SELECT char_length(p_text) BETWEEN 1 AND 500
       AND btrim(p_text) = p_text
       AND p_text !~ ('[\u0001-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160' ||
                      '\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e' ||
                      '\u2060-\u206f\u2800\u3164\ue000-\uf8ff\ufe00-\ufe0f\ufeff' ||
                      '\uffa0\ufff0-\ufffb\U0001d173-\U0001d17a' ||
                      '\U000e0000-\U000e0fff\U000f0000-\U0010ffff]')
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
    -- A proposal to drop the entry it names; saving it leaves nothing behind.
    ends        boolean        NOT NULL DEFAULT false,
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
    CHECK (state = 'proposed' OR NOT ends),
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

-- When a person erased her memory last, for a day: what still waits to be learned from an
-- earlier message is dropped then. Her id is not kept, only its digest.
CREATE TABLE memory.erasure (
    person bytea          PRIMARY KEY CHECK (octet_length(person) = 32),
    at     timestamptz(3) NOT NULL
);

CREATE FUNCTION memory.erasing(p_sub text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.person:' || p_sub, 0));
    INSERT INTO memory.erasure (person, at)
        VALUES (sha256(convert_to(p_sub, 'UTF8')), clock_timestamp())
        ON CONFLICT (person) DO UPDATE SET at = excluded.at;
END
$$;
CREATE FUNCTION memory.note_erasure() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT memory.erasing(memory.current_sub())
$$;
-- Whether the person of the transaction erased her memory since then. An erasure waits
-- until this transaction ends.
CREATE FUNCTION memory.erased_since(p_since timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.person:' || memory.current_sub(), 0));
    RETURN EXISTS (SELECT 1 FROM memory.erasure e
                    WHERE e.person = sha256(convert_to(memory.current_sub(), 'UTF8'))
                      AND e.at >= p_since);
END
$$;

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

-- What has run out, for every person and at any time, also when she never comes back.
CREATE FUNCTION memory.sweep() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM memory.entry WHERE valid_until < now();
    DELETE FROM memory.request WHERE created_at < now() - interval '24 hours';
    DELETE FROM memory.erasure WHERE at < now() - interval '24 hours';
$$;

-- Erasures on their way to the erasure journal at the backup target (journal.py): the
-- person as an HMAC of her id, the object by its id, no content.
CREATE TABLE memory.journal_outbox (
    id         uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
    ref        text           NOT NULL CHECK (ref ~ '^[0-9a-f]{64}$'),
    kind       text           NOT NULL CHECK (kind IN ('erase', 'erase_subject')),
    object_ref text           NOT NULL CHECK (char_length(object_ref) <= 64),
    reason     text           NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{0,63}$'),
    at         timestamptz(3) NOT NULL DEFAULT clock_timestamp()
);

-- papaia.audit/1 rows, written in the transaction of the change they describe and taken
-- by the delivery. They name the operation and the entry's id, never its text.
CREATE TABLE memory.audit_outbox (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Given once by the delivery and kept over every retry (delivery.py).
    source_seq bigint UNIQUE,
    row        jsonb  NOT NULL CHECK (row ->> 'format' = 'papaia.audit/1')
);
CREATE TABLE memory.audit_counter (
    one  boolean PRIMARY KEY DEFAULT true CHECK (one),
    last bigint  NOT NULL
);
INSERT INTO memory.audit_counter (last) VALUES (0);

-- Numbers the next rows without a number, in one step with the counter.
CREATE FUNCTION memory.audit_number(p_limit integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_last bigint;
    v_id   bigint;
BEGIN
    SELECT c.last INTO v_last FROM memory.audit_counter c FOR UPDATE;
    FOR v_id IN SELECT o.id FROM memory.audit_outbox o WHERE o.source_seq IS NULL
                 ORDER BY o.id LIMIT p_limit
    LOOP
        v_last := v_last + 1;
        UPDATE memory.audit_outbox SET source_seq = v_last WHERE id = v_id;
    END LOOP;
    UPDATE memory.audit_counter SET last = v_last;
END
$$;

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
CREATE POLICY own_requests ON memory.request TO memory_person, memory_editor
    USING (sub = memory.current_sub()) WITH CHECK (sub = memory.current_sub());

-- id, version and the times are the database's; person, origin and source never change.
GRANT SELECT, DELETE ON memory.entry TO memory_person;
GRANT INSERT (sub, module, kind, text, origin, source_ref, state, replaces, ends,
              valid_until)
    ON memory.entry TO memory_person;
GRANT UPDATE (module, kind, text, state, replaces, replaced_by, ends, confirmed,
              valid_until)
    ON memory.entry TO memory_person;
GRANT SELECT, INSERT, DELETE ON memory.person_setting TO memory_person;
GRANT UPDATE (enabled, learning, modules_off, changed_at)
    ON memory.person_setting TO memory_person;
GRANT SELECT, INSERT, DELETE ON memory.request TO memory_person, memory_editor;
GRANT UPDATE (entry_id, deleted) ON memory.request TO memory_person, memory_editor;
-- An audit row is written and never read back by the role that writes it.
GRANT INSERT (row) ON memory.audit_outbox TO memory_person;
GRANT SELECT, DELETE ON memory.audit_outbox TO memory_audit;
GRANT INSERT (ref, kind, object_ref, reason) ON memory.journal_outbox TO memory_person;
GRANT SELECT, DELETE ON memory.journal_outbox TO memory_audit;
GRANT INSERT (row) ON memory.audit_outbox TO memory_audit, memory_lifecycle;

-- ── Company and teams ──────────────────────────────────────────────────────
-- One table: `team` is the id of a group of the identity provider, NULL is the company.
-- Append-only versions: a change or a withdrawal is a new version with its author.

CREATE TABLE memory.shared_version (
    entry_id    uuid           NOT NULL DEFAULT gen_random_uuid(),
    version     integer        NOT NULL CHECK (version >= 1),
    team        text           CHECK (team ~ '^[A-Za-z0-9-]{1,64}$'),
    kind        text           NOT NULL CHECK (kind IN ('rule', 'fact')),
    text        text           NOT NULL CHECK (memory.valid_text(text)),
    binding     boolean        NOT NULL DEFAULT false,
    data_class  text           NOT NULL DEFAULT 'internal'
                               CHECK (data_class IN ('public', 'internal', 'confidential')),
    withdrawn   boolean        NOT NULL DEFAULT false,
    -- NULL once the person was erased; the entry stays, it says nothing about her.
    author      text           CHECK (char_length(author) BETWEEN 1 AND 255),
    approved_by text           CHECK (char_length(approved_by) BETWEEN 1 AND 255),
    created_at  timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (entry_id, version),
    CHECK (kind = 'rule' OR NOT binding),
    CHECK (approved_by <> author)
);
CREATE INDEX shared_version_team ON memory.shared_version (team);

-- With the rights of the caller, so that the policies below count.
CREATE VIEW memory.shared_entry WITH (security_invoker = true) AS
    SELECT DISTINCT ON (entry_id) entry_id, version, team, kind, text, binding, data_class,
           withdrawn, created_at
      FROM memory.shared_version ORDER BY entry_id, version DESC;

-- What waits for an editor: the idea of a member, or a change that needs a second person.
CREATE TABLE memory.suggestion (
    id           uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
    team         text           CHECK (team ~ '^[A-Za-z0-9-]{1,64}$'),
    source       text           NOT NULL CHECK (source IN ('member', 'change')),
    sub          text           NOT NULL CHECK (char_length(sub) BETWEEN 1 AND 255),
    kind         text           NOT NULL CHECK (kind IN ('rule', 'fact')),
    text         text           NOT NULL CHECK (memory.valid_text(text)),
    binding      boolean        NOT NULL DEFAULT false,
    data_class   text           NOT NULL DEFAULT 'internal'
                                CHECK (data_class IN ('public', 'internal', 'confidential')),
    -- The entry and version a change starts from; NULL: a new entry.
    entry_id     uuid,
    base_version integer,
    withdrawn    boolean        NOT NULL DEFAULT false,
    created_at   timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    CHECK ((entry_id IS NULL) = (base_version IS NULL)),
    CHECK (entry_id IS NOT NULL OR NOT withdrawn),
    CHECK (source = 'change' OR (entry_id IS NULL AND NOT binding)),
    CHECK (kind = 'rule' OR NOT binding)
);
CREATE INDEX suggestion_team ON memory.suggestion (team);
CREATE INDEX suggestion_sub ON memory.suggestion (sub);

-- Who may edit the entries of a team and of the groups below it, as long as she is a
-- member (the service checks the membership on every request).
CREATE TABLE memory.team_editor (
    team       text           NOT NULL CHECK (team ~ '^[A-Za-z0-9-]{1,64}$'),
    sub        text           NOT NULL CHECK (char_length(sub) BETWEEN 1 AND 255),
    created_at timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (team, sub)
);

CREATE FUNCTION memory.shared_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_last  memory.shared_version%ROWTYPE;
    v_count bigint;
    v_chars bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.shared:' || coalesce(NEW.team, '*'), 0));
    NEW.created_at := clock_timestamp();
    SELECT * INTO v_last FROM memory.shared_version s
     WHERE s.entry_id = NEW.entry_id ORDER BY s.version DESC LIMIT 1;
    IF NEW.version <> coalesce(v_last.version, 0) + 1 OR coalesce(v_last.withdrawn, false) THEN
        RAISE EXCEPTION 'the entry has changed' USING ERRCODE = 'PM003';
    END IF;
    IF v_last.version IS NOT NULL AND v_last.team IS DISTINCT FROM NEW.team THEN
        RAISE EXCEPTION 'an entry stays where it is' USING ERRCODE = 'PM003';
    END IF;
    IF NOT NEW.withdrawn THEN
        SELECT count(*), coalesce(sum(char_length(c.text)), 0) INTO v_count, v_chars
          FROM (SELECT DISTINCT ON (s.entry_id) s.entry_id, s.text, s.withdrawn
                  FROM memory.shared_version s WHERE s.team IS NOT DISTINCT FROM NEW.team
                 ORDER BY s.entry_id, s.version DESC) c
         WHERE NOT c.withdrawn AND c.entry_id <> NEW.entry_id;
        IF v_count >= 100 OR v_chars + char_length(NEW.text) >
           (CASE WHEN NEW.team IS NULL THEN 6000 ELSE 3000 END) THEN
            RAISE EXCEPTION 'memory is full' USING ERRCODE = 'PM001';
        END IF;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER shared_guard BEFORE INSERT ON memory.shared_version
    FOR EACH ROW EXECUTE FUNCTION memory.shared_guard();

CREATE FUNCTION memory.suggestion_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.suggestion', 0));
    NEW.created_at := clock_timestamp();
    -- Counted by source: ideas of many members never keep an editor from a change.
    IF (SELECT count(*) FROM memory.suggestion s
         WHERE s.sub = NEW.sub AND s.source = NEW.source) >= 20
       OR (SELECT count(*) FROM memory.suggestion s
            WHERE s.team IS NOT DISTINCT FROM NEW.team AND s.source = NEW.source) >= 200 THEN
        RAISE EXCEPTION 'too many open suggestions' USING ERRCODE = 'PM002';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER suggestion_guard BEFORE INSERT ON memory.suggestion
    FOR EACH ROW EXECUTE FUNCTION memory.suggestion_guard();

ALTER TABLE memory.shared_version ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.shared_version FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.suggestion ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.suggestion FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.team_editor ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.team_editor FORCE ROW LEVEL SECURITY;

-- A person reads the company and her teams, and hands in and takes back her own ideas.
CREATE POLICY my_teams ON memory.shared_version FOR SELECT TO memory_person
    USING (memory.current_sub() IS NOT NULL
           AND (team IS NULL OR team = ANY (memory.current_list('memory.teams'))));
CREATE POLICY company_only ON memory.shared_version FOR SELECT TO memory_module
    USING (team IS NULL);
CREATE POLICY my_suggestions ON memory.suggestion TO memory_person
    USING (sub = memory.current_sub())
    WITH CHECK (sub = memory.current_sub() AND source = 'member'
                AND (team IS NULL OR team = ANY (memory.current_list('memory.teams'))));
CREATE POLICY my_editing ON memory.team_editor FOR SELECT TO memory_person
    USING (sub = memory.current_sub());
-- An editor reaches the scopes the service found for her; '*' is the company. She signs
-- what she writes, as the author or as the second person, never as both.
CREATE POLICY my_scopes ON memory.shared_version FOR SELECT TO memory_editor
    USING (coalesce(team, '*') = ANY (memory.current_list('memory.scopes')));
CREATE POLICY sign ON memory.shared_version FOR INSERT TO memory_editor
    WITH CHECK (coalesce(team, '*') = ANY (memory.current_list('memory.scopes'))
                AND CASE WHEN approved_by IS NULL THEN author = memory.current_sub()
                         ELSE approved_by = memory.current_sub()
                              AND author <> memory.current_sub() END);
CREATE POLICY my_scopes ON memory.suggestion FOR SELECT TO memory_editor
    USING (coalesce(team, '*') = ANY (memory.current_list('memory.scopes')));
CREATE POLICY decide ON memory.suggestion FOR DELETE TO memory_editor
    USING (coalesce(team, '*') = ANY (memory.current_list('memory.scopes')));
CREATE POLICY change ON memory.suggestion FOR INSERT TO memory_editor
    WITH CHECK (coalesce(team, '*') = ANY (memory.current_list('memory.scopes'))
                AND source = 'change' AND sub = memory.current_sub());
-- Only the editor of the company names the editors of a team.
CREATE POLICY name_editors ON memory.team_editor TO memory_editor
    USING ('*' = ANY (memory.current_list('memory.scopes')))
    WITH CHECK ('*' = ANY (memory.current_list('memory.scopes')));

-- Without author and second person: who wrote an entry is not for every reader.
GRANT SELECT (entry_id, version, team, kind, text, binding, data_class, withdrawn, created_at)
    ON memory.shared_version TO memory_person, memory_module;
GRANT SELECT ON memory.shared_entry TO memory_person, memory_module, memory_editor;
GRANT SELECT, DELETE ON memory.suggestion TO memory_person, memory_editor;
GRANT INSERT (team, source, sub, kind, text) ON memory.suggestion TO memory_person;
GRANT INSERT (team, source, sub, kind, text, binding, data_class, entry_id, base_version,
              withdrawn) ON memory.suggestion TO memory_editor;
GRANT SELECT ON memory.team_editor TO memory_person;
GRANT SELECT, DELETE ON memory.team_editor TO memory_editor;
GRANT INSERT (team, sub) ON memory.team_editor TO memory_editor;
GRANT SELECT ON memory.shared_version TO memory_editor;
GRANT INSERT (entry_id, version, team, kind, text, binding, data_class, withdrawn, author,
              approved_by) ON memory.shared_version TO memory_editor;
GRANT INSERT (row) ON memory.audit_outbox TO memory_editor;

-- ── Export and erasure of one person ───────────────────────────────────────

CREATE FUNCTION memory.person_export(p_sub text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object(
        'entries', coalesce((SELECT jsonb_agg(to_jsonb(e) - 'sub' ORDER BY e.created_at, e.id)
                               FROM memory.entry e WHERE e.sub = p_sub), '[]'::jsonb),
        'suggestions', coalesce((SELECT jsonb_agg(to_jsonb(g) - 'sub' ORDER BY g.created_at)
                                   FROM memory.suggestion g WHERE g.sub = p_sub), '[]'::jsonb),
        'editor_of', coalesce((SELECT jsonb_agg(t.team ORDER BY t.team)
                                 FROM memory.team_editor t WHERE t.sub = p_sub), '[]'::jsonb),
        'written', coalesce((SELECT jsonb_agg(jsonb_build_object(
                                 'entry_id', v.entry_id, 'version', v.version, 'team', v.team,
                                 'text', v.text, 'created_at', v.created_at) ORDER BY v.created_at)
                               FROM memory.shared_version v
                              WHERE v.author = p_sub OR v.approved_by = p_sub), '[]'::jsonb),
        'settings', (SELECT to_jsonb(s) - 'sub' FROM memory.person_setting s
                      WHERE s.sub = p_sub))
$$;

-- What the store holds about the person of the transaction beyond her own memory: the
-- teams she edits and what she wrote for others. For the export she makes herself.
CREATE FUNCTION memory.my_part() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object('editor_of', p -> 'editor_of', 'written', p -> 'written')
      FROM memory.person_export(memory.current_sub()) AS p
$$;

CREATE FUNCTION memory.person_erase(p_sub text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_count bigint;
BEGIN
    PERFORM memory.erasing(p_sub);
    DELETE FROM memory.entry e WHERE e.sub = p_sub;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    DELETE FROM memory.person_setting s WHERE s.sub = p_sub;
    DELETE FROM memory.request r WHERE r.sub = p_sub;
    DELETE FROM memory.suggestion g WHERE g.sub = p_sub;
    DELETE FROM memory.team_editor t WHERE t.sub = p_sub;
    -- What she wrote for others belongs to the company; her name goes.
    UPDATE memory.shared_version v SET author = nullif(v.author, p_sub),
                                       approved_by = nullif(v.approved_by, p_sub)
     WHERE v.author = p_sub OR v.approved_by = p_sub;
    RETURN v_count;
END
$$;

-- After a restore: erases again what the erasure journal lists, [{ref, object_ref, at}], and
-- answers how many rows were back. A person is found by the HMAC-SHA256 of her id under the
-- key whose two padded blocks come along. What is newer than the erasure stays.
CREATE FUNCTION memory.replay(p_lines jsonb, p_inner bytea, p_outer bytea) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v       record;
    v_count bigint := 0;
    v_rows  bigint;
BEGIN
    FOR v IN
        WITH person(sub) AS (
            SELECT sub FROM memory.entry UNION SELECT sub FROM memory.person_setting
            UNION SELECT sub FROM memory.suggestion UNION SELECT sub FROM memory.team_editor
            UNION SELECT author FROM memory.shared_version WHERE author IS NOT NULL
            UNION SELECT approved_by FROM memory.shared_version WHERE approved_by IS NOT NULL)
        SELECT p.sub, l.object_ref, l.at
          FROM jsonb_to_recordset(p_lines) AS l(ref text, object_ref text, at timestamptz)
          JOIN person p ON l.ref = encode(sha256(p_outer || sha256(p_inner ||
                                          convert_to(p.sub, 'UTF8'))), 'hex')
    LOOP
        IF v.object_ref IN ('person', 'memory') THEN
            DELETE FROM memory.entry e WHERE e.sub = v.sub AND e.created_at <= v.at;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
            DELETE FROM memory.suggestion g WHERE g.sub = v.sub AND g.created_at <= v.at;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
            DELETE FROM memory.request r WHERE r.sub = v.sub AND r.created_at <= v.at;
        ELSIF v.object_ref LIKE 'entry:%' THEN
            DELETE FROM memory.entry e
             WHERE e.sub = v.sub AND e.id = substr(v.object_ref, 7)::uuid;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
        ELSIF v.object_ref LIKE 'suggestion:%' THEN
            DELETE FROM memory.suggestion g
             WHERE g.sub = v.sub AND g.id = substr(v.object_ref, 12)::uuid;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
        ELSE
            RAISE EXCEPTION 'unknown object of the erasure journal' USING ERRCODE = '22023';
        END IF;
        IF v.object_ref = 'person' THEN
            DELETE FROM memory.person_setting s WHERE s.sub = v.sub AND s.changed_at <= v.at;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
            DELETE FROM memory.team_editor t WHERE t.sub = v.sub AND t.created_at <= v.at;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
            UPDATE memory.shared_version s SET author = nullif(s.author, v.sub),
                                               approved_by = nullif(s.approved_by, v.sub)
             WHERE (s.author = v.sub OR s.approved_by = v.sub) AND s.created_at <= v.at;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
        END IF;
    END LOOP;
    RETURN v_count;
END
$$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA memory FROM PUBLIC;
GRANT EXECUTE ON FUNCTION memory.current_sub(), memory.current_list(text),
                          memory.valid_text(text), memory.entry_guard(), memory.my_part(),
                          memory.note_erasure(), memory.erased_since(timestamptz), memory.sweep()
    TO memory_person;
GRANT EXECUTE ON FUNCTION memory.current_sub(), memory.current_list(text),
                          memory.valid_text(text)
    TO memory_editor;
GRANT EXECUTE ON FUNCTION memory.audit_number(integer) TO memory_audit;
GRANT EXECUTE ON FUNCTION memory.replay(jsonb, bytea, bytea) TO memory_audit, memory_lifecycle;
GRANT EXECUTE ON FUNCTION memory.person_export(text), memory.person_erase(text)
    TO memory_lifecycle;
