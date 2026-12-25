-- papaia-memory store (docs/adr/0052). The schema step runs it once, in one transaction,
-- as the database owner, when the schema memory does not exist yet.
--
-- Five service roles, none of which owns anything:
--   memory_person     the entries and settings of ONE person per transaction. Row level
--                     security compares every row with the setting memory.sub, which the
--                     service sets from a verified token (SET LOCAL). Without it, no row.
--   memory_editor     the entries of the company and of the teams the transaction names
--                     (memory.scopes); no right on the memory of any person.
--   memory_gather     what several persons say about the company or a team, through a
--                     few functions only; none of them tells who said it.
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
CREATE ROLE memory_gather LOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE memory_lifecycle LOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE memory_audit LOGIN NOINHERIT NOBYPASSRLS;
CREATE ROLE memory_module NOLOGIN NOINHERIT NOBYPASSRLS;
GRANT memory_module TO memory_person WITH INHERIT FALSE, SET TRUE;
GRANT CONNECT ON DATABASE memory
    TO memory_person, memory_editor, memory_gather, memory_lifecycle, memory_audit;

CREATE SCHEMA memory;
GRANT USAGE ON SCHEMA memory
    TO memory_module, memory_person, memory_editor, memory_gather, memory_lifecycle,
       memory_audit;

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
    -- Whether her conversations add to the memory of the company and her teams; NULL: as
    -- the installation has it.
    contribute       boolean,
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
-- Waits for what is learned from her just now, and holds back what comes next until this
-- transaction ends: who steps out finds and takes along all of it.
CREATE FUNCTION memory.hold_person() RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT pg_advisory_xact_lock(hashtextextended('memory.person:' || memory.current_sub(), 0))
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
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM memory.entry WHERE valid_until < now();
    DELETE FROM memory.request WHERE created_at < now() - interval '24 hours';
    DELETE FROM memory.erasure WHERE at < now() - interval '24 hours';
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.gather', 0));
    DELETE FROM memory.observation WHERE valid_until < now();
    DELETE FROM memory.candidate WHERE valid_until < now();
END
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
GRANT UPDATE (enabled, learning, modules_off, contribute, changed_at)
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
    -- `gathered`: came about by itself from what several persons said. Nobody wrote or
    -- approved it, so it is a plain fact, binds nobody and ends unless an editor saves it.
    source      text           NOT NULL DEFAULT 'editor'
                               CHECK (source IN ('editor', 'gathered')),
    valid_until timestamptz(3),
    -- NULL once the person was erased; the entry stays, it says nothing about her.
    author      text           CHECK (char_length(author) BETWEEN 1 AND 255),
    approved_by text           CHECK (char_length(approved_by) BETWEEN 1 AND 255),
    created_at  timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (entry_id, version),
    CHECK (kind = 'rule' OR NOT binding),
    CHECK (approved_by <> author),
    CHECK ((source = 'gathered') = (valid_until IS NOT NULL)),
    CHECK (source = 'editor' OR (author IS NULL AND approved_by IS NULL AND NOT binding
                                 AND kind = 'fact'))
);
CREATE INDEX shared_version_team ON memory.shared_version (team);

-- With the rights of the caller, so that the policies below count.
CREATE VIEW memory.shared_entry WITH (security_invoker = true) AS
    SELECT DISTINCT ON (entry_id) entry_id, version, team, kind, text, binding, data_class,
           withdrawn OR coalesce(valid_until < now(), false) AS withdrawn, created_at, source,
           valid_until
      FROM memory.shared_version ORDER BY entry_id, version DESC;

-- What waits for an editor: the idea of a member, a change that needs a second person, or
-- what several persons said (`gathered`, without any of them).
CREATE TABLE memory.suggestion (
    id           uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
    team         text           CHECK (team ~ '^[A-Za-z0-9-]{1,64}$'),
    source       text           NOT NULL CHECK (source IN ('member', 'change', 'gathered')),
    sub          text           CHECK (char_length(sub) BETWEEN 1 AND 255),
    kind         text           NOT NULL CHECK (kind IN ('rule', 'fact')),
    text         text           NOT NULL CHECK (memory.valid_text(text)),
    binding      boolean        NOT NULL DEFAULT false,
    data_class   text           NOT NULL DEFAULT 'internal'
                                CHECK (data_class IN ('public', 'internal', 'confidential')),
    -- The entry and version a change starts from; NULL: a new entry.
    entry_id     uuid,
    base_version integer,
    withdrawn    boolean        NOT NULL DEFAULT false,
    -- Somebody said otherwise, or an entry does. Without who, when or how many.
    contested    boolean        NOT NULL DEFAULT false,
    created_at   timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    CHECK ((entry_id IS NULL) = (base_version IS NULL)),
    CHECK (entry_id IS NOT NULL OR NOT withdrawn),
    CHECK ((source = 'gathered') = (sub IS NULL)),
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
    -- What came about by itself tells the day only: the time would lead to who spoke last.
    NEW.created_at := CASE WHEN NEW.source = 'gathered'
        THEN date_trunc('day', clock_timestamp()) ELSE clock_timestamp() END;
    SELECT * INTO v_last FROM memory.shared_version s
     WHERE s.entry_id = NEW.entry_id ORDER BY s.version DESC LIMIT 1;
    IF NEW.version <> coalesce(v_last.version, 0) + 1 OR coalesce(v_last.withdrawn, false)
       OR coalesce(v_last.valid_until < now(), false) THEN
        RAISE EXCEPTION 'the entry has changed' USING ERRCODE = 'PM003';
    END IF;
    IF v_last.version IS NOT NULL AND v_last.team IS DISTINCT FROM NEW.team THEN
        RAISE EXCEPTION 'an entry stays where it is' USING ERRCODE = 'PM003';
    END IF;
    IF NOT NEW.withdrawn THEN
        SELECT count(*), coalesce(sum(char_length(c.text)), 0) INTO v_count, v_chars
          FROM (SELECT DISTINCT ON (s.entry_id) s.entry_id, s.text,
                       s.withdrawn OR coalesce(s.valid_until < now(), false) AS withdrawn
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
    NEW.created_at := CASE WHEN NEW.source = 'gathered'
        THEN date_trunc('day', clock_timestamp()) ELSE clock_timestamp() END;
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
GRANT SELECT (entry_id, version, team, kind, text, binding, data_class, withdrawn, created_at,
              source, valid_until)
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

-- ── What several persons say ───────────────────────────────────────────────
-- A statement about the company or a team that comes up in the conversations of several
-- persons. Until enough of them said it, it is here alone: no page and no other person sees
-- it. Then it is handed on without them, once a night for all that is due, under an id of its
-- own: no row that is left leads to them. A backup from before that night still holds them.

CREATE TABLE memory.candidate (
    id          uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Somebody said the opposite, or an entry does: an editor decides.
    contested   boolean        NOT NULL DEFAULT false,
    -- It was handed on before, more than 90 days ago: an editor decides as well.
    again       boolean        NOT NULL DEFAULT false,
    -- It repeats what was handed on not long ago (that row): never handed on, and kept only so
    -- that a missing line in her list does not tell the speaker about it.
    repeats     uuid,
    -- What was handed on; NULL while it waits for more persons. For 90 days it keeps the
    -- same statement from coming back; for a year such a statement needs an editor, because
    -- persons may have it from the memory itself.
    handed_on   text           CHECK (memory.valid_text(handed_on)),
    team        text           CHECK (team ~ '^[A-Za-z0-9-]{1,64}$'),
    -- The entry or suggestion it became, until its audit row is written (gather_unaudited).
    became      uuid,
    direct      boolean,
    created_at  timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    valid_until timestamptz(3) NOT NULL DEFAULT clock_timestamp() + interval '30 days'
);

-- What one person said, in the words of the model; she sees and deletes it.
CREATE TABLE memory.observation (
    id          uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
    candidate   uuid           NOT NULL REFERENCES memory.candidate ON DELETE CASCADE,
    sub         text           NOT NULL CHECK (char_length(sub) BETWEEN 1 AND 255),
    -- Whether she said it of the company or of her team. Persons differ in that for the same
    -- matter, so it is a voice and not a border between candidates.
    level       text           NOT NULL CHECK (level IN ('company', 'team')),
    kind        text           NOT NULL CHECK (kind IN ('rule', 'fact')),
    text        text           NOT NULL CHECK (memory.valid_text(text)),
    -- Her teams when she said it, the outermost first.
    teams       text[]         NOT NULL,
    -- Keyed numbers of the message's words and of its runs of four and of ten words
    -- (text.py). They go with the row.
    words       bigint[]       NOT NULL,
    marks       bigint[]       NOT NULL,
    long_marks  bigint[]       NOT NULL,
    -- She passed on the same text as somebody before her: kept like any other, so that her
    -- page tells nobody what others said, but never counted.
    copied      boolean        NOT NULL DEFAULT false,
    created_at  timestamptz(3) NOT NULL DEFAULT clock_timestamp(),
    valid_until timestamptz(3) NOT NULL DEFAULT clock_timestamp() + interval '30 days',
    UNIQUE (candidate, sub)
);
CREATE INDEX observation_sub ON memory.observation (sub);

-- A candidate that waits goes with the last person who said it.
CREATE FUNCTION memory.observation_gone() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM memory.candidate c WHERE c.id = OLD.candidate AND c.handed_on IS NULL
       AND NOT EXISTS (SELECT 1 FROM memory.observation o WHERE o.candidate = c.id);
    RETURN NULL;
END
$$;
CREATE TRIGGER observation_gone AFTER DELETE ON memory.observation
    FOR EACH ROW EXECUTE FUNCTION memory.observation_gone();

ALTER TABLE memory.candidate ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.candidate FORCE ROW LEVEL SECURITY;
ALTER TABLE memory.observation ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.observation FORCE ROW LEVEL SECURITY;
CREATE POLICY own_observations ON memory.observation TO memory_person
    USING (sub = memory.current_sub());
GRANT SELECT (id, sub, kind, text, created_at, valid_until), DELETE
    ON memory.observation TO memory_person;

-- Whether a person takes part now; `p_default`: what counts for who did not choose.
CREATE FUNCTION memory.takes_part(p_sub text, p_default boolean) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce((SELECT p.enabled AND p.learning <> 'off'
                            AND coalesce(p.contribute, p_default)
                       FROM memory.person_setting p WHERE p.sub = p_sub), p_default)
$$;

-- Takes up what the person of the transaction said. `p_candidate`: the one it repeats, or
-- NULL for a new one; `p_against`: the one it contradicts. Returns the candidate, or NULL
-- when there was nothing to take up or no room.
CREATE FUNCTION memory.gather_note(p_candidate uuid, p_against uuid, p_level text, p_kind text,
                                   p_text text, p_contested boolean, p_teams text[],
                                   p_words bigint[], p_marks bigint[],
                                   p_long_marks bigint[]) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_sub    text := memory.current_sub();
    v_id     uuid := p_candidate;
    v_since  timestamptz;
    v_copied boolean := false;
    v_again  boolean := false;
    v_repeats uuid;
BEGIN
    IF v_sub IS NULL OR (p_level = 'team' AND cardinality(p_teams) = 0) THEN
        RETURN NULL;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.gather', 0));
    IF v_id IS NOT NULL THEN
        SELECT c.created_at INTO v_since FROM memory.candidate c
         WHERE c.id = v_id AND c.handed_on IS NOT NULL;
        IF FOUND THEN
            v_id := NULL;
            v_again := v_since <= now() - interval '90 days';
            IF NOT v_again THEN
                v_repeats := p_candidate;
                SELECT c.id INTO v_id FROM memory.candidate c
                  JOIN memory.observation o ON o.candidate = c.id AND o.sub = v_sub
                 WHERE c.repeats = p_candidate;
            END IF;
        ELSIF NOT EXISTS (SELECT 1 FROM memory.candidate c WHERE c.id = v_id) THEN
            RETURN NULL;
        END IF;
    END IF;
    IF v_id IS NOT NULL THEN
        -- The same text: ten words in a row, half of the runs of the shorter message, or three
        -- of five words of both. Who says it in passing has a request of her own around
        -- it; a prepared text with a few words changed has not.
        v_copied := EXISTS (
            SELECT 1 FROM memory.observation o WHERE o.candidate = v_id AND o.sub <> v_sub
               AND (o.long_marks && p_long_marks
                    OR 2 * (SELECT count(*) FROM unnest(o.marks) m WHERE m = ANY (p_marks))
                       >= least(cardinality(o.marks), cardinality(p_marks))
                    OR 5 * (SELECT count(*) FROM unnest(o.words) w WHERE w = ANY (p_words))
                       >= cardinality(o.words) + cardinality(p_words)
                          + (cardinality(o.words) + cardinality(p_words)) / 2));
    END IF;
    IF p_against IS NOT NULL THEN
        UPDATE memory.candidate c SET contested = true
         WHERE c.id = p_against AND c.handed_on IS NULL;
    END IF;
    IF (SELECT count(*) FROM memory.observation o WHERE o.sub = v_sub) >= 30 THEN
        RETURN NULL;
    END IF;
    IF v_id IS NULL THEN
        IF (SELECT count(*) FROM memory.candidate c WHERE c.handed_on IS NULL) >= 2000 THEN
            RETURN NULL;
        END IF;
        IF v_again THEN
            DELETE FROM memory.candidate c WHERE c.id = p_candidate;
        END IF;
        INSERT INTO memory.candidate (contested, again, repeats)
            VALUES (p_contested, v_again, v_repeats)
            RETURNING id INTO v_id;
    END IF;
    -- Said again by the same person, it counts once and lasts longer.
    INSERT INTO memory.observation (candidate, sub, level, kind, text, teams, words, marks,
                                    long_marks, copied)
        VALUES (v_id, v_sub, p_level, p_kind, p_text, p_teams, p_words, p_marks, p_long_marks,
                v_copied)
        ON CONFLICT (candidate, sub) DO UPDATE
            SET valid_until = excluded.valid_until, teams = excluded.teams;
    UPDATE memory.candidate c SET valid_until = clock_timestamp() + interval '30 days'
     WHERE c.id = v_id;
    RETURN v_id;
END
$$;

-- What waits, and what was handed on to the company or to these teams, without who said it.
-- Only the model that compares statements sees it; whom a sentence is for is counted later,
-- team by team. `speaker` numbers who said it first within this
-- answer alone, so that one person cannot fill the list.
CREATE FUNCTION memory.gather_open(p_teams text[])
RETURNS TABLE (id uuid, text text, handed_on boolean, speaker bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT c.id, coalesce(c.handed_on, first.text), c.handed_on IS NOT NULL,
           CASE WHEN c.handed_on IS NULL THEN dense_rank() OVER (ORDER BY md5(first.sub)) END
      FROM memory.candidate c
      LEFT JOIN LATERAL (SELECT o.text, o.sub FROM memory.observation o
                          WHERE o.candidate = c.id AND o.valid_until > now()
                          ORDER BY o.created_at, o.id LIMIT 1) first ON true
     WHERE c.valid_until > now() AND coalesce(c.handed_on, first.text) IS NOT NULL
       AND c.repeats IS NULL
       AND (c.handed_on IS NULL OR c.team IS NULL OR c.team = ANY (p_teams))
     ORDER BY c.created_at DESC, c.id
$$;

-- The statements of a candidate that count now: of persons who take part, not copied.
CREATE FUNCTION memory.gather_counts(p_candidate uuid, p_default boolean)
RETURNS SETOF memory.observation
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT o.* FROM memory.observation o
     WHERE o.candidate = p_candidate AND o.valid_until > now() AND NOT o.copied
       AND memory.takes_part(o.sub, p_default)
$$;

-- Whether these statements are enough for a team, or for the company (`p_team_id` NULL): so
-- many persons, never below two. Persons of several teams say "we" for the company as well,
-- so one of them who names the company is enough; persons who all share a team say it of
-- that team, whatever they called it, and never of the company.
CREATE FUNCTION memory.gather_enough(p_candidate uuid, p_said uuid[], p_team_id text,
                                     p_need integer, p_default boolean) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT count(*) >= greatest(2, p_need)
       AND (p_team_id IS NOT NULL OR (bool_or(o.level = 'company') AND NOT EXISTS (
            SELECT 1 FROM memory.gather_counts(p_candidate, p_default) s, unnest(s.teams) t
             WHERE p_said IS NULL OR s.id = ANY (p_said)
             GROUP BY t HAVING count(DISTINCT s.id) = count(DISTINCT o.id))))
      FROM memory.gather_counts(p_candidate, p_default) o
     WHERE (p_said IS NULL OR o.id = ANY (p_said))
       AND (p_team_id IS NULL OR p_team_id = ANY (o.teams))
$$;

-- Whether enough persons said it: whom it is for (`team` NULL: the company) and what each of
-- them said, with the id of the statement. The innermost team that enough of them share
-- takes it. `p_company` or `p_team` NULL: that level is switched off.
CREATE FUNCTION memory.gather_ready(p_candidate uuid, p_company integer,
                                    p_team integer, p_default boolean) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_team text;
    v_need integer := greatest(2, p_company);
    v_said jsonb;
BEGIN
    PERFORM 1 FROM memory.candidate c WHERE c.id = p_candidate AND c.handed_on IS NULL;
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    IF p_company IS NULL
       OR NOT memory.gather_enough(p_candidate, NULL, NULL, p_company, p_default) THEN
        v_need := greatest(2, p_team);
        SELECT t.team INTO v_team
          FROM memory.gather_counts(p_candidate, p_default) o,
               unnest(o.teams) WITH ORDINALITY AS t (team, place)
         WHERE p_team IS NOT NULL
         GROUP BY t.team HAVING count(*) >= v_need
         ORDER BY max(t.place) DESC, t.team LIMIT 1;
        IF v_team IS NULL THEN
            RETURN NULL;
        END IF;
    END IF;
    SELECT jsonb_agg(jsonb_build_object('id', o.id, 'text', o.text) ORDER BY o.text, o.id)
      INTO v_said FROM memory.gather_counts(p_candidate, p_default) o
     WHERE v_team IS NULL OR v_team = ANY (o.teams);
    RETURN jsonb_build_object('team', v_team, 'said', v_said, 'need', v_need);
END
$$;

-- Hands a sentence on, as an entry (`p_direct`) or to the editors, and forgets who said it.
-- `p_said`: the statements it was written from. Every one of them still has to count, for
-- this very team: somebody may have taken hers back while the model was asked. Returns
-- whether it was handed on.
CREATE FUNCTION memory.gather_hand_on(p_candidate uuid, p_said uuid[], p_team_id text,
                                      p_company integer, p_team integer, p_default boolean,
                                      p_text text, p_direct boolean, p_contested boolean)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_row    memory.candidate%ROWTYPE;
    v_count  integer;
    v_rule   boolean;
    v_id     uuid;
    v_direct boolean := p_direct;
    v_full   record;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.gather', 0));
    SELECT * INTO v_row FROM memory.candidate c WHERE c.id = p_candidate AND c.handed_on IS NULL;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- Locked, so that nobody takes hers back between this count and the end.
    PERFORM 1 FROM memory.observation o WHERE o.id = ANY (p_said) FOR UPDATE;
    SELECT count(*), bool_or(o.kind = 'rule') INTO v_count, v_rule
      FROM memory.gather_counts(p_candidate, p_default) o
     WHERE o.id = ANY (p_said) AND (p_team_id IS NULL OR p_team_id = ANY (o.teams));
    IF v_count <> cardinality(p_said)
       OR NOT memory.gather_enough(p_candidate, p_said, p_team_id,
                                   CASE WHEN p_team_id IS NULL THEN p_company ELSE p_team END,
                                   p_default) THEN
        RETURN false;
    END IF;
    -- By itself only a plain fact nobody contradicts, and never more than 30 entries or a
    -- quarter of the characters of the scope.
    SELECT count(*) AS n, coalesce(sum(char_length(e.text)), 0) AS chars INTO v_full
      FROM (SELECT DISTINCT ON (s.entry_id) s.source, s.withdrawn, s.valid_until, s.text
              FROM memory.shared_version s WHERE s.team IS NOT DISTINCT FROM p_team_id
             ORDER BY s.entry_id, s.version DESC) e
     WHERE e.source = 'gathered' AND NOT e.withdrawn AND e.valid_until > now();
    v_direct := v_direct AND NOT v_rule AND NOT v_row.contested AND NOT v_row.again
        AND NOT p_contested AND v_full.n < 30
        AND v_full.chars + char_length(p_text) <= CASE WHEN p_team_id IS NULL THEN 1500
                                                       ELSE 750 END;
    IF v_direct THEN
        BEGIN
            INSERT INTO memory.shared_version (version, team, kind, text, data_class, source,
                                               valid_until)
                VALUES (1, p_team_id, 'fact', p_text, 'confidential', 'gathered',
                        date_trunc('day', now()) + interval '90 days') RETURNING entry_id INTO v_id;
        EXCEPTION WHEN SQLSTATE 'PM001' THEN
            v_direct := false;  -- full: an editor makes room
        END;
    END IF;
    IF NOT v_direct THEN
        INSERT INTO memory.suggestion (team, source, kind, text, data_class, contested)
            VALUES (p_team_id, 'gathered', CASE WHEN v_rule THEN 'rule' ELSE 'fact' END, p_text,
                    'confidential', v_row.contested OR p_contested) RETURNING id INTO v_id;
    END IF;
    -- A row of its own: the old id stands in backups next to the persons.
    INSERT INTO memory.candidate (handed_on, team, became, direct, created_at, valid_until)
        VALUES (p_text, p_team_id, v_id, v_direct, date_trunc('day', now()),
                date_trunc('day', now()) + interval '365 days');
    -- What persons outside this team said of theirs goes on waiting.
    IF p_team_id IS NOT NULL AND EXISTS (SELECT 1 FROM memory.observation o
            WHERE o.candidate = p_candidate AND NOT p_team_id = ANY (o.teams)) THEN
        INSERT INTO memory.candidate (contested, again) VALUES (v_row.contested, v_row.again)
            RETURNING id INTO v_id;
        UPDATE memory.observation o SET candidate = v_id
         WHERE o.candidate = p_candidate AND NOT p_team_id = ANY (o.teams);
    END IF;
    DELETE FROM memory.candidate c WHERE c.id = p_candidate;
    RETURN true;
END
$$;

-- What waits, in an order that says nothing, for the run of the night.
CREATE FUNCTION memory.gather_waiting() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT c.id FROM memory.candidate c WHERE c.handed_on IS NULL AND c.repeats IS NULL
     ORDER BY md5(c.id::text)
$$;

-- The entries a sentence for this team, or for the company, is compared with.
CREATE FUNCTION memory.gather_entries(p_team_id text) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT e.text FROM (SELECT DISTINCT ON (s.entry_id) s.*
                          FROM memory.shared_version s ORDER BY s.entry_id, s.version DESC) e
     WHERE (e.team IS NULL OR e.team = p_team_id) AND NOT e.withdrawn
       AND coalesce(e.valid_until > now(), true)
$$;

-- The day of the last run. True once per day: also when the service slept through the night,
-- because the time of a run then follows its start and nobody's statement.
CREATE TABLE memory.gather_night (one boolean PRIMARY KEY DEFAULT true CHECK (one), day date);
ALTER TABLE memory.gather_night ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.gather_night FORCE ROW LEVEL SECURITY;
CREATE FUNCTION memory.gather_due(p_day date) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT NOT EXISTS (SELECT 1 FROM memory.gather_night n WHERE n.day >= p_day)
$$;
CREATE FUNCTION memory.gather_done(p_day date) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO memory.gather_night (day) VALUES (p_day)
        ON CONFLICT (one) DO UPDATE SET day = excluded.day
$$;

-- What became of statements since the last time, for the audit rows. They are written once
-- an hour, so that their time does not lead to the message of who spoke last.
CREATE FUNCTION memory.gather_unaudited() RETURNS TABLE (id uuid, direct boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH due AS (SELECT c.id, c.became, c.direct FROM memory.candidate c
                  WHERE c.became IS NOT NULL ORDER BY c.became FOR UPDATE),
         done AS (UPDATE memory.candidate c SET became = NULL FROM due WHERE c.id = due.id)
    SELECT due.became, due.direct FROM due
$$;

-- Deletes what no longer may wait: of a level that is switched off, and of persons who do
-- not take part (any more).
CREATE FUNCTION memory.gather_forget(p_company boolean, p_teams boolean, p_default boolean)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- One after the other with whoever notes or hands on: they touch the same rows.
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.gather', 0));
    DELETE FROM memory.observation o
     WHERE NOT CASE WHEN o.level = 'company' THEN p_company ELSE p_teams END
        OR NOT memory.takes_part(o.sub, p_default);
    DELETE FROM memory.candidate c WHERE c.handed_on IS NULL
       AND NOT EXISTS (SELECT 1 FROM memory.observation o WHERE o.candidate = c.id);
END
$$;
GRANT INSERT (row) ON memory.audit_outbox TO memory_gather;

-- ── Export and erasure of one person ───────────────────────────────────────

CREATE FUNCTION memory.person_export(p_sub text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT jsonb_build_object(
        'entries', coalesce((SELECT jsonb_agg(to_jsonb(e) - 'sub' ORDER BY e.created_at, e.id)
                               FROM memory.entry e WHERE e.sub = p_sub), '[]'::jsonb),
        'suggestions', coalesce((SELECT jsonb_agg(to_jsonb(g) - 'sub' ORDER BY g.created_at)
                                   FROM memory.suggestion g WHERE g.sub = p_sub), '[]'::jsonb),
        'contributions', coalesce((SELECT jsonb_agg(jsonb_build_object(
                                       'kind', o.kind, 'text', o.text, 'teams', to_jsonb(o.teams),
                                       'created_at', o.created_at) ORDER BY o.created_at, o.id)
                                     FROM memory.observation o WHERE o.sub = p_sub), '[]'::jsonb),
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
    SELECT jsonb_build_object('editor_of', p -> 'editor_of', 'written', p -> 'written',
                              'contributions', p -> 'contributions')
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
    DELETE FROM memory.observation o WHERE o.sub = p_sub;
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
    -- One after the other with whoever gathers: they touch the same rows.
    PERFORM pg_advisory_xact_lock(hashtextextended('memory.gather', 0));
    FOR v IN
        WITH person(sub) AS (
            SELECT sub FROM memory.entry UNION SELECT sub FROM memory.person_setting
            UNION SELECT sub FROM memory.suggestion UNION SELECT sub FROM memory.team_editor
            UNION SELECT sub FROM memory.observation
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
        ELSIF v.object_ref LIKE 'contribution:%' THEN
            DELETE FROM memory.observation o
             WHERE o.sub = v.sub AND o.id = substr(v.object_ref, 14)::uuid;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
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
        ELSIF v.object_ref <> 'contributions' THEN
            RAISE EXCEPTION 'unknown object of the erasure journal' USING ERRCODE = '22023';
        END IF;
        IF v.object_ref IN ('person', 'memory', 'contributions') THEN
            DELETE FROM memory.observation o WHERE o.sub = v.sub AND o.created_at <= v.at;
            GET DIAGNOSTICS v_rows = ROW_COUNT;
            v_count := v_count + v_rows;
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
                          memory.note_erasure(), memory.erased_since(timestamptz), memory.sweep(),
                          memory.hold_person(),
                          memory.gather_note(uuid, uuid, text, text, text, boolean, text[],
                                             bigint[], bigint[], bigint[])
    TO memory_person;
GRANT EXECUTE ON FUNCTION
    memory.gather_open(text[]), memory.gather_unaudited(),
    memory.gather_waiting(), memory.gather_entries(text), memory.gather_due(date),
    memory.gather_done(date), memory.gather_ready(uuid, integer, integer, boolean),
    memory.gather_hand_on(uuid, uuid[], text, integer, integer, boolean, text, boolean,
                          boolean),
    memory.gather_forget(boolean, boolean, boolean)
    TO memory_gather;
GRANT EXECUTE ON FUNCTION memory.current_sub(), memory.current_list(text),
                          memory.valid_text(text)
    TO memory_editor;
GRANT EXECUTE ON FUNCTION memory.audit_number(integer) TO memory_audit;
GRANT EXECUTE ON FUNCTION memory.replay(jsonb, bytea, bytea) TO memory_audit, memory_lifecycle;
GRANT EXECUTE ON FUNCTION memory.person_export(text), memory.person_erase(text)
    TO memory_lifecycle;
