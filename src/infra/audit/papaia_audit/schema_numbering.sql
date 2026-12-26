-- papaia-audit: a source_seq that holds another event is refused, and an operator
-- continues a source whose numbering started over (docs/audit.md, "A source that started
-- over").
-- `python -m papaia_audit schema` runs it once, as the database owner, in the transaction
-- of the other schema files and after all of them, when audit.numbering does not exist
-- yet (a new store, or a store of an earlier release). It replaces audit.append of
-- schema.sql and schema_retention.sql.
--
-- Until now audit.append acknowledged every source_seq it already held, whatever the
-- event said. A source whose counter started over (an add-on installed again, or only its
-- database restored from a backup) had its events acknowledged and dropped. A repeated
-- delivery is now the same event only: the same JSON value as the stored one.
--
-- A numbering of a source is one run of source_seq. `audit continue` starts a new one, so
-- numbers an earlier numbering used may be stored again; the events of the numbering in
-- force are those after its `after_seq`. audit.event itself gets no column, so the chain
-- and its verification are what they were.

ALTER TABLE audit.event DROP CONSTRAINT event_source_source_seq_key;
CREATE INDEX event_source_source_seq ON audit.event (source, source_seq);

-- One row per continuation, with the reason of the operator. `after_seq` and
-- `after_source_seq` are the last event of the numbering that ended.
CREATE TABLE audit.numbering (
    source           text           NOT NULL CHECK (source ~ '^[a-z][a-z0-9-]{0,62}$'),
    ordinal          integer        NOT NULL CHECK (ordinal >= 1),
    after_seq        bigint         NOT NULL CHECK (after_seq >= 0),
    after_source_seq bigint         NOT NULL CHECK (after_source_seq >= 0),
    first_source_seq bigint         NOT NULL CHECK (first_source_seq >= 1),
    reason           text           NOT NULL
                                    CHECK (char_length(btrim(reason)) BETWEEN 20 AND 1000),
    correlation_id   text           NOT NULL CHECK (correlation_id ~ '^[A-Za-z0-9-]{1,64}$'),
    continued_at     timestamptz(3) NOT NULL,
    PRIMARY KEY (source, ordinal)
);
CREATE TRIGGER numbering_unchangeable BEFORE UPDATE OR DELETE ON audit.numbering
    FOR EACH ROW EXECUTE FUNCTION audit.refuse_change();
CREATE TRIGGER numbering_no_truncate BEFORE TRUNCATE ON audit.numbering
    FOR EACH STATEMENT EXECUTE FUNCTION audit.refuse_change();

-- The last refusal of each source for a taken number, until an event of the source is
-- stored again or the source is continued. `siem-status` (doctor siem) reports it.
CREATE TABLE audit.source_refusal (
    source     text           PRIMARY KEY CHECK (source ~ '^[a-z][a-z0-9-]{0,62}$'),
    source_seq bigint         NOT NULL CHECK (source_seq >= 1),
    refused_at timestamptz(3) NOT NULL
);

-- Stores one canonical event of a source and returns its seq. The same event under the
-- same source_seq returns the seq it has (a repeated delivery). Otherwise only the number
-- the numbering in force expects next is stored. A lower one raises SQLSTATE PA004, and so
-- does the one that follows an earlier numbering (that source is back); any other higher
-- one is a gap, PA001. Nothing is stored then.
CREATE OR REPLACE FUNCTION audit.append(p_source text, p_canonical text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_body       jsonb := p_canonical::jsonb;
    v_source_seq bigint := (v_body ->> 'source_seq')::bigint;
    v_seq        bigint;
    v_last_seq   bigint;
    v_last_ss    bigint;
    v_prev       bytea;
    v_anchor     audit.anchor%ROWTYPE;
    v_after      bigint;
    v_first      bigint;
    v_next       bigint;
BEGIN
    IF p_source !~ '^[a-z][a-z0-9-]{0,62}$' OR v_source_seq IS NULL THEN
        RAISE EXCEPTION 'invalid source or source_seq' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    -- One writer per source at a time; the chain is extended in order.
    PERFORM pg_advisory_xact_lock(hashtext(p_source));

    SELECT e.seq INTO v_seq FROM audit.event e
        WHERE e.source = p_source AND e.source_seq = v_source_seq AND e.body = v_body
        ORDER BY e.seq DESC LIMIT 1;
    IF FOUND THEN
        RETURN v_seq;
    END IF;

    SELECT n.after_seq, n.first_source_seq INTO v_after, v_first FROM audit.numbering n
        WHERE n.source = p_source ORDER BY n.ordinal DESC LIMIT 1;
    IF NOT FOUND THEN
        v_after := 0;
        v_first := 1;
    END IF;
    SELECT * INTO v_anchor FROM audit.anchor a WHERE a.source = p_source;
    SELECT e.seq, e.source_seq, e.hash INTO v_last_seq, v_last_ss, v_prev FROM audit.event e
        WHERE e.source = p_source ORDER BY e.seq DESC LIMIT 1;
    IF NOT FOUND AND v_anchor.source IS NOT NULL THEN
        v_last_seq := v_anchor.seq;
        v_last_ss := v_anchor.source_seq;
        v_prev := v_anchor.hash;
    END IF;
    v_next := CASE WHEN v_last_seq > v_after THEN v_last_ss + 1 ELSE v_first END;

    IF v_source_seq <> v_next THEN
        -- A removed event cannot be compared any more. Retention never removes an event
        -- younger than 6 months, so a younger one is no repeat of a removed one.
        IF v_anchor.seq > v_after
                AND v_source_seq BETWEEN v_first AND v_anchor.source_seq
                AND (v_body ->> 'time')::timestamptz < v_anchor.removed_at - interval '6 months'
                AND NOT EXISTS (SELECT 1 FROM audit.event e
                                WHERE e.source = p_source AND e.source_seq = v_source_seq) THEN
            RETURN v_anchor.seq - (v_anchor.source_seq - v_source_seq);
        END IF;
        -- Not a gap either: what follows an earlier numbering, sent by a source that was
        -- continued away from. It can be continued back.
        IF v_source_seq < v_next OR EXISTS (
                SELECT 1 FROM audit.numbering n
                WHERE n.source = p_source AND n.after_source_seq = v_source_seq - 1) THEN
            RAISE EXCEPTION 'source_seq belongs to another numbering' USING ERRCODE = 'PA004';
        END IF;
        RAISE EXCEPTION 'source_seq is not the next one of the source' USING ERRCODE = 'PA001';
    END IF;

    v_seq := coalesce(v_last_seq, 0) + 1;
    v_prev := coalesce(v_prev, '\x0000000000000000000000000000000000000000000000000000000000000000'::bytea);
    INSERT INTO audit.event (source, seq, source_seq, time, prev_hash, hash, sub, event,
                             correlation_id, catalog_id, result, body)
    VALUES (p_source, v_seq, v_source_seq, (v_body ->> 'time')::timestamptz, v_prev,
            sha256(v_prev || convert_to(p_canonical, 'UTF8')), v_body ->> 'sub',
            v_body ->> 'event', v_body ->> 'correlation_id', v_body ->> 'catalog_id',
            v_body ->> 'result', v_body);
    DELETE FROM audit.source_refusal r WHERE r.source = p_source;
    RETURN v_seq;
END
$$;

-- Records a refusal for a taken number, in a transaction of its own: the refused
-- audit.append rolled its own back.
CREATE FUNCTION audit.source_refusal_record(p_source text, p_source_seq bigint) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO audit.source_refusal (source, source_seq, refused_at)
    VALUES (p_source, p_source_seq, clock_timestamp())
    ON CONFLICT (source) DO UPDATE SET source_seq = EXCLUDED.source_seq,
        refused_at = EXCLUDED.refused_at;
$$;

-- Starts a new numbering of a source at the refused number, the head of the outbox that is
-- held. Only for a source with a recorded refusal (SQLSTATE PA005 otherwise), so it never
-- closes a gap. Returns that number. The caller appends the event of the continuation in
-- the same transaction. papaia-audit numbers its own events and is never continued.
CREATE FUNCTION audit.source_continue(p_source text, p_reason text, p_correlation_id text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_refused         bigint;
    v_last_seq        bigint;
    v_last_source_seq bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext(p_source));
    SELECT r.source_seq INTO v_refused FROM audit.source_refusal r WHERE r.source = p_source;
    IF NOT FOUND OR p_source = 'papaia-audit' THEN
        RAISE EXCEPTION 'no refused row of this source' USING ERRCODE = 'PA005';
    END IF;
    SELECT e.seq, e.source_seq INTO v_last_seq, v_last_source_seq FROM audit.event e
        WHERE e.source = p_source ORDER BY e.seq DESC LIMIT 1;
    IF NOT FOUND THEN
        SELECT a.seq, a.source_seq INTO v_last_seq, v_last_source_seq FROM audit.anchor a
            WHERE a.source = p_source;
    END IF;
    INSERT INTO audit.numbering (source, ordinal, after_seq, after_source_seq,
                                 first_source_seq, reason, correlation_id, continued_at)
    VALUES (p_source,
            coalesce((SELECT max(n.ordinal) FROM audit.numbering n
                      WHERE n.source = p_source), 0) + 1,
            coalesce(v_last_seq, 0), coalesce(v_last_source_seq, 0),
            v_refused, p_reason, p_correlation_id, clock_timestamp());
    DELETE FROM audit.source_refusal r WHERE r.source = p_source;
    RETURN v_refused;
END
$$;

REVOKE ALL ON FUNCTION audit.source_refusal_record(text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.source_continue(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.source_refusal_record(text, bigint) TO audit_ingest;
GRANT EXECUTE ON FUNCTION audit.source_continue(text, text, text) TO audit_retention;
GRANT SELECT ON audit.numbering, audit.source_refusal TO audit_read;
