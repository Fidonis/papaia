-- papaia-audit: a refusal for a gap is recorded like one for a taken number, and an
-- operator can continue the source behind it on the record (docs/audit.md, "A source with
-- missing rows").
-- `python -m papaia_audit schema` runs it once, as the database owner, in the transaction
-- of the other schema files and after all of them, when audit.source_refusal has no column
-- `reason` yet (a new store, or a store of 1.16.0).
--
-- audit.append stays as it is: a gap still raises PA001 and stores nothing. Nothing is ever
-- filled in; what is missing stays visible in audit.numbering and in the event of the
-- continuation.

-- Rows of 1.16.0 are refusals of a taken number: that release recorded no other. For a gap,
-- `expected_source_seq` is the number the numbering in force expected instead (the rows from
-- there up to the one before `source_seq` are missing), and `last_source_seq` the last one
-- stored, null when the store holds nothing of the source.
ALTER TABLE audit.source_refusal
    ADD COLUMN reason text NOT NULL DEFAULT 'taken' CHECK (reason IN ('taken', 'gap')),
    ADD COLUMN expected_source_seq bigint,
    ADD COLUMN last_source_seq bigint,
    ADD CONSTRAINT source_refusal_gap CHECK (
        CASE reason WHEN 'gap' THEN expected_source_seq IS NOT NULL
                                    AND expected_source_seq BETWEEN 1 AND source_seq - 1
                    ELSE expected_source_seq IS NULL AND last_source_seq IS NULL END);

-- The rows an operator accepted as missing (null: the numbering started over, none is
-- missing), and the host account that continued the source (null: before this release).
ALTER TABLE audit.numbering
    ADD COLUMN missing_from  bigint,
    ADD COLUMN missing_until bigint,
    ADD COLUMN continued_by  text CHECK (continued_by ~ '^host:[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
    ADD CONSTRAINT numbering_missing CHECK (
        (missing_from IS NULL AND missing_until IS NULL)
        OR (missing_from IS NOT NULL AND missing_until IS NOT NULL
            AND missing_from BETWEEN 1 AND missing_until
            AND missing_until = first_source_seq - 1));

-- The last event of a source (null: none, not even a removed one) and the number
-- audit.append expects next, worked out the same way. For the functions below only: they
-- run while the lock of the source is held.
CREATE FUNCTION audit.source_position(p_source text, OUT last_seq bigint,
                                      OUT last_source_seq bigint, OUT expected bigint)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_after bigint;
    v_first bigint;
BEGIN
    SELECT n.after_seq, n.first_source_seq INTO v_after, v_first FROM audit.numbering n
        WHERE n.source = p_source ORDER BY n.ordinal DESC LIMIT 1;
    IF NOT FOUND THEN
        v_after := 0;
        v_first := 1;
    END IF;
    SELECT e.seq, e.source_seq INTO last_seq, last_source_seq FROM audit.event e
        WHERE e.source = p_source ORDER BY e.seq DESC LIMIT 1;
    IF NOT FOUND THEN
        SELECT a.seq, a.source_seq INTO last_seq, last_source_seq FROM audit.anchor a
            WHERE a.source = p_source;
    END IF;
    expected := CASE WHEN last_seq > v_after THEN last_source_seq + 1 ELSE v_first END;
END
$$;

-- Records a refusal for a taken number or a gap. The refused audit.append rolled its own
-- work back; the service holds the lock of the source from before that call until this one
-- is committed, so the expected number is the one that call compared with. The same number
-- can be refused for the other reason later: the row says what held at the last attempt.
DROP FUNCTION audit.source_refusal_record(text, bigint);
CREATE FUNCTION audit.source_refusal_record(p_source text, p_source_seq bigint, p_reason text)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO audit.source_refusal (source, numbering, source_seq, first_refused_at,
                                      refused_at, reason, expected_source_seq, last_source_seq)
    SELECT p_source,
           coalesce((SELECT max(n.ordinal) FROM audit.numbering n WHERE n.source = p_source), 0),
           p_source_seq, clock_timestamp(), clock_timestamp(), p_reason,
           CASE p_reason WHEN 'gap' THEN p.expected END,
           CASE p_reason WHEN 'gap' THEN p.last_source_seq END
        FROM audit.source_position(p_source) p
    ON CONFLICT (source, numbering, source_seq) DO UPDATE
        SET refused_at = EXCLUDED.refused_at, reason = EXCLUDED.reason,
            expected_source_seq = EXCLUDED.expected_source_seq,
            last_source_seq = EXCLUDED.last_source_seq;
$$;

-- Starts a new numbering of a source at the refused number, as before: the operator names
-- that number, and it has to be the latest open refusal of the source, not older than
-- p_days (SQLSTATE PA005 otherwise). When the row was refused for a gap, the rows before it
-- are missing for good, and the operator has to say that this is accepted (p_accept_gap,
-- PA006 otherwise, with the range `from-until` as the detail). Accepting a gap where there
-- is none is refused too (PA007), so the word is not given by habit. The range is worked
-- out here, under the lock, not taken from the refusal: rows may have been stored since.
-- Returns the number and the missing range, null for none. The caller appends the event of
-- the continuation in the same transaction.
DROP FUNCTION audit.source_continue(text, bigint, text, text, integer);
CREATE FUNCTION audit.source_continue(p_source text, p_source_seq bigint, p_reason text,
                                      p_correlation_id text, p_days integer,
                                      p_accept_gap boolean, p_continued_by text,
                                      OUT first_seq bigint, OUT gap_from bigint,
                                      OUT gap_until bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_why      text;
    v_position record;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext(p_source));
    SELECT r.source_seq, r.reason INTO first_seq, v_why FROM audit.source_refusal r
        WHERE r.source = p_source AND (r.cleared_at IS NULL OR r.refused_at > r.cleared_at)
          AND r.refused_at > clock_timestamp() - make_interval(days => p_days)
        ORDER BY r.refused_at DESC LIMIT 1;
    IF first_seq IS DISTINCT FROM p_source_seq OR p_source = 'papaia-audit' THEN
        RAISE EXCEPTION 'not the refused row of this source' USING ERRCODE = 'PA005';
    END IF;
    SELECT * INTO v_position FROM audit.source_position(p_source);
    IF v_why = 'gap' THEN
        gap_from := v_position.expected;
        gap_until := first_seq - 1;
        IF gap_from > gap_until THEN
            -- Rows were stored since: the number is the next one, or taken by now. The
            -- source has to be refused again before anybody decides on it.
            RAISE EXCEPTION 'not the refused row of this source' USING ERRCODE = 'PA005';
        END IF;
        IF p_accept_gap IS NOT TRUE THEN
            RAISE EXCEPTION 'rows of this source are missing'
                USING ERRCODE = 'PA006', DETAIL = gap_from || '-' || gap_until;
        END IF;
    ELSIF p_accept_gap IS TRUE THEN
        RAISE EXCEPTION 'no gap of this source' USING ERRCODE = 'PA007';
    END IF;
    INSERT INTO audit.numbering (source, ordinal, after_seq, after_source_seq,
                                 first_source_seq, reason, correlation_id, continued_at,
                                 missing_from, missing_until, continued_by)
    VALUES (p_source,
            coalesce((SELECT max(n.ordinal) FROM audit.numbering n
                      WHERE n.source = p_source), 0) + 1,
            coalesce(v_position.last_seq, 0), coalesce(v_position.last_source_seq, 0),
            first_seq, p_reason, p_correlation_id, clock_timestamp(),
            gap_from, gap_until, p_continued_by);
    UPDATE audit.source_refusal r SET cleared_at = clock_timestamp()
        WHERE r.source = p_source AND (r.cleared_at IS NULL OR r.refused_at > r.cleared_at);
END
$$;

REVOKE ALL ON FUNCTION audit.source_position(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.source_refusal_record(text, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.source_continue(text, bigint, text, text, integer, boolean, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.source_refusal_record(text, bigint, text) TO audit_ingest;
GRANT EXECUTE ON FUNCTION audit.source_continue(text, bigint, text, text, integer, boolean, text) TO audit_retention;
