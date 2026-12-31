-- ═══════════════════════════════════════════════════════════════════════════
-- papaia-memory: what the erasure journal needs (journal.py). Applied after schema.sql and
-- again at every start, so that a store made before it, also one a restore brought back,
-- has it. Every statement can be repeated.
-- ═══════════════════════════════════════════════════════════════════════════

-- Erasures on their way to the erasure journal at the backup target (journal.py): the
-- person as an HMAC of her id, the object by its id, no content.
CREATE TABLE IF NOT EXISTS memory.journal_outbox (
    id         uuid           PRIMARY KEY DEFAULT gen_random_uuid(),
    ref        text           NOT NULL CHECK (ref ~ '^[0-9a-f]{64}$'),
    kind       text           NOT NULL CHECK (kind IN ('erase', 'erase_subject')),
    object_ref text           NOT NULL CHECK (char_length(object_ref) <= 64),
    reason     text           NOT NULL CHECK (reason ~ '^[a-z][a-z0-9_]{0,63}$'),
    at         timestamptz(3) NOT NULL DEFAULT clock_timestamp()
);

GRANT INSERT (ref, kind, object_ref, reason) ON memory.journal_outbox TO memory_person;
GRANT SELECT, DELETE ON memory.journal_outbox TO memory_audit;
GRANT INSERT (row) ON memory.audit_outbox TO memory_audit, memory_lifecycle;

-- After a restore: erases again what the erasure journal lists, [{ref, object_ref, at}], and
-- answers how many rows were back. A person is found by the HMAC-SHA256 of her id under the
-- key whose two padded blocks come along. What is newer than the erasure stays.
CREATE OR REPLACE FUNCTION memory.replay(p_lines jsonb, p_inner bytea, p_outer bytea) RETURNS bigint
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
        -- The records of her earlier requests, which an erasure removes. That of her own
        -- erasure stays: without it, a repeated request would erase again.
        IF v.object_ref IN ('person', 'memory') THEN
            DELETE FROM memory.request r
             WHERE r.sub = v.sub AND r.created_at <= v.at
               AND (v.object_ref = 'person' OR r.route <> 'POST /api/me/data/memory/erase');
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

REVOKE ALL ON FUNCTION memory.replay(jsonb, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION memory.replay(jsonb, bytea, bytea) TO memory_audit, memory_lifecycle;
