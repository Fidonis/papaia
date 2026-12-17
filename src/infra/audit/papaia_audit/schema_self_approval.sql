-- papaia-audit: self-approval while approvals.four_eyes is off (ADR 0047). `python -m
-- papaia_audit schema` runs it once, as the database owner, in the transaction of
-- schema.sql, after every other schema file, when audit.person_query has no column
-- self_approved yet (a new store, or a store of an earlier release).
--
-- Until now the store refused every decision by the person who asked: a person query,
-- a deletion lock, a recertification of one's own row and a request about a person
-- without an account always needed two persons. papaia-audit now lets one person decide
-- alone while the four-eyes setting of the installation is off. The store keeps its own
-- line: such a decision is possible only when papaia-audit says so explicitly, and it is
-- marked in the row (self_approved) and, where the store checks the event, in the event
-- (detail.selbstfreigabe). A decision by a second person is unchanged.

-- The checks that named two persons were created without names; they are found by what
-- they say and replaced by named ones that allow a marked self-approval.
DO $$
DECLARE
    v_constraint record;
BEGIN
    FOR v_constraint IN
        SELECT c.conrelid::regclass AS tab, c.conname
        FROM pg_catalog.pg_constraint c
        WHERE c.contype = 'c'
          AND c.conrelid IN ('audit.person_query'::regclass,
                             'audit.legal_hold_request'::regclass,
                             'audit.access_confirmation'::regclass,
                             'audit.person_request'::regclass,
                             'audit.legal_hold'::regclass)
          AND (pg_catalog.pg_get_constraintdef(c.oid) LIKE '%decided_by <> requested_by%'
               OR pg_catalog.pg_get_constraintdef(c.oid) LIKE '%requested_by <> confirmed_by%'
               OR pg_catalog.pg_get_constraintdef(c.oid) LIKE '%''person:''::text || confirmed_by%'
               OR pg_catalog.pg_get_constraintdef(c.oid) LIKE '%set_confirmed_by <> set_by%'
               OR pg_catalog.pg_get_constraintdef(c.oid) LIKE '%lift_confirmed_by <> lifted_by%')
    LOOP
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', v_constraint.tab,
                       v_constraint.conname);
    END LOOP;
END
$$;

ALTER TABLE audit.person_query ADD COLUMN self_approved boolean NOT NULL DEFAULT false;
ALTER TABLE audit.person_query ADD CONSTRAINT person_query_two_persons
    CHECK (state <> 'confirmed' OR decided_by <> requested_by OR self_approved);

ALTER TABLE audit.legal_hold_request ADD COLUMN self_approved boolean NOT NULL DEFAULT false;
ALTER TABLE audit.legal_hold_request ADD CONSTRAINT legal_hold_request_two_persons
    CHECK (state <> 'confirmed' OR decided_by <> requested_by OR self_approved);

ALTER TABLE audit.legal_hold ADD COLUMN set_self_approved boolean NOT NULL DEFAULT false;
ALTER TABLE audit.legal_hold ADD COLUMN lift_self_approved boolean NOT NULL DEFAULT false;
ALTER TABLE audit.legal_hold ADD CONSTRAINT legal_hold_set_two_persons
    CHECK (set_confirmed_by <> set_by OR set_self_approved);
ALTER TABLE audit.legal_hold ADD CONSTRAINT legal_hold_lift_two_persons
    CHECK (lift_confirmed_by IS NULL OR lift_confirmed_by <> lifted_by OR lift_self_approved);

ALTER TABLE audit.access_confirmation ADD COLUMN self_approved boolean NOT NULL DEFAULT false;
ALTER TABLE audit.access_confirmation ADD CONSTRAINT access_confirmation_two_persons
    CHECK (key <> 'person:' || confirmed_by OR self_approved);

ALTER TABLE audit.person_request ADD COLUMN self_approved boolean NOT NULL DEFAULT false;
ALTER TABLE audit.person_request ADD CONSTRAINT person_request_two_persons
    CHECK (requested_by <> confirmed_by OR self_approved);

-- Whether an event says that one person decided alone.
CREATE FUNCTION audit.event_self_approved(p_body jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(p_body -> 'detail' -> 'selbstfreigabe' = 'true'::jsonb, false);
$$;

-- Person queries: papaia-audit names a self-approval (p_self); only the requester's own
-- confirmation can be one, and only one named so is.
DROP FUNCTION audit.person_query_decide(uuid, text, text, timestamptz);
CREATE FUNCTION audit.person_query_decide(p_id uuid, p_state text, p_by text,
                                          p_at timestamptz, p_self boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_state NOT IN ('confirmed', 'rejected') THEN
        RAISE EXCEPTION 'invalid state' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF p_self AND (p_state <> 'confirmed' OR NOT EXISTS (
            SELECT 1 FROM audit.person_query q WHERE q.id = p_id AND q.requested_by = p_by)) THEN
        RAISE EXCEPTION 'only the requester confirms alone' USING ERRCODE = 'check_violation';
    END IF;
    UPDATE audit.person_query
        SET state = p_state, decided_by = p_by, decided_at = p_at, self_approved = p_self
        WHERE id = p_id AND state = 'open';
    RETURN FOUND;
END
$$;
REVOKE ALL ON FUNCTION audit.person_query_decide(uuid, text, text, timestamptz, boolean)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.person_query_decide(uuid, text, text, timestamptz, boolean)
    TO audit_ingest;

-- Recertification: one's own row only as a named self-approval.
DROP FUNCTION audit.access_confirmation_add(text, text, text, timestamptz);
CREATE FUNCTION audit.access_confirmation_add(p_key text, p_digest text, p_by text,
                                              p_at timestamptz, p_self boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_self AND p_key <> 'person:' || p_by THEN
        RAISE EXCEPTION 'only one''s own row is confirmed alone' USING ERRCODE = 'check_violation';
    END IF;
    INSERT INTO audit.access_confirmation (key, digest, confirmed_by, confirmed_at,
                                           self_approved)
    VALUES (p_key, p_digest, p_by, p_at, p_self);
END
$$;
REVOKE ALL ON FUNCTION audit.access_confirmation_add(text, text, text, timestamptz, boolean)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.access_confirmation_add(text, text, text, timestamptz, boolean)
    TO audit_ingest;

-- The deletion lock: the person who asked confirms only with an event that names the
-- self-approval (legal_hold_confirm is the only way to the lock); the lock records it.
-- Same signatures, so the grants stay.
CREATE OR REPLACE FUNCTION audit.legal_hold_set(p_id uuid, p_sub text, p_reason text,
                                                p_by text, p_confirmed_by text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO audit.legal_hold (id, sub, reason, set_by, set_confirmed_by, set_at,
                                  set_self_approved)
    VALUES (p_id, p_sub, p_reason, p_by, p_confirmed_by, clock_timestamp(),
            p_by = p_confirmed_by);
$$;

CREATE OR REPLACE FUNCTION audit.legal_hold_lift(p_sub text, p_by text, p_confirmed_by text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE audit.legal_hold SET lifted_by = p_by, lift_confirmed_by = p_confirmed_by,
        lifted_at = clock_timestamp(), lift_self_approved = p_by = p_confirmed_by
        WHERE sub = p_sub AND lifted_at IS NULL;
    RETURN FOUND;
END
$$;

CREATE OR REPLACE FUNCTION audit.legal_hold_confirm(p_id uuid, p_by text, p_at timestamptz,
                                                    p_canonical text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_request audit.legal_hold_request%ROWTYPE;
    v_body    jsonb := p_canonical::jsonb;
    v_alone   boolean;
BEGIN
    SELECT * INTO v_request FROM audit.legal_hold_request r
        WHERE r.id = p_id AND r.state = 'open' FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    v_alone := v_request.requested_by = p_by;
    IF v_alone <> audit.event_self_approved(v_body) THEN
        RAISE EXCEPTION 'a deletion lock needs a second person or a named self-approval'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF greatest(p_at, clock_timestamp()) >= v_request.requested_at + interval '24 hours' THEN
        RETURN false;
    END IF;
    IF NOT (v_body ->> 'writer' = 'papaia-audit/hold'
            AND v_body ->> 'event' = CASE v_request.action WHEN 'set' THEN 'legal_hold_set'
                                                            ELSE 'legal_hold_lifted' END
            AND v_body ->> 'result' = 'allowed'
            AND v_body ->> 'sub' = p_by
            AND v_body -> 'object_ref' ->> 'type' = 'person'
            AND v_body -> 'object_ref' ->> 'id' = v_request.sub)
    THEN
        RAISE EXCEPTION 'not the event of this confirmation' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF v_request.action = 'set' THEN
        IF EXISTS (SELECT 1 FROM audit.legal_hold h
                   WHERE h.sub = v_request.sub AND h.lifted_at IS NULL) THEN
            RETURN false;
        END IF;
        PERFORM audit.legal_hold_set(v_request.id, v_request.sub, v_request.reason,
                                     v_request.requested_by, p_by);
    ELSIF NOT audit.legal_hold_lift(v_request.sub, v_request.requested_by, p_by) THEN
        RETURN false;
    END IF;
    UPDATE audit.legal_hold_request
        SET state = 'confirmed', decided_by = p_by, decided_at = p_at, self_approved = v_alone
        WHERE id = p_id;
    PERFORM audit.append('papaia-audit', p_canonical);
    RETURN true;
END
$$;

-- Requests about a person without an account: the host names the same person as
-- requesting and confirming only with an event that names the self-approval; that
-- person then confirms the own request. Same signatures, so the grants stay.
CREATE OR REPLACE FUNCTION audit.person_request_add(p_id uuid, p_operation text, p_sub text,
                                                    p_transfer_to text, p_requested_by text,
                                                    p_confirmed_by text, p_at timestamptz,
                                                    p_canonical text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_alone boolean := p_requested_by = p_confirmed_by;
BEGIN
    IF v_alone <> audit.event_self_approved(p_canonical::jsonb) THEN
        RAISE EXCEPTION 'a request names a second person or a self-approval'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO audit.person_request (id, operation, sub, transfer_to, requested_by,
                                      confirmed_by, requested_at, self_approved)
    VALUES (p_id, p_operation, p_sub, p_transfer_to, p_requested_by, p_confirmed_by, p_at,
            v_alone);
    PERFORM audit.person_request_event(p_canonical, 'person_request_created', p_requested_by,
                                       p_id);
END
$$;

CREATE OR REPLACE FUNCTION audit.person_request_decide(p_id uuid, p_state text, p_by text,
                                                       p_at timestamptz, p_key bytea,
                                                       p_canonical text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_request audit.person_request%ROWTYPE;
BEGIN
    SELECT * INTO v_request FROM audit.person_request r
        WHERE r.id = p_id AND r.state = 'open' FOR UPDATE;
    IF NOT FOUND
       OR greatest(p_at, clock_timestamp()) >= v_request.requested_at + interval '7 days' THEN
        RETURN false;
    END IF;
    IF p_state = 'confirmed' THEN
        IF p_by <> v_request.confirmed_by
           OR (p_by = v_request.requested_by AND NOT (
                   v_request.self_approved
                   AND audit.event_self_approved(p_canonical::jsonb))) THEN
            RAISE EXCEPTION 'a request is confirmed by the person it names to confirm'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        IF (p_key IS NOT NULL) <> (v_request.operation = 'export') THEN
            RAISE EXCEPTION 'an export, and only an export, carries an archive key'
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF p_state = 'rejected' THEN
        IF p_by NOT IN (v_request.confirmed_by, v_request.requested_by) OR p_key IS NOT NULL THEN
            RAISE EXCEPTION 'a request is rejected by one of its two persons'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
    ELSE
        RAISE EXCEPTION 'a request is confirmed or rejected' USING ERRCODE = 'check_violation';
    END IF;
    UPDATE audit.person_request
        SET state = p_state, decided_by = p_by, decided_at = p_at, archive_key = p_key
        WHERE id = p_id;
    PERFORM audit.person_request_event(p_canonical, 'person_request_' || p_state, p_by, p_id);
    RETURN true;
END
$$;
