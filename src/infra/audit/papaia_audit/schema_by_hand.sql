-- papaia-audit: the add-ons a request for erasure states as erased by hand
-- (docs/person-requests.md, "Erased by hand"). `python -m papaia_audit schema` runs it once,
-- as the database owner, in the transaction of schema.sql and after every other schema file,
-- when audit.person_request has no column erased_by_hand yet (a new store, or a store of an
-- earlier release).
--
-- Such a statement can let the run delete the account of the person, which nothing brings
-- back. So it is set only as the request is filed, by no later step, and the confirmation has
-- to name the same add-ons: a caller that does not know the statement, and so did not show
-- it to the confirming person, cannot confirm the request.

-- 1 to 16 names of add-ons, sorted, none twice; the empty list is a request without one.
CREATE FUNCTION audit.addon_names(p_names text[]) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(array_ndims(p_names), 1) = 1
       AND cardinality(p_names) <= 16
       AND NOT EXISTS (SELECT 1 FROM unnest(p_names) n
                       WHERE n IS NULL OR n !~ '^[a-z0-9][a-z0-9._-]{0,63}$')
       AND p_names = ARRAY(SELECT DISTINCT n COLLATE "C" FROM unnest(p_names) n ORDER BY 1);
$$;

-- Requests of an earlier release stated nothing.
ALTER TABLE audit.person_request
    ADD COLUMN erased_by_hand text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT person_request_by_hand CHECK (
        audit.addon_names(erased_by_hand)
        AND (operation = 'erase' OR cardinality(erased_by_hand) = 0));
GRANT SELECT (erased_by_hand) ON audit.person_request TO audit_read;

DROP FUNCTION audit.person_request_add(uuid, text, text, text, text, text, timestamptz, text);
CREATE FUNCTION audit.person_request_add(p_id uuid, p_operation text, p_sub text,
                                         p_transfer_to text, p_requested_by text,
                                         p_confirmed_by text, p_at timestamptz,
                                         p_canonical text, p_erased_by_hand text[])
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    v_alone boolean := p_requested_by = p_confirmed_by;
BEGIN
    IF v_alone <> audit.event_self_approved(p_canonical::jsonb) THEN
        RAISE EXCEPTION 'a request names a second person or a self-approval'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO audit.person_request (id, operation, sub, transfer_to, requested_by,
                                      confirmed_by, requested_at, self_approved,
                                      erased_by_hand)
    VALUES (p_id, p_operation, p_sub, p_transfer_to, p_requested_by, p_confirmed_by, p_at,
            v_alone, p_erased_by_hand);
    PERFORM audit.person_request_event(p_canonical, 'person_request_created', p_requested_by,
                                       p_id);
END
$$;

-- The checks of the decision itself stay in the function of the earlier files, which only
-- this one may call from now on.
ALTER FUNCTION audit.person_request_decide(uuid, text, text, timestamptz, bytea, text)
    RENAME TO person_request_decide_checked;
REVOKE ALL ON FUNCTION audit.person_request_decide_checked(uuid, text, text, timestamptz, bytea,
                                                           text) FROM PUBLIC, audit_hold;
CREATE FUNCTION audit.person_request_decide(p_id uuid, p_state text, p_by text,
                                            p_at timestamptz, p_key bytea, p_canonical text,
                                            p_erased_by_hand text[]) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_state = 'confirmed' AND EXISTS (
        SELECT 1 FROM audit.person_request r
        WHERE r.id = p_id AND r.erased_by_hand IS DISTINCT FROM p_erased_by_hand
    ) THEN
        RAISE EXCEPTION 'a confirmation names the add-ons the request states as erased by hand'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN audit.person_request_decide_checked(p_id, p_state, p_by, p_at, p_key, p_canonical);
END
$$;

REVOKE ALL ON FUNCTION audit.addon_names(text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.person_request_add(uuid, text, text, text, text, text,
                                                timestamptz, text, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit.person_request_decide(uuid, text, text, timestamptz, bytea, text,
                                                   text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit.person_request_add(uuid, text, text, text, text, text,
                                                   timestamptz, text, text[]) TO audit_hold;
GRANT EXECUTE ON FUNCTION audit.person_request_decide(uuid, text, text, timestamptz, bytea,
                                                      text, text[]) TO audit_hold;
