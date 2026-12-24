-- 2026-12-24-010: an authority is created without a key.
--
-- The application role inserts the four columns of Agency the product writes when it creates an authority
-- (name, agency_type, jurisdiction, authorization_level) and no other. agency_id comes from its sequence.
-- signing_public_key_hex is set on an authority that stands: by the owner (`polaris key-register`), or by an
-- UPDATE that enforce_agency_key_registered holds to the key register.
--
-- No row changes. An authority whose current key the register does not hold as registered keeps it: an UPDATE by
-- the owner leaves no register entry (docs/operator/KEY-CEREMONY.md), and nothing in the database tells whose key
-- it is. The migration names each such authority in a warning, which the runner prints, and the operator settles
-- it as that page says. It names them by number: a name is the text of whoever wrote the row. The lock lets the
-- writes to Agency under way finish and holds later ones until the new rights stand, so the list leaves none out.
--
-- phase: expand. No table or column changes, and the previous release's code inserts these four columns and no
-- other. The canonical copy of the rights is in 09_grants.sql. REVERSIBLE. Idempotent.

DO $$
DECLARE
    v_unregistered TEXT;
BEGIN
    LOCK TABLE Agency IN SHARE MODE;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
        REVOKE INSERT ON Agency FROM polaris_app;
        GRANT INSERT (name, agency_type, jurisdiction, authorization_level) ON Agency TO polaris_app;
    END IF;
    v_unregistered := (SELECT string_agg(a.agency_id::text, ', ' ORDER BY a.agency_id)
                         FROM Agency a
                        WHERE a.signing_public_key_hex <> ''
                          AND NOT EXISTS (SELECT 1 FROM AuthorityKeyEvent e
                                           WHERE e.agency_id = a.agency_id
                                             AND e.public_key_hex = lower(a.signing_public_key_hex)
                                             AND e.event = 'registered'));
    IF v_unregistered IS NOT NULL THEN
        RAISE WARNING 'the key register holds no registration of the current signing key of agency %; docs/operator/KEY-CEREMONY.md, "Per-agency signing keys", says what to do',
            v_unregistered;
    END IF;
END$$;
