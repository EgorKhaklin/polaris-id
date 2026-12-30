-- Reverts 2026-12-24-010. The application role holds INSERT on the whole of Agency again, by one grant on the
-- table and none on its columns. No row changes. The next --sync-objects of a release that carries this migration
-- narrows the right again (09_grants.sql).

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polaris_app') THEN
        REVOKE INSERT ON Agency FROM polaris_app;
        GRANT INSERT ON Agency TO polaris_app;
    END IF;
END$$;
