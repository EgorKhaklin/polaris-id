-- 2026-12-18-001: the Falcon-padded-1024 row names FIPS 206 as in development.
--
-- 2026-10-06-001 registered the row with nist_standard 'FIPS 206 (draft)'. NIST's post-quantum
-- standardization page names the standard 'FIPS 206 (in development)'. The row now says that,
-- the value 04_data.sql seeds on a fresh install, where this statement changes nothing. Only the
-- label changes: the algorithm, its sizes and every signature recorded under it are untouched,
-- and no code branches on the label.
--
-- phase: expand. One value of one row; no table, column or constraint changes.

UPDATE CryptographicAlgorithm
   SET nist_standard = 'FIPS 206 (in development)'
 WHERE name = 'Falcon-padded-1024' AND nist_standard = 'FIPS 206 (draft)';
