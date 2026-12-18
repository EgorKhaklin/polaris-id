-- Reverts 2026-12-18-001: the Falcon-padded-1024 row's label returns to 'FIPS 206 (draft)', the
-- value 2026-10-06-001 wrote. Only a row carrying this migration's value is changed back.

UPDATE CryptographicAlgorithm
   SET nist_standard = 'FIPS 206 (draft)'
 WHERE name = 'Falcon-padded-1024' AND nist_standard = 'FIPS 206 (in development)';
