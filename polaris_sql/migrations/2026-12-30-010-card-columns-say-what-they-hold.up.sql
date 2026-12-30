-- 2026-12-30-010: what the two key columns of CardPersonalization hold, from card profile
-- version 2. The words only: no table, column, constraint, grant or row changes.
--
-- phase: expand. Two comments replaced and one added.

COMMENT ON TABLE CardPersonalization IS
  'P4.3: the audit-of-record for personalization, the moment a record becomes an object in '
  'somebody''s pocket. An audit-of-record instance, append-only via '
  'reject_audit_modification. Holds two PUBLIC keys in full: the key the card object names, '
  'because the authority must verify a later presentation and a fingerprint cannot, and the '
  'authority''s reading key the card was loaded with, because the authority reads with its '
  'private half which PIN an answer was made with. No private key is recorded in any '
  'form, because the card generates its own and exports only the public halves. '
  'See docs/design/card-profile.md.';
COMMENT ON COLUMN CardPersonalization.normal_public_key IS
  'The key the card object names. From profile version 2 the card signs with it in identified '
  'mode, under either PIN; in key mode it signs with a key made for the reader''s scope. In a '
  'version 1 row, the card signed with it under the normal PIN only.';
COMMENT ON COLUMN CardPersonalization.duress_public_key IS
  'From profile version 2, the authority''s public reading key this card was loaded with: every '
  'answer the card makes seals which PIN was used to it. EVERY card has one, whether or not the '
  'holder enrolls a duress PIN, so it says nothing about the holder. In a version 1 row, the '
  'card''s second key.';
