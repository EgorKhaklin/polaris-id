-- Reverts 2026-12-30-010: the comments return to the words of 2026-09-10-013.

COMMENT ON TABLE CardPersonalization IS
  'P4.3: the audit-of-record for personalization, the moment a record becomes an object in '
  'somebody''s pocket. The 15th audit-of-record instance, append-only via '
  'reject_audit_modification. Holds both slot PUBLIC keys in full because the authority must '
  'verify a later presentation and a fingerprint cannot; every card carries both slots so the '
  'duress key''s presence says nothing about the holder. No private key is recorded in any '
  'form, because the card generates its own and exports only the public halves. '
  'See docs/design/card-profile.md.';
COMMENT ON COLUMN CardPersonalization.duress_public_key IS
  'The duress slot, present on EVERY card whether or not the holder enrolls a duress PIN. If '
  'it were only present when wanted, its presence would be a fact about the holder.';
COMMENT ON COLUMN CardPersonalization.normal_public_key IS NULL;
