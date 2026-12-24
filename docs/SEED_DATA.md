# The sample data

What [`04_data.sql`](../polaris_sql/04_data.sql) and [`10_auth.sql`](../polaris_sql/10_auth.sql)
put in a new database. Those two files are the source; this page is the map.

[`00_load_all.sql`](../polaris_sql/00_load_all.sql), which the Docker init runs, goes on
to run [`08_tests.sql`](../polaris_sql/08_tests.sql). The tests write rows of their
own and keep them, so a database built that way holds more than this page lists (12 individuals
and 7 tokens), and Maria's T2 ends `LOST`.

## Individuals (8)

| ID | Legal name | Born | Jurisdiction | Enrollment | Token |
|---|---|---|---|---|---|
| 1 | Adrian Vasquez | 2005-03-12 | US-PA | ENROLLED | T1 |
| 2 | Maria Santos | 1988-07-22 | US-CA | ENROLLED | T2 |
| 3 | James Chen | 1972-11-04 | US-NY | ENROLLED | T3 |
| 4 | Priya Patel | 1995-05-18 | US-TX | ENROLLED | T4 |
| 5 | David Okafor | 1981-09-07 | US-FL | LAPSED | T5 |
| 6 | Newborn Sample | 2026-04-15 | US-PA | NOT_ENROLLED | none |
| 7 | Exempt Sample | 1955-03-20 | US-CA | EXEMPT | none |
| 8 | Lapsed Sample | 1980-08-12 | US-NY | LAPSED | none |

There are 9 enrollment status events. Newborn Sample has none and reads as `NOT_ENROLLED`.

## Agencies (6)

| ID | Name | Type | Jurisdiction | Level | Algorithm grants |
|---|---|---|---|---|---|
| 1 | US National Identity Service | FEDERAL | US | 5 | ML-DSA-65 and ML-DSA-87 BOTH, SLH-DSA-128s ISSUE |
| 2 | Pennsylvania Identity Bureau | STATE | US-PA | 5 | ML-DSA-65 BOTH |
| 3 | California Identity Office | STATE | US-CA | 5 | ML-DSA-65 BOTH, ML-DSA-87 ISSUE |
| 4 | Transportation Security Admin | FEDERAL | US | 4 | ML-DSA-65 and ML-DSA-87 VERIFY |
| 5 | First National Bank | PRIVATE | US | 2 | ML-DSA-65 VERIFY |
| 6 | Allegheny County Health Auth. | COUNTY | US-PA | 3 | none |

## Algorithms (6)

| ID | Name | Standard | Note |
|---|---|---|---|
| 1 | ML-DSA-65 | FIPS 204 | the default signer |
| 2 | ML-DSA-87 | FIPS 204 | |
| 3 | SLH-DSA-128s | FIPS 205 | registry row; no signer is wired |
| 4 | SLH-DSA-256s | FIPS 205 | registry row; no signer is wired |
| 5 | ECDSA-P256 | FIPS 186-4 (legacy) | deprecation date 2027-12-31 |
| 6 | Falcon-padded-1024 | FIPS 206 (in development) | experimental |

## Verification contexts (7)

`BANKING` (1), `EMPLOYMENT` (2), `HEALTHCARE` (3), `TRAVEL` (4), `VOTING` (5),
`MOTOR_VEHICLE` (6), `GOVERNMENT_BENEFITS` (7). `HEALTHCARE` and `TRAVEL` require a biometric.

## Operator accounts (3)

| Username | Role | Password |
|---|---|---|
| `admin` | admin | `Admin@123!` |
| `operator` | operator | `Operator@123!` |
| `auditor` | auditor | `Auditor@123!` |

These passwords are public. With `POLARIS_ENV=production`, the Docker init disables the three
accounts, removes the duress code below and sets the minimum anonymity set of a zero-knowledge
epoch to 20. The sample sets it to 1.

## Tokens (5)

| Token | Holder | Status | Algorithm | Biometric | Issuer |
|---|---|---|---|---|---|
| T1 | Adrian Vasquez | RESERVE | ML-DSA-65 | NONE | Pennsylvania (2) |
| T2 | Maria Santos | ACTIVE | ML-DSA-65 | IRIS | California (3) |
| T3 | James Chen | ACTIVE | ML-DSA-87 | FINGERPRINT | National (1) |
| T4 | Priya Patel | ACTIVE | SLH-DSA-128s | FACE | National (1) |
| T5 | David Okafor | REVOKED | ML-DSA-65 | NONE | National (1) |

Each token has one signature row, which holds a placeholder in place of a signature. T2 has a
duress code enrolled: `911911`.

Permissions (11):

- T2: BANKING, EMPLOYMENT, HEALTHCARE, GOVERNMENT_BENEFITS
- T3: BANKING, EMPLOYMENT, TRAVEL (`FULL`), MOTOR_VEHICLE
- T4: BANKING, EMPLOYMENT, GOVERNMENT_BENEFITS (`FULL`)

Also seeded: 9 lifecycle events; 5 device bindings (two for T2, two for T3, one for T4); and one
revocation entry, for T5.

## Verification events (8)

| # | Date | Token | Requesting agency | Context | Outcome | Disclosure |
|---|---|---|---|---|---|---|
| 1 | 2026-03-02 | not stored | Bank (5) | BANKING | SUCCESS | ZERO_KNOWLEDGE |
| 2 | 2026-03-05 | T2 | National (1) | EMPLOYMENT | SUCCESS | SELECTIVE |
| 3 | 2026-03-08 | not stored | Bank (5) | BANKING | SUCCESS | ZERO_KNOWLEDGE |
| 4 | 2026-03-12 | T3 | TSA (4) | TRAVEL | SUCCESS | FULL |
| 5 | 2026-03-15 | T3 | Bank (5) | BANKING | SUCCESS | SELECTIVE |
| 6 | 2026-03-18 | T4 | County Health (6) | GOVERNMENT_BENEFITS | SUCCESS | FULL |
| 7 | 2026-03-20 | not stored | Bank (5) | BANKING | SUCCESS | ZERO_KNOWLEDGE |
| 8 | 2026-03-22 | T4 | National (1) | EMPLOYMENT | FAILURE | SELECTIVE |

## Trust attestations (8)

Each is dated 2026-01-15, valid until 2035-01-15, and covers one context. Trust is not transitive.

| Attesting agency | Trusts tokens from | Context |
|---|---|---|
| TSA (4) | agencies 1, 2, 3 | TRAVEL |
| Bank (5) | agencies 1, 2, 3 | BANKING |
| National (1) | California (3) | EMPLOYMENT |
| County Health (6) | National (1) | GOVERNMENT_BENEFITS |

## Anchors, epoch, recovery and policy

- **Anchors (2):** T2 on `ALGORAND_PQ` and T4 on `HYPERLEDGER_INDY`, each in a batch of one.
  Neither batch is committed to a chain.
- **Zero-knowledge epoch (1):** three leaves (T2, T3, T4), valid 2026-02-10 to 2035-02-10, closed
  by `admin`.
- **Recovery request (1):** `PENDING` for David Okafor, filed by `operator` 50 hours before the
  load, with the 48-hour cool-down past. It records a biometric check, a sworn statement and a
  witness (California, co-signed by `auditor`).
- **Revocation limits (2):** 7.00% over 30 days for agency 1, and 3.00% for agency 6. Other
  agencies take the default, 5.00% over 30 days.
- **Retention (4):** 1825 days each for token lifecycle, enrollment, verification and
  authentication audit records.
- **Duress events:** none.
