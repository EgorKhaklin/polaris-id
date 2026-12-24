# DEVNOTES/style.md

The house style for code and text in this repository. The full naming, layout and
testing conventions are in [docs/CONVENTIONS.md](../docs/CONVENTIONS.md).

## Prose

- **No em dashes.** Use a colon, a comma, parentheses or a new sentence. The
  `em-dash-block-new` pre-commit hook refuses a new one. `CHANGELOG.md` and the two
  verbatim records (`DEVNOTES/record.md`, `docs/operator/DR-DRILLS.md`) are exempt.
- **American English**, declarative and plain: "the function does X because Y".
- **Describe the change, not its significance.** "Adds an index" says more than a
  sentence about what the index means.
- **Claim no more than the code and its tests show.** `check_public_claims_honest` and
  `check_duress_claims_are_aware` refuse stronger wording on outward surfaces.
- **Name a class of system, not a country's system.**
  `check_no_named_reference_systems` enforces it.
- **Comment the why.** A comment belongs where a constraint or an invariant is not
  visible in the code.

## Quality bar

- Fix the cause. A change is complete when its tests and its documentation are in it.
- Read the code and search for what already exists before building.
- Run it before you hand it over.
- New behavior carries a test that fails without it. A new invariant carries a
  `check_*` with a detection test that fails on a broken fixture.
- Say in the pull request what the change does not do yet.

## Scope

One change, one purpose. Neighboring work goes in when the change needs it, or when it
is a small fix in the code you are already editing; name it in the pull request. What
the project does not take is listed in
[CONTRIBUTING.md](../CONTRIBUTING.md#what-will-not-be-accepted).
