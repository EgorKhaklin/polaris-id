# The operator console: how it is organized and how it looks

**Reader:** anyone changing a page of the operator console, or judging whether it shows Polaris
as it is. **Job:** say what the console is for, how it is organized and why, what it looks like,
and which rules every page keeps.

Decided 2026-10-01 at the owner's direction: the console is organized around the system Polaris
is now, not around the use cases it was built from. Decided 2026-12-24 by the owner: the look is
the one named the Night Office, and the logo is the sun. The gold and blue disc is no longer used.

## Who it serves

- **An evaluator** who has never seen Polaris: the first ten minutes (sign in, issue a credential,
  verify it, revoke it, see the verdict change) explain themselves and claim nothing the
  [readiness ledger](../PRODUCTION-READINESS.md) does not.
- **An operator** at an authority: find a person or credential, act on it, see the consequence
  before an irreversible step, work from a queue.
- **An auditor or reviewer**: read the policy in force, the logs, and the role gates, without any
  write path.

## Where things are

| Group | Pages | Roles |
|---|---|---|
| (first) | Overview: what needs a hand, what the system can sign with, how much there is, what happened last | all |
| Records | Credentials, People, Authorities | all; edits admin |
| Work | Issue a credential, Activate a reserve, Revoke, Recovery, Bind a device, Migrate an algorithm | admin, operator |
| Transparency | Verification log, Anchor batches, Zero-knowledge epochs, Federation | all; recording a verification admin, operator |
| Oversight | Athena, Atlas | all |
| Oversight | Warrant audit, the signals queue, SQL console | admin, auditor |

A credential's own page offers the actions that credential admits, and a person's page shows that
person's credentials. Before a session there are the first page, the walkthrough, the sign-in and
its second step.

Governance is read-only in the console. Keys, quotas, discretion bounds, retention and
relying-party registration are the schema owner's acts through the CLI; the console runs as
`polaris_app` and gains no write path by showing them.

## The look

- **One picture, then a dark workroom.** The sign-in is one candlelit picture from the project's
  site, the first page another. Behind them the Overview has the archive at its head in the dark
  theme, the page of one credential or one person shows the card, and no other page has a picture.
  Ink on black; in the light theme, ink on paper.
- **Logo.** The sun, `static/brand/polaris-mark.webp`, byte for byte the site's `mark.webp`: gold on
  a dark ground, ink on a light one (the class `mark`). It is never redrawn and never moves. The
  Khaklin Technologies lockup stands small at the foot of the menu.
- **Type.** Cinzel for the POLARIS wordmark, headings, the menu's group names, the Overview's one
  sentence and a record's name, never for a button or a column of figures. Inter for everything a
  person reads or types. JetBrains Mono for identifiers, hashes and instants. Text is 15px, second
  lines 14px, nothing under 13px.
- **Color.** Gold is lit where something is alive or asks for a hand: a credential in force, the
  place you stand in the menu or a row of tabs, and the button a page is for. A page has one gold
  button at most. Copper asks for care, red is a refusal or an end. No state is told by color
  alone: each has a sign and a word.
- **Hairlines, not boxes.** Parts are set apart by a line and by space. No cards, shadows, glows or
  gauges.
- **Themes.** Dark and light. The setting of the viewer's computer decides, and a choice made in the
  console is kept in that browser. The sign-in is always dark.
- **Motion.** Nothing moves by itself. What answers a pointer is brief, and none of it runs under
  `prefers-reduced-motion`.
- **Where it is written.** `polaris_web/static/polaris.css` holds the tokens of both themes, the
  frame and every part a page is built from. `night.css` holds the pages with a layout of their own:
  the first page, the walkthrough, the sign-in, the Overview, and one record (a credential, a
  person, a timeline). `atlas.css` holds the Atlas and Athena. `templates/_ui.html` holds the macros
  for the same parts. The first token block is the one the site's `tokens.css` mirrors
  (`check_site_tokens_match_app`).
- **Third-party assets** are self-hosted and unmodified, with their sources, licenses and SHA-256
  in `polaris_web/static/vendor/VENDOR.md`: Inter, JetBrains Mono, Cinzel (OFL), Lucide icons (ISC,
  a sprite built by `scripts/polaris-vendor-icons.py`), MapLibre GL JS (BSD-3-Clause).

## Rules every page keeps

- **Plain words.** The title names the page, the line under it says what the page is for, and a
  button says what it does. No use-case number is a heading. A raw code value stands in a `title`
  attribute, if anywhere.
- **Nothing is chosen for the person.** Where a form records what happened or what somebody is (how a
  biometric was taken, where a credential may be checked, the outcome of a check, the reason for a
  revocation, the kind of a device, the type and level of an authority), the field starts at "Choose"
  and the browser asks for it. The issue form comes back as it was typed when the server refuses it.
- **A date is read, not only a status.** An expiry is not written back to the status, so a credential
  past its date says "Past its expiry" beside its status, and nothing about it is lit as active
  (`_ui.html`'s `credential_state()`, wherever a credential's status is shown).
- **What needs a person is in sight.** It is never folded away. Reference material and long lists of
  what is over may be.
- **CSP C5:** no inline script; behavior lives in `static/*.js` loaded with `defer` (the theme
  script loads first, before paint). The records and their forms work without scripts. The Atlas,
  Athena's lookups and a security key need them.
- **Roles:** a navigation entry is shown only to the roles its route admits.
- **An operator's work pages never name the duress mechanism.** The signals queue and its entry exist
  for admin and auditor only. Athena's rules and the walkthrough do name it.
- **Honest labels:** outside production every page carries the small mark "Test system". The foot of
  every signed-in page names the signing algorithm in force, or says that signing is a development
  placeholder and not a signature.
- **Population scale** ([record 008](../../lab/strategy/008-population-scale.md)): a page costs the
  same at any population. It reads a primary-key or unique lookup, a slice of an index under a
  `LIMIT`, an exact count the database keeps (`PopulationCount`), or a count capped where it stops
  and says "or more". A share says which slice it describes. An estimate is marked as one, and none
  is stretched over a window it did not read. Lists page by key, not by offset; an old page number
  answers only while its offset stays within 10,000 rows. A filter that an index does not serve
  reads a bounded window (the verification log: 20,000 events a page) and says how far it looked.
  A record's page shows the latest rows of whatever grows while the record lives, links the rest,
  and counts it up to a cap. Every foreign key between tables that grow with the population has an
  index on its referencing columns.
- **One record at a time.** An operation starts from one record: opened from that record's own
  page, or found by what the operator holds (`polaris_web/lookup.py`): a credential by its number,
  token value or card serial, a person by number or by the beginning of the name with the date of
  birth. No form lists a population. What the operator typed travels in a POST body and never in a
  URL; the page it leads to names the record by its number. A record another authority holds reads
  exactly as one that does not exist. Beside each operation, the page states the rule the database
  enforces, before the irreversible step.
- **Counts** go through `_ui.html`'s `figure()`: grouped digits, three figures and a scale word on
  the Overview (8.12 B), "+" on a capped count, and the full value or "or more" for a screen reader.
- **Every window.** At 390, 820, 1440 and 1920 pixels no table or number is cut and nothing scrolls
  sideways: a table that does not fit becomes readable rows (`.rows`). On a phone a control is at
  least 44 pixels high.
- **WCAG 2.2 AA** is the target. `scripts/polaris-accessibility-drill.sh` runs axe-core's A and AA
  rules on the console's pages in both themes; a green run is a floor, not conformance. Every
  text token clears 4.5:1 on every ground in both themes, every input border 3:1.
