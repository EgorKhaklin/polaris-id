# How work is chosen

**Reader:** anyone who wants to change Polaris, or to know why a change was made. **Job:** the rule
that decides which work is done. It stands under [the constitution](../MISSION.md) and changes only
by a recorded decision of the maintainer, logged in the [CHANGELOG](../CHANGELOG.md). An authority that
changes its own copy decides there how work is chosen, within the constitution.

**A thing is finished when it works, a test shows it, and a person can see and run it.**

## What a change says

A change to what Polaris does says one of two things, in one sentence:

- **who needs it:** a person who holds an ID, an authority, somebody who checks an ID, or an
  implementation outside this project; or
- **what it repairs:** the promise that was broken, and where the promise is written.

A need is not enough by itself. A change that helps track people, match them between authorities,
force an ID on somebody or put money inside the ID is refused, whoever needs it and whichever reason
it names. The lab measures such attacks to find what lets them through, and builds none for use.

A change shows a test that fails without it. Elegance, completeness and symmetry are not reasons. An
idea with no such sentence goes to [`lab/`](../lab/README.md), where claims are tested, or is not
built.

Every change to what Polaris does names one of seven reasons:

| Name | The reason |
|---|---|
| EXT-INTEROP | A named outside wallet, verifier, client, test suite or protocol implementation needs it. |
| EXT-USER | A named person or organization outside the project needs it. |
| EXT-SECURITY | Somebody outside the project found a security problem. |
| CORE-BUG | Polaris breaks a promise it has published. The change cites the promise and the failing test. |
| THREAT-MODEL | A test shows an attacker named in the [threat model](design/threat-model.md) gaining something the design withholds. |
| STRATEGIC-BUILD | A written record in [`lab/strategy/`](../lab/strategy/) argues for it and says, before the work starts, what would prove it wrong. |
| BUILD | A person, an authority or somebody who checks an ID needs it, and it is built on test data within the limits below. |

Housekeeping (documents, dependency updates, refactoring, build scripts) needs no reason. It adds no
guarantee, changes no behavior and moves no version.

## What always gets the full review

Four kinds of change go through the full review:

- how keys and signatures are handled;
- a person's privacy;
- the rules the database enforces;
- a published format.

The full review is the test drills that break each control on purpose and a review that sets out to
refute the change. Where the change rests on new cryptography, a reader from outside the project
reviews it too, before any real person's data rests on it.

What is built under BUILD runs on test data, goes out in no published package and moves no version
until it has passed the full review, and all of it passes before any real person's data goes in.
BUILD admits no change to the constitution or to a published format, none in how keys and signatures
are handled, and none that takes privacy from a person or loosens a rule of the database.

A check is never loosened to let a change through. Invented evidence is prohibited. When the evidence
does not support a word, the word is weakened.

## What a version number means

A version number moves only for something that can be seen from outside: installation,
compatibility, security or a published format. The system and each published package carry their own
number. [RELEASING.md](RELEASING.md) says how a release is made.

`polaris-verify`, the verifier anyone can install, stands alone: it checks an ID without a database
or the rest of Polaris, and it does not start until it is told which cryptography to use.
