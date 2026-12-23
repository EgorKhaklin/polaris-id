# Two authorities, and a checker who trusts one and accepts the other's credential

**Reader:** anyone who wants to see a checker accept a credential from an identity authority it does not
know, because an authority it trusts vouches for that one. **Job:** three commands to run on your own
machine, what they show, and what they print.

You start two authorities and name them both. Each has its own signing key, made on your machine, and
its own database. One issues a test credential. The other learns the first one's public key, confirms
its fingerprint, and signs a statement: we trust this authority in banking. (The statement names the
context by its number, 1, and the script prints the word.) Then a checker who trusts only the second
authority, in a container with no network, is shown the first one's credential.

The checker accepts it, and refuses six variations, each with its own reason:

| Shown to the checker | Answer |
|---|---|
| the credential, as issued | accepted |
| a forged credential (one digit of its serial changed) | refused: the signature does not match the credential's serial |
| the credential after its issuer revoked it | refused: it is in the issuer's signed list of revocations |
| the credential presented for employment, not banking | refused: wrong context |
| a credential from an authority nobody vouched for | refused: unknown issuer |
| the credential after its issuer's key was marked compromised | refused: the issuer's key is not trusted |
| the credential and statement, with the checker's clock two days ahead | refused: the statement is out of date |

The signature on a credential covers its serial, and nothing else in the credential's file.

Then the same happens the other way round, with a statement of its own signed by the first authority.

Both authorities are yours, and the person on the credential is a test entry with no biometric type.
Every accept and refuse is decided by [`polaris-verify`](https://pypi.org/project/polaris-verify/)
1.0.0rc10, installed from PyPI by hash; [check.py](check.py) gives it the files and prints its answer in
words.

## What you need

- Docker, running, with Compose 2.24.4 or later. The two authorities together used about 450 MB of
  memory.
- `bash`, `python3` (3.9 or later), `curl` and `openssl`.
- Ports 9441 and 9442 free, and an internet connection for the build and for PyPI.
- A copy of this repository. Run the commands from its top folder.

## Run it

Choose two names, of up to 200 characters each: letters, digits, symbols and punctuation other than `"`, with
single spaces between words. If a name has a character it cannot have, the script says which one. The names
must differ, and a letter with its accent is the same letter in one character or in two:

```bash
bash lab/federation/two-authorities/two-authorities.sh "Harbor Identity Office" "Summit Identity Office"
```

The first run builds four container images. Building them took 15 and a half minutes on an Apple M2
laptop that was busy with other work. With the images built, the whole demonstration took between 51 and
100 seconds there. On a machine that already runs Polaris, the build replaces the images of the same
names: `polaris-app:prod`, `polaris-caddy:prod`, `polaris-pgbouncer:prod` and `polaris-postgres:prod`.

## What it prints

Fingerprints, dates and times will differ. This is the first direction, after the lines about building
and starting; the second prints the same with the names exchanged.

```text
[ 80s] 4/6 Summit Identity Office decides to trust Harbor Identity Office
  Harbor Identity Office issued test credential #12; no biometric type recorded
  Summit Identity Office received Harbor Identity Office's public key as a file. Compare the two fingerprints:
      read out by Harbor Identity Office, from its own key store:   8a6f21e6e7515715
      computed by Summit Identity Office, from the file it received: 8a6f21e6e7515715
  Summit Identity Office recorded the key and signed: we trust Harbor Identity Office in BANKING until 2027-03-23 (statement #12, signed)
  Later, Harbor Identity Office revoked the credential and published its signed list of revocations again
  Later, Summit Identity Office marked Harbor Identity Office's key compromised, as a rehearsal, and published its signed trust list again

[ 86s] 6/6 a checker with no network, who trusts one authority and is shown the other's credential

  polaris-verify 1.0.0rc10, signatures checked with cryptography; no route out of this container
  The trusted authority. What this checker trusts is the key, not the name:
    name "Summit Identity Office"
    key  fb3f7ce80b6f4c1cb9fafd28eb3182b2
  The issuer, whose key signed the credential:
    name "Harbor Identity Office"
    key  8a6f21e6e75157158e1667460fe65c2f

  ACCEPTED the credential, as issued
           signed by a key that the trusted authority vouches for in BANKING, and not on the issuer's list of revocations.

  REFUSED  a forged credential: one digit of its serial changed
           forged: the signature does not match the credential's serial.
           (polaris-verify: credential is not authentic)

  REFUSED  the same credential, after its issuer revoked it
           revoked: the issuer lists this credential in its signed list of revocations.
           (polaris-verify: credential is revoked in the issuer's published revocation feed)

  REFUSED  the same credential, presented in the wrong context
           wrong context: the trusted authority vouches for this issuer in BANKING, and it was presented in EMPLOYMENT.
           (polaris-verify: no trusted authority attests to this credential's issuer in this context with a signature by the attesting agency)

  REFUSED  a credential from an authority nobody vouched for
           unknown issuer: nobody this checker trusts vouches for the key that signed it.
           (polaris-verify: no trusted authority attests to this credential's issuer in this context with a signature by the attesting agency)

  REFUSED  the same credential, after its issuer's key was marked compromised
           the issuer's key is not trusted: the trusted authority lists that key as compromised. This is about the issuer's key, not about the person or the credential.
           (polaris-verify: the issuer key is listed COMPROMISED by a trusted trust list)

  REFUSED  the same credential and statement, with the checker's clock set two days ahead
           the statement is out of date: it was good until 2026-12-24T20:25:05Z, and this check is made at 2026-12-25T20:25:51Z.
           (polaris-verify: no trusted authority attests to this credential's issuer in this context with a signature by the attesting agency)
```

The two fingerprints are for you to compare. Between two real offices, the first is read out over a
channel the issuer controls, such as a phone call, so that a swapped file is noticed. The checker prints
each key's fingerprint too, 32 digits of it, and the first 16 are the ones compared here. That fingerprint
is what tells two authorities apart: names can look alike, and two authorities with one name still show two
keys.

The checker prints a name in quotation marks, on rows of its own, and at most the first 58 columns of it.

The command exits 0 when every answer came with the expected reason, 3 when one did not, 1 when a step
failed or the checker could not read a file, and 2 when something it needs is missing or a name cannot be
used.

## Change a file and ask again

Change any file in `lab/federation/two-authorities/out/checker/`, even by one character, and run only
the checker again, on the files as they now are:

```bash
bash lab/federation/two-authorities/two-authorities.sh --check
```

It marks every answer whose reason is no longer the expected one. The signed files are good for one day.

There are five kinds of file, in one folder for each direction: the one key the checker trusts, the
credential, the signed statement of trust, the signed trust list, and the signed list of revocations. The
two lists are there twice, and `-after` is the later one. The checker takes the office names it prints from
the statement and the trust list, once it has verified their signatures. Its own program is outside this
folder, in `out/polaris-verify/`.

One change to try: put the earlier list of revocations in place of the later one.

```bash
cp lab/federation/two-authorities/out/checker/b-trusts-a/revocations.json \
   lab/federation/two-authorities/out/checker/b-trusts-a/revocations-after.json
bash lab/federation/two-authorities/two-authorities.sh --check
```

The revoked credential is now accepted, the answer is marked, and the command exits 3:

```text
  ACCEPTED the same credential, after its issuer revoked it
           signed by a key that the trusted authority vouches for in BANKING, and not on the issuer's list of revocations.
           NOT EXPECTED: the answer here should be: refused, revoked.
```

A checker goes by the signed list it was given, and each list is good for one day.

Two entries in the signed statement and the signed lists, `max_window_seconds` and `digest_construction`,
are notes for the reader. Their signatures leave them out and the checker does not use them, so changing
one changes no answer.

## What each operator does

The script takes these steps for you. Each one is an operator command, a form in the operator console
or an API route. `polaris-key-event.sh` and `polaris-create-operator.sh` are in
[`scripts/`](../../../scripts/README.md). To run either one by hand, put the demonstration's settings in
front of it, and give `polaris-create-operator.sh` the option `--target=docker-stack`. This reads the first
authority's key from its running app, and the answer ends with
`is already registered and active; nothing to do`:

```bash
COMPOSE_PROJECT_NAME=two-auth-a POLARIS_DOMAIN=localhost POLARIS_ENV_FILE= POLARIS_COMPOSE_EXTRA= \
  bash scripts/polaris-key-event.sh register 1 --current
```

This gives the first authority a second administrator, and asks for the password:

```bash
COMPOSE_PROJECT_NAME=two-auth-a POLARIS_DOMAIN=localhost POLARIS_ENV_FILE= POLARIS_COMPOSE_EXTRA= \
  bash scripts/polaris-create-operator.sh --target=docker-stack --username second.administrator \
  --role admin --reason "a second administrator of a test authority"
```

`COMPOSE_PROJECT_NAME` chooses the authority: `two-auth-a` is the first and `two-auth-b` the second. Without
it, both scripts address an ordinary installation of Polaris on this machine. Without
`--target=docker-stack`, `polaris-create-operator.sh` addresses the PostgreSQL server at `localhost`. The two
empty settings keep an installation's configuration out.

`polaris-generate-secrets.sh` takes none of these settings. It writes into the copy of the repository it is
in, so the script runs one copy of it in `out/a/` and one in `out/b/`. The console and the API of each
authority are at the address the script printed.

| Step | Who | How |
|---|---|---|
| Make the signing key and passwords | each authority | `polaris-generate-secrets.sh` |
| Create an administrator | each authority | `polaris-create-operator.sh` |
| Name the authority | each authority | console, `/agencies/1/edit` |
| Register its own key | each authority | `polaris-key-event.sh register 1 --current` |
| Issue the test credential | the issuer | console, `/uc1/issue` |
| Hand over the public key, and read out its fingerprint | the issuer | `custody.py public-key` and `custody.py describe`, in the app container |
| Compare the fingerprints, then record the authority and its key | the one deciding to trust | console, `/agencies/new`, then `polaris-key-event.sh register` |
| Sign the statement of trust, for one context | the one deciding to trust | `POST /api/federation/attest` |
| Revoke the credential, with a second authority co-signing | the issuer | console, `/uc8/revoke` |
| Mark the issuer's key compromised (a rehearsal) | the one deciding to trust | `polaris-key-event.sh compromise` |

## Stop it

```bash
bash lab/federation/two-authorities/two-authorities.sh --down
```

The containers start again with Docker until you run `--down`. If the run does not end as expected after an
authority was started, it prints this command.

`--down` stops both authorities and deletes their databases, keys, passwords and files. Docker's build cache
and six container images stay, so that the next run is quick: `polaris-app:prod`, `polaris-caddy:prod`,
`polaris-pgbouncer:prod`, `polaris-postgres:prod`, `redis:8-alpine` and `python:3.12-slim-bookworm`. The
last two are pinned by digest, and `docker image ls` can list them without a tag.

## The files here

- [two-authorities.sh](two-authorities.sh): the three commands above.
- [console.py](console.py): the steps an administrator takes in the console, as web requests.
- [check.py](check.py): the checker, and the seven cases.
- [stack.yml](stack.yml): what differs from the production setup so that two can run side by side.
- [test_two_authorities.py](test_two_authorities.py): tests of the script and the checker, with no Docker
  and no network.

The rules behind the statements and lists are in the
[wire specification](../../../docs/reference/WIRE-SPEC.md), and the reasons for this shape are in
[federation topology](../../../docs/design/federation-topology.md).
