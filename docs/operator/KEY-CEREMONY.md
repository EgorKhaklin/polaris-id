# KEY-CEREMONY.md: the issuer signing key, its custody, and its rotation

**Reader:** the operator who holds the issuer's signing key, and the
witnesses to its ceremony. **Job:** how the key is created under each
custody driver, where it lives, who may touch it, and how it is rotated.

Polaris credentials are signed by one kind of long-lived private key: the
issuer's ML-DSA-65 (FIPS 204) token-signing key, one per agency where agencies
have their own (below). Every token's `TokenSignature` is produced by it, and the
public key is stored WITH each signature, so verification is self-contained and
survives rotation. Epoch anchors are hash-chained, not signed. An instance that
offers wallet copies holds a second kind, an ES256 key per agency that signs those
copies and nothing else ([Wallet-copy keys](#wallet-copy-keys-es256)). This page is
how each is created, where it lives, and how it is replaced.

## Custody drivers

The app talks to the key through one interface (`polaris_web/custody.py`):
`public_key()` and `sign(digest)`, raw ML-DSA-65 bytes both ways. The two-witness
verification (liboqs and OpenSSL must agree) sees identical bytes whichever
driver signed, and checks every signature before it is stored. The mdoc issuer
signature uses `sign_message(message)`, the same pure ML-DSA over a COSE
`Sig_structure` itself rather than a digest (COSE -49, RFC 9964); AWS KMS takes at
most 4,096 bytes as `RAW`, so the `awskms` driver sends a longer message as its
FIPS 204 mu (`EXTERNAL_MU`).

| Driver | `POLARIS_CUSTODY_DRIVER` | The private key is | Use when |
|---|---|---|---|
| file | `file` (default when `POLARIS_PQC_SIGNING_KEY_FILE` is set) | a JSON file, mode 0644 inside the 0700 secrets directory ([below](#file)), in process memory while signing | development; small deployments that accept a file on disk |
| pkcs11 | `pkcs11` | inside a PKCS#11 v3.2 token, non-extractable; signing is `CKM_ML_DSA` in the token | an HSM (or a software token such as Kryoptic); on-premises authorities |
| awskms | `awskms` | inside AWS KMS (`KeySpec ML_DSA_65`); signing is `Sign` with `ML_DSA_SHAKE_256` | AWS-hosted authorities |

With no driver configured, real ML-DSA signing falls back to a fresh key for every signature, for
development only: under `POLARIS_ENV=production` the application refuses to start without a key
that loads, and the signer refuses to sign. Nothing such an instance signs verifies against an
anchor, and every verifier refuses its stapled status assertions, because each is signed by a
different key from the credential's. That is the fallback working, not a fault: configure a driver
to sign under one key.

Secrets never travel through environment: the PKCS#11 PIN is read from
`POLARIS_CUSTODY_PKCS11_PIN_FILE` and the app refuses to start if
`POLARIS_CUSTODY_PKCS11_PIN` is set; KMS credentials come from the instance
role or a mounted credentials file. `python custody.py describe` and
`scripts/polaris-pqc-status.sh` show the driver, key id, and public-key
fingerprint. `/api/health` reports the driver and the fingerprint under
`custody`, never the key id: it answers without authentication.

## The ceremony

A key ceremony is a witnessed procedure with a written record. Whichever
driver, the record holds: date, the people present (two at minimum), the
driver and key identifier, the public key hex and its fingerprint
(`sha3-256`, first 16 hex characters, as `polaris-pqc-status.sh` prints it),
where the public key was published, and, for the file driver, where the
sealed backup is.

The ceremony ends by registering the key in the authority key register, before the first
credential is issued under it:

    polaris key-register AGENCY_ID PUBLIC_KEY_HEX --effective-at <the ceremony's instant>

On the Docker stack the database answers only on the stack's network, so run the same statements
as the schema owner through the postgres container with
`scripts/polaris-key-event.sh register AGENCY_ID PUBLIC_KEY_HEX --effective-at <instant>` (it also
takes `retire` and `compromise`). Under the HA profile it writes through the `postgres` member, which has to be
the leader ([OPERATIONS.md](OPERATIONS.md#the-ha-profile-living-with-patroni) shows the leader and moves it).
When the key is the one the running app signs with, as on a fresh
install, `scripts/polaris-key-event.sh register AGENCY_ID --current` reads it from the app's own key
store and registers it as the authority's first key, effective from its first signature for the
authority (now, if it has signed nothing), so what it signed before the registration is authorized
too; run again, it extends that registration back over a signature made before it took effect. It
refuses everything after the first key, which this ceremony performs by name: another active key (a
rotation), a key retired or declared compromised (the script never registers one again), a later
key once the last one ended. `polaris key-register`, run as the schema owner, has no such refusal:
register only a key the ceremony minted, and never one retired or declared compromised.

Under real signing this is not optional. Every possession route (`/api/v1/verify`, the status
assertion, holder signing, the verifiable credential, the mdoc, sign-in) accepts a signature only
under a key its authority had registered at the instant the signature was made, and refuses one
whose key has no recorded history. The application role cannot add to the authority key register
(since 2026-09-27) or write a signature row directly (since 2026-10-04; `uc6_migrate_algorithm`,
a definer routine it may call, still inserts one from the bytes it is given); this refusal stays
so that a row that reaches the table another way is still not vouched for. A credential issued
before its key was registered is refused until the registration's `--effective-at` covers its
signing instant.

### file

```bash
cd /opt/polaris && sudo scripts/polaris-generate-secrets.sh      # writes polaris_web/secrets/polaris_signing_key (if missing)
sudo scripts/polaris-pqc-status.sh                                # custody: file  key=file:<fp>
```

The file is the key. It is mode 0644 inside the 0700 secrets directory: Compose mounts a file
secret with the source file's mode and owner, so the app, running as uid 1000, cannot read a 0600
file that another host user owns (measured on a Linux Docker Engine, 2026-10-14). On a Compose host
the private key's confidentiality therefore rests on that directory against other unprivileged
users on the host. Root and members of the `docker` group, which
[HARDENING.md](HARDENING.md#5-the-docker-daemon) calls root-equivalent, can read it, and the app,
which must read the key, reads it through the mount. The file driver refuses a key file that is
not a regular file or that group or others can write, and a key in a directory that group or
others can write without the sticky bit, where they could replace it. In a sticky directory such
as `/tmp` the entry must belong to root or to the app's user: anyone who can write there can
create the name before the key exists and keep what they planted. It checks the directory holding
the name and the one holding the file, which differ when the name is a symlink, as in a
Kubernetes secret mount, whose names the kubelet creates as root. The directories above these two
are not checked, so keep the key under a path only the deploy's owner and root can write. Read
bits are accepted: who can read the key is bounded by the 0700 secrets directory under Compose and
the pod's secret mount under Helm, not by the file's mode.
Back it up sealed (an encrypted
copy in two locations, under dual control) before the first token is issued; a lost file means a
rotation to a new key, and the old public key stays published until every credential it signed
has expired ([Rotation](#rotation)). Restrict the host per [`HARDENING.md`](HARDENING.md) (auditd watches
`polaris_web/secrets`).

### pkcs11

1. Initialise the token per the vendor's runbook (security-officer PIN, user
   PIN). Put the user PIN in `polaris_web/secrets/pkcs11_pin` (one line, 0600; the app
   reads it under the key file's checks above).
2. Generate the key INSIDE the token with the ceremony helper. It refuses to
   overwrite an existing label:
   ```bash
   python3 polaris_web/custody.py pkcs11-keygen \
     --module /path/to/vendor-pkcs11.so --token-label polaris \
     --pin-file polaris_web/secrets/pkcs11_pin --key-label polaris-issuer
   ```
   It prints the public key hex and fingerprint: that is the record.
3. Configure: `POLARIS_CUSTODY_DRIVER=pkcs11`, the module inside the container
   (the app image is built with `--build-arg POLARIS_CUSTODY_EXTRAS=1`, the
   vendor module and its client config mounted at `./custody/pkcs11/`), and
   layer `docker-compose.custody-pkcs11.yml` via `POLARIS_COMPOSE_EXTRA`.
4. Deploy and confirm `/api/health` (at the app's own address) reports
   `custody.driver = pkcs11` with the fingerprint from step 2, and
   `python custody.py describe` in the app container the token and key labels;
   issue one test token and verify it.

Backup is the HSM's own backup/cloning procedure (a key that only exists in
one device is a single point of failure, which is the HSM vendor's domain, not
Polaris's).

### awskms

1. Create the key: `aws kms create-key --key-spec ML_DSA_65 --key-usage SIGN_VERIFY`
   with a key policy that allows the app's role `kms:Sign`, `kms:GetPublicKey`,
   and `kms:DescribeKey`, and nobody `kms:ScheduleKeyDeletion` without a second
   approver. Record the key ARN.
2. `aws kms get-public-key --key-id <arn>` and record the public key (the
   driver derives the raw key from the returned SPKI; `polaris-pqc-status.sh`
   prints the fingerprint once configured).
3. Configure `POLARIS_CUSTODY_DRIVER=awskms`, `POLARIS_CUSTODY_AWSKMS_KEY_ID`,
   `POLARIS_CUSTODY_AWSKMS_REGION`; layer `docker-compose.custody-awskms.yml`.
   Prefer an instance role over static credentials.
4. Deploy and confirm `/api/health` (at the app's own address) shows the
   fingerprint, and `python custody.py describe` in the app container the key
   ARN; issue one test token.

Enable multi-region replication or a documented restore path in KMS; a deleted
KMS key cannot be recovered after its waiting period.

## The HSM-sole-signer profile

A production authority that wants the HSM to be the ONLY thing that can ever sign
sets `POLARIS_REQUIRE_HSM_SOLE_SIGNER=1`. The app then refuses to start (exit 2)
unless:

- `POLARIS_CUSTODY_DRIVER=pkcs11` (the HSM is the signer),
- `POLARIS_PQC_SIGNING_KEY_FILE` is **unset** — no file key sits in the
  environment as a latent fallback a flipped driver could use, and
- `POLARIS_USE_REAL_PQC=1` — the deterministic placeholder is not the HSM.
- `POLARIS_CREDENTIAL_COPY_KEYS_DIR` is **unset**: wallet-copy keys are files in
  this version, so a sole-signer deployment does not offer wallet copies.

It is a fail-closed boot guard: it makes the profile's intent true at startup
rather than discovering at first issuance that a file key or the placeholder was
quietly in the path. `custody.get_custody()` itself never falls back (an
unreachable token fails issuance loudly); this guard removes the one thing that
guard cannot see, a file key left in the environment. The boot refusal is tested
in `polaris_web/test_app.py` (`HsmSoleSignerBootTests`) and pinned by
`check_prod_fail_closed`.

## Per-agency signing keys (federation)

By default one signing key issues for every agency. To make each issuer's identity
cryptographically its own (roadmap PE.3b), give each agency its own key:

1. Perform a ceremony per agency and place its key file at
   `$POLARIS_AGENCY_KEYS_DIR/<agency_id>.json` (the same shape the file driver
   reads). Issuance signs a token with the key of the agency it is issued for; an
   agency with no key file falls back to the global key, so single-key deployments
   are unchanged.
2. Register each agency's public key so the app can bind and verify it:
   `polaris key-register <id> <hex>`, run as the schema owner, which appends the key to
   the authority's register and makes it current in one transaction. The application role
   cannot append key events (2026-09-27), so `key-register`, `key-retire` and
   `key-compromise` exit 3 under it. It creates an authority without a key, and since
   1.0.0-rc.57 an `UPDATE` by it cannot change an authority's key to one the register does not
   hold (or holds as retired or compromised); a plain `UPDATE Agency` works only as the schema
   owner, and leaves no register entry, so the trust list would serve a key with no history.
   The upgrade prints the number of each authority whose current key has no such entry
   (migration 2026-12-24-010). If the ceremony minted that key, register it. If not, register
   the key the ceremony did mint; it then takes its place.
3. Once registered, `/uc1/issue` REFUSES to issue a token for that agency whose real
   signature was produced by any other key, and `GET /api/tokens/<id>/verify`
   reports `issuer_authentic` — whether the token was signed by its issuing agency's
   registered key. Rotate an agency's key the same way as the global key (below):
   register the new key and retire the old one, which stays published until its
   tokens expire.

## Wallet-copy keys (ES256)

A wallet copy ([design](../design/oid4vci-issuer.md)) is an SD-JWT VC signed ES256,
because the wallets it is issued into verify nothing else, so it is a classical
credential. Its key is per agency and, in this version, a file:

- `$POLARIS_CREDENTIAL_COPY_KEYS_DIR/<agency_id>.key.pem`: the P-256 private key,
  PKCS#8, mode 0600;
- `$POLARIS_CREDENTIAL_COPY_KEYS_DIR/<agency_id>.chain.pem`: the leaf certificate
  first, then any intermediates. The trust anchor stays out; wallets and relying
  parties register it.

Generate the key where it will live and have the agency's CA issue the leaf for it,
with `digitalSignature`, without the CA flag or `keyCertSign`, and with the credential
issuer URL, `https://HOST/api/v1/oid4vci/<agency_id>`, as its one https URI subjectAltName for
that path. The endpoints read the issuer identifier from there: a leaf that names none, or two,
makes every endpoint of that agency answer `503`.
`polaris_web/credential_copy_keys.py` refuses anything else when it loads the key, and
checks the chain's validity window again at every use. A replaced pair is picked up
without a restart, so rotation is: issue the new leaf, replace both files, and keep the
old anchor registered while copies signed under it are unexpired.

A compromised wallet-copy key can sign copies that verify until the leaf expires or
relying parties drop its anchor. The status list narrows such a forgery and does not
prevent it (the design record says why), so keep leaves short-lived and replace a
compromised pair at once.

`scripts/polaris-credential-copy-test-pki.py` writes a TEST chain for development and
the lab, never a deployment's. `polaris_web/test_credential_copy_keys.py` tests every
refusal, and switches each one off in turn to show that a test notices.

## Rotation

The running application decides whether a credential's issuer key was authorized from the
authority key register: a key is registered, then retired or declared compromised, each from an
instant. `GET /api/tokens/<id>/verify` reports `issuer_authorized_at_signing` (the key was
registered, and not yet retired or compromised, when it signed) and `issuer_key_current`, and
`/api/v1/trust-list/<agency>` publishes every key with its status, signed. Every stored
signature carries its public key, so a credential signed under a retired key keeps verifying.

1. Perform a ceremony for the NEW key (new file, new token label, or a new KMS key). Keep the
   old one. On the Docker stack with the key in a file,
   [the section below](#replacing-a-key-that-lies-in-a-file) has the commands for every step.
2. Register the new key: `polaris key-register <agency> <new public key hex>`, or on the Docker
   stack `scripts/polaris-key-event.sh register <agency> <new public key hex>`. It becomes the
   agency's current key, and issuance for that agency refuses any other key's signature, so do
   this and step 3 together.
3. Switch the driver configuration to the new key and restart the application (on the Docker
   stack with the key in a file: `scripts/polaris-rotate-secret.sh polaris_signing_key`).
4. Retire the old key: `polaris key-retire <agency> <old public key hex>` (or
   `polaris-key-event.sh retire ...`). What it signed before the retirement stays authorized at
   signing; it signs nothing new, so destroy the old private key (shred the file; delete the
   token object; schedule KMS deletion with the waiting period). Publish both public keys to
   verifiers that check offline (`polaris-verify --issuer-anchor`), or point them at the trust list.
5. Once every credential under the old key has expired or been re-issued, stop publishing it. A
   verifier that decides with the trust list does not refuse a key for being retired: retired
   says that the key signs nothing new, not that anyone else held it. If someone else may have
   had a copy, record the compromise below for that key too, although it is retired already.

Compromise: rotate at once, then `polaris key-compromise <agency> <old public key hex>
--effective-at <the earliest instant someone else may have used it>`. Credentials it signed from
that instant on read `issuer_authorized_at_signing: false`, and the trust list says compromised.

[`lab/strategy/006/rotate.sh`](../../lab/strategy/006/rotate.sh) runs all of this on the stack
[`try.sh`](../../lab/strategy/006/try.sh) starts, and CI runs it after try.sh
(`one-command.yml`): a credential under the old key and one under the new both verify, in the
application and with `polaris-verify` from PyPI against both published keys; with only one key
published, the other credential is refused; the signed trust list says retired and active; and
after the old key is declared compromised from before the first credential, that credential is
no longer authorized at signing while the second is untouched.

### Replacing a key that lies in a file

These are the commands for the Docker stack in `/opt/polaris` ([LINUX-SERVER.md](LINUX-SERVER.md)),
with the signing key in the file `polaris_signing_key`. Run them in one shell, one block at a time,
and stop at the first one that reports an error.

One key signs for every authority of an install, except an authority that has a key file of its own in
`POLARIS_AGENCY_KEYS_DIR` ([Per-agency signing keys](#per-agency-signing-keys-federation)). These
commands do not touch such a file: replace that key by the five steps at the top of
[Rotation](#rotation), where step 3 is to write the new key over it. Below, `1` is the authority's
number: repeat steps 2 and 4 for each authority that issues under the install's key.

**Step 1. Make the new key beside the old one.**

```bash
cd /opt/polaris
sudo scripts/polaris-rotate-secret.sh polaris_signing_key --prepare
KEYS=$(sudo bash -c '. scripts/polaris-env.sh && polaris_secrets_dir')
OLD=$(sudo cat "$KEYS/.next/old-public-key.hex")
NEW=$(sudo cat "$KEYS/.next/new-public-key.hex")
```

The stack goes on signing with the old key. `OLD` and `NEW` now hold the two public keys. The new
private key is `$KEYS/.next/polaris_signing_key`: back it up sealed, as [above](#file). In a new shell,
set the variables again with the same lines, but without the one that ends in `--prepare`: after step 3
that one begins another replacement.

**Step 2. Register the new key.**

```bash
sudo scripts/polaris-key-event.sh register 1 "$NEW"
```

It is now the authority's current key, and nothing can be issued for the authority until step 3 is
done, so do the two together.

**Step 3. Switch the app to the new key.**

```bash
sudo scripts/polaris-rotate-secret.sh polaris_signing_key
```

It refuses while an authority still has the old key as its current one. Then it puts the new key in
place, recreates the app and asks the running app which key it signs with. If it ends with an error, fix
the cause and run it again: it goes on from where it stopped. Do not go on to step 4 before it ends
without one.

**Step 4. Retire the old key.**

```bash
sudo scripts/polaris-key-event.sh retire 1 "$OLD"
```

This cannot be taken back: the script never registers an ended key again.

**Step 5. Destroy the old private key.** Nothing uses it any more; its public half is enough to
check what it signed.

```bash
sudo bash -c "shred -u '$KEYS'/.archive/polaris_signing_key.*"
```

That is the copy step 3 kept. The sealed backup of the old key, made when that key was
([above](#file)), is another: destroy it in both of its locations.

#### A planned change

The old key stays honored for what it signed. Give both public keys to everyone who checks offline;
this writes them as the file `polaris-verify --issuer-anchor` reads:

```bash
printf '{"public_keys_hex": ["%s", "%s"]}\n' "$NEW" "$OLD" > ~/issuer-keys.json
```

A credential the old key signed is then accepted as before by a relying party that asks online
(`POST /api/v1/verify`) and by an offline checker that holds both keys. Status assertions and
revocation feeds are signed with the authority's current key, and an offline check takes them only
from the key that signed the credential. An offline check of a credential the old key signed therefore
says that it is genuine; whether it is still in force is asked online.

This lists the credentials that still rest on the old key:

```bash
sudo docker exec polaris-postgres psql -U postgres -d polaris -c "SELECT t.token_id, t.issuing_agency_id, t.expiration_date FROM IdentityToken t JOIN TokenSignature s ON s.token_id = t.token_id WHERE t.status IN ('ACTIVE', 'RESERVE') AND lower(s.signing_public_key_hex) = '$OLD' ORDER BY t.token_id"
```

Do not revoke a credential because the key changed. Keep publishing both keys until the last date in
the list has passed. Then publish the new key alone, and ask everyone who holds the old one to remove it.

#### The old key may be known to somebody else

First close the way it may have become known: a new key made on a host that somebody else can read is
known to them too. Do steps 1 to 5 at once, then declare the old key compromised from the earliest
time somebody else may have had it, in UTC, and write the file of public keys with the new key alone:

```bash
SINCE='YYYY-MM-DDTHH:MM:SS'
sudo scripts/polaris-key-event.sh compromise 1 "$OLD" --effective-at "$SINCE"
printf '{"public_keys_hex": ["%s"]}\n' "$NEW" > ~/issuer-keys.json
```

- **Online,** every credential the old key signed at that time or later is refused, the ones you
  issued included. A credential it signed earlier is still accepted.
- **The signed trust list** (`/api/v1/trust-list/1`) says `compromised`, and a checker that uses it
  refuses every credential the old key signed, whatever its date.
- **Everyone who checks offline against a copy of the old key has to remove it.** Until they do,
  their checker accepts whatever that key signs. Send them the new file, and ask each one to confirm
  that the old key is gone.
- **A checker that has removed the old key refuses every credential it signed,** the ones signed before
  that time too. The list above names them, and each holder needs a new one. Revoke the old credential
  (reason `COMPROMISED`), then issue the next one to the same person through the
  [recovery ceremony](../design/recovery-ceremony.md).
  The ceremony takes at least 48 hours and needs a witness from another authority, and the person has no
  credential in force until it ends. Revoke person by person, when the ceremony can start, and not the
  whole list at once.
  [Per-agency quotas and velocity alerts](OPERATIONS.md#per-agency-quotas-and-velocity-alerts) holds the
  bound on revocations.

#### Authorities that vouch for this one

An authority that has signed a trust statement about this one holds the old key in its own register.
Send it the new public key and let it compare the fingerprint
(`sudo docker exec polaris-app python custody.py describe` prints yours). It then registers the new
key for its record of this authority, retires the old one or declares it compromised, revokes its
statement and signs a new one (`/api/federation/revoke`, `/api/federation/attest`).

#### Sealed secrets

With `POLARIS_SECRETS_BACKEND=age` or `awskms` the commands are the same. `$KEYS` is then the
directory in memory that the store is unsealed into: the new key is made there, never on the disk,
and step 3 seals it into the store. A reboot empties that directory, so do steps 1 to 3 without one
in between. Do not use `polaris-generate-secrets.sh` for this: it writes to `polaris_web/secrets` in
plaintext, and there it makes every secret anew.

After step 3, check that the store holds what the stack runs on, then delete the sealed copy of the
old private key:

```bash
sudo scripts/polaris-secrets.sh verify
sudo bash -c "rm -f polaris_web/secrets.sealed/polaris_signing_key.*.prev"
```

#### A key in a PKCS#11 token or a KMS

There is no file to replace, and `--prepare` refuses. Make the new key where it will live
([pkcs11](#pkcs11), step 2, with a new label, or [awskms](#awskms), step 1), then follow the five
steps at the top of [Rotation](#rotation).

`scripts/test_key_replacement.py` runs the commands of this section, in this order, against the real
scripts with stand-ins for Docker and the database, and holds the order to `rotate.sh`'s.

## How this is tested

`polaris_web/test_custody.py`: the file driver signs and both witnesses verify;
the AWS KMS driver runs its real botocore wire path against a stand-in that
implements KMS's `DescribeKey` / `GetPublicKey` / `Sign` and signs with OpenSSL's
ML-DSA-65 (wrong key spec and a disabled key are refused at load); the PKCS#11
driver runs against a real PKCS#11 v3.2 token in CI (Kryoptic, Fedora 43, job
`custody-pkcs11`): key generated in-token, `CKM_ML_DSA` signatures verified by
liboqs and OpenSSL, duplicate labels refused. Rotation is tested for the file
driver and drilled in-token (PE.4): a second key is generated INSIDE the token
under a new label; after the switch the new key signs, and a token signed under
the old key still verifies under the public key stored with its signature, as
the relying-party door and `GET /api/tokens/<id>/verify` check it, while the
custody key alone no longer verifies it
(`test_in_token_rotation_old_token_still_verifies_new_key_signs`, run against the
real Kryoptic token by the `custody-pkcs11` job; pinned by
`check_key_rotation_drilled`). An opt-in live test runs against a real
KMS key when `POLARIS_CUSTODY_AWSKMS_LIVE_KEY_ID` is set. Stated limit: no
hardware HSM is exercised in CI; the PKCS#11 conformance surface (v3.2 ML-DSA
mechanisms) is exercised against a software token.
