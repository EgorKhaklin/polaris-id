# Multipaz 0.103.0: holder signatures under ES256 and ML-DSA-65 (probe)

A separate Gradle project beside [`../wallet`](../wallet), on `org.multipaz:multipaz:0.103.0`.
[`src/main/kotlin/Probe.kt`](src/main/kotlin/Probe.kt) has Multipaz write the two holder
signatures a presentation carries, each under ES256 and under ML-DSA-65:

- the key binding JWT of an SD-JWT VC (`SdJwt.present`), the credential binding the holder key in
  `cnf.jwk`;
- the DeviceSignature of an mdoc DeviceResponse (`buildDeviceResponse { addDocument(...) }`, no
  `deviceSignatureAlgorithm` passed), the MSO binding the holder key in
  `deviceKeyInfo.deviceKey`.

Each holder key is made in Multipaz's `SoftwareSecureArea`; each issuer is an ephemeral ES256
key. A mismatch row per algorithm binds the credential to a second key of the same algorithm while
the holder key signs. Beside each signature the probe records Multipaz's own verdict on it, under
the key the credential binds. If `ML_DSA_65` is not in `Crypto.supportedMlDsaAlgorithms`, the probe
writes nothing and exits 3.

One more ML-DSA-65 row, `passphrase`, has a holder key made in the secure area with a passphrase
required (a test value, `probe-test-passphrase-not-a-secret`). Multipaz writes that row's KB-JWT and
DeviceSignature unlocking the key with the passphrase, as it does the genuine rows'. The probe also
records seven attempts to sign one message through the secure area's sign call, with the unlock data
given as a `KeyUnlockDataProvider` in the coroutine context: none, a wrong passphrase, the right
passphrase, and user authentication without the passphrase, on the passphrase key; then, on the
twin (a second key that needs only user authentication), none, unlock data with
`userAuthenticated = false`, and the same unlock data with `userAuthenticated = true`. The probe
records that the secure area refused all but the third and the last with `KeyLockedException` and the
messages `Key is locked and PromptModel is not available to unlock interactively` (no unlock data, on
the passphrase key), `Error decrypting private key - wrong passphrase?`, `No passphrase provided`,
`User authentication is not supported on JVM for SoftwareSecureArea` (no unlock data, on the twin) and
`User authentication required`, and signed the third and the last. The ES256 row has no passphrase row.

[`verify_probe.py`](verify_probe.py) shares no code with Multipaz. It takes each holder key out of
the credential after the issuer's signature verifies, picks the algorithm from that key, requires
the header's algorithm (JOSE `alg`, COSE protected `alg`: -7 for ES256, -49 for ML-DSA-65) to equal
it, and verifies the signature: ES256 with `cryptography`, ML-DSA-65 (pure, empty context) with
liboqs and with `cryptography` (OpenSSL), which must agree. It parses CBOR with the tree's
`polaris_oid4vp.cbor`. The negative cases, each to be refused at the holder signature by every
witness: a signature byte flipped (both formats), a KB-JWT payload byte flipped, a
SessionTranscript byte flipped, and the two mismatch rows; and, to be refused at the issuer's
signature, that signature with a byte flipped (both formats). The passphrase row's two holder
signatures are accepted by both ML-DSA-65 witnesses, and one more check, `unlock_attempts`, reads
the probe's record of the seven attempts: each refused attempt must record no signature and exactly
the exception class and message above (another reason, an unknown alias included, is red). The
right-passphrase signature must be accepted by both witnesses under the key the issuer-signed
credential binds (the SD-JWT's cnf key, equal to the MSO's deviceKey), and every attempt on the
holder's key must name that key; the twin signature is accepted under the twin's own key, which
must differ from the credential's. The verifier reads the record; the lock is Multipaz's behaviour as the probe records it. The
run passes only with all 23 cases present and 36 expected verdicts, a number written by hand: one
ES256 witness on its 10 cases and two ML-DSA-65 witnesses on its 13.
[`test_verify_probe.py`](test_verify_probe.py) holds the header checks (a valid signature under
one algorithm's key, labelled as the other algorithm, is refused), the unlock check on records
made with liboqs (including a record that shows a refused attempt signing), and the totals.

## Run it

    OQS_INSTALL_PATH=/abs/path/to/liboqs PYTHON=/path/to/python lab/interop/multipaz/probe/run.sh

[`run.sh`](run.sh) compiles the probe in the JDK image `../run.sh` uses, pinned by digest, with
every dependency checked against [`gradle/verification-metadata.xml`](gradle/verification-metadata.xml),
runs it in that image with no network, and runs `verify_probe.py` on its output. It exits with the
verifier's status, or 3 if Multipaz has no ML-DSA-65 on the JVM.
