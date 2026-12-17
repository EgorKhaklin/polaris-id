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

[`verify_probe.py`](verify_probe.py) shares no code with Multipaz. It takes each holder key out of
the credential after the issuer's signature verifies, picks the algorithm from that key, requires
the header's algorithm (JOSE `alg`, COSE protected `alg`: -7 for ES256, -49 for ML-DSA-65) to equal
it, and verifies the signature: ES256 with `cryptography`, ML-DSA-65 (pure, empty context) with
liboqs and with `cryptography` (OpenSSL), which must agree. It parses CBOR with the tree's
`polaris_oid4vp.cbor`. The negative cases, each to be refused at the holder signature by every
witness: a signature byte flipped (both formats), a KB-JWT payload byte flipped, a
SessionTranscript byte flipped, and the two mismatch rows; and, to be refused at the issuer's
signature, that signature with a byte flipped (both formats). The run passes only with all 20
cases present and 30 expected verdicts, a number written by hand: one ES256 witness and two
ML-DSA-65 witnesses on each case.
[`test_verify_probe.py`](test_verify_probe.py) holds the header checks: a valid signature under
one algorithm's key, labelled as the other algorithm, is refused.

## Run it

    OQS_INSTALL_PATH=/abs/path/to/liboqs PYTHON=/path/to/python lab/interop/multipaz/probe/run.sh

[`run.sh`](run.sh) compiles the probe in the JDK image `../run.sh` uses, pinned by digest, with
every dependency checked against [`gradle/verification-metadata.xml`](gradle/verification-metadata.xml),
runs it in that image with no network, and runs `verify_probe.py` on its output. It exits with the
verifier's status, or 3 if Multipaz has no ML-DSA-65 on the JVM.
