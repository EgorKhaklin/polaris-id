// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The MSO and IssuerAuth construction below follows Multipaz 0.103.0's
// DocumentType.createMdocCredentialWithSampleData, and the DeviceSignature check follows its
// MdocDocument.verify: Copyright 2023 The Android Open Source Project, Apache-2.0.
//
// The two holder signatures a presentation carries, made by Multipaz 0.103.0 on its JVM target,
// under ES256 and under ML-DSA-65:
//   - the key binding JWT of an SD-JWT VC (SdJwt.present), the holder key named by cnf.jwk;
//   - the DeviceSignature of an mdoc DeviceResponse (buildDeviceResponse { addDocument(...) }),
//     the holder key named by the MSO's deviceKeyInfo.deviceKey.
// Each holder key is made in Multipaz's SoftwareSecureArea; each issuer key is an ephemeral ES256
// key. A mismatch row per algorithm binds the credential to a second key of the same algorithm
// while the holder key signs. One more ML-DSA-65 row, "passphrase", has a holder key that needs a
// passphrase: Multipaz writes its KB-JWT and DeviceSignature unlocking it, and the probe records
// seven attempts to sign with keys of the secure area (no unlock data, a wrong passphrase, the
// right one, user authentication without the passphrase, and a twin key that needs only user
// authentication, with no unlock data, with userAuthenticated false and with it true). It writes one JSON document to stdout; verify_probe.py reads it.
//
//   polaris-multipaz-probe > probe.json
//
// Exits 3 if ML_DSA_65 is not in Crypto.supportedMlDsaAlgorithms: the probe has nothing to show
// then, and says so rather than skip the row.
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.JsonWebSignature
import org.multipaz.crypto.MlDsaSignature
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.devicesigned.DeviceAuth
import org.multipaz.mdoc.devicesigned.buildDeviceNamespaces
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.sdjwt.SdJwt
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.securearea.KeyUnlockDataProvider
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareKeyUnlockData
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.prompt.Reason
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.toBase64Url
import kotlin.system.exitProcess
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlin.time.Instant

private const val DOC_TYPE = "org.iso.18013.5.1.mDL"
private const val NAMESPACE = "org.iso.18013.5.1"
private const val NONCE = "polaris-probe-nonce-0001"
private const val AUDIENCE = "https://verifier.probe.invalid"

// A test value, not a secret: the passphrase of the passphrase row's holder key.
private const val TEST_PASSPHRASE = "probe-test-passphrase-not-a-secret"
private const val WRONG_PASSPHRASE = "probe-test-wrong-passphrase-not-a-secret"
private val UNLOCK_MESSAGE = "polaris-probe-unlock-attempt-message".encodeToByteArray()

fun main() = runBlocking {
    if (Algorithm.ML_DSA_65 !in Crypto.supportedMlDsaAlgorithms) {
        System.err.println(
            "PROBE REFUSED: ML_DSA_65 is not in Crypto.supportedMlDsaAlgorithms " +
                "(${Crypto.supportedMlDsaAlgorithms}) on this JVM; no row is written"
        )
        exitProcess(3)
    }
    val secureArea = SoftwareSecureArea.create(EphemeralStorage())
    val now = Instant.fromEpochSeconds(Clock.System.now().epochSeconds)
    // A fixed SessionTranscript: [null, null, h'0102...10'].
    val sessionTranscript = buildCborArray {
        add(Simple.NULL)
        add(Simple.NULL)
        add(ByteArray(16) { (it + 1).toByte() })
    }
    val rows = buildJsonArray {
        // ES256 is the secure area's ESP256 key (CreateKeySettings takes fully specified algorithms only).
        for ((label, alg) in listOf("ES256" to Algorithm.ESP256, "ML-DSA-65" to Algorithm.ML_DSA_65)) {
            // The passphrase row is ML-DSA-65 only: the ES256 row has none.
            for (kind in listOf("genuine", "mismatch") + (if (alg == Algorithm.ML_DSA_65) listOf("passphrase") else emptyList())) {
                add(row(label, alg, kind, secureArea, sessionTranscript, now))
                System.err.println("row        $label $kind written")
            }
        }
    }
    println(buildJsonObject {
        put("multipaz", "0.103.0")
        put("rows", rows)
    })
}

/**
 * Unlock data for the secure area's sign call, given through the coroutine context as SoftwareSecureArea
 * reads it (SoftwareSecureArea.interactionHelper): the call is first tried with none, then the provider is asked.
 */
private fun unlockWith(passphrase: String?, userAuthenticated: Boolean): KeyUnlockDataProvider =
    object : KeyUnlockDataProvider {
        override suspend fun getKeyUnlockData(
            secureArea: SecureArea,
            alias: String,
            algorithm: Algorithm,
            unlockReason: Reason,
        ): KeyUnlockData = SoftwareKeyUnlockData(
            secureArea = secureArea as SoftwareSecureArea,
            alias = alias,
            passphrase = passphrase,
            userAuthenticated = userAuthenticated,
        )
    }

/** One attempt to sign UNLOCK_MESSAGE through the secure area's sign call: the signature, or the exception. */
private suspend fun attempt(
    name: String,
    secureArea: SecureArea,
    alias: String,
    publicKey: PublicKey,
    unlock: KeyUnlockDataProvider?,
): JsonObject {
    val base = buildJsonObject {
        put("name", name)
        put("alias", alias)
        put("message", UNLOCK_MESSAGE.toBase64Url())
        put("public_jwk", publicKey.toJwk())
    }
    return try {
        val signature = if (unlock != null) {
            withContext(unlock) { secureArea.sign(alias, UNLOCK_MESSAGE) }
        } else {
            secureArea.sign(alias, UNLOCK_MESSAGE)
        }
        JsonObject(base + mapOf(
            "signed" to JsonPrimitive(true),
            "signature" to JsonPrimitive((signature as MlDsaSignature).signature.toBase64Url()),
            "exception_class" to JsonNull,
            "exception_message" to JsonNull,
        ))
    } catch (e: Exception) {
        JsonObject(base + mapOf(
            "signed" to JsonPrimitive(false),
            "signature" to JsonNull,
            "exception_class" to JsonPrimitive(e::class.simpleName),
            "exception_message" to (e.message?.let { JsonPrimitive(it) } ?: JsonNull),
        ))
    }
}

/** The seven attempts of the passphrase row, on its passphrase key and a twin that needs only user authentication. */
private suspend fun unlockAttempts(secureArea: SecureArea, alias: String, publicKey: PublicKey): JsonObject {
    val twinInfo = secureArea.createKey(
        null, CreateKeySettings(algorithm = Algorithm.ML_DSA_65, userAuthenticationRequired = true)
    )
    return buildJsonObject {
        put("holder_alias", alias)
        put("message", UNLOCK_MESSAGE.toBase64Url())
        put("attempts", buildJsonArray {
            add(attempt("no_unlock_data", secureArea, alias, publicKey, null))
            add(attempt("wrong_passphrase", secureArea, alias, publicKey, unlockWith(WRONG_PASSPHRASE, false)))
            add(attempt("right_passphrase", secureArea, alias, publicKey, unlockWith(TEST_PASSPHRASE, false)))
            add(attempt("user_authenticated_no_passphrase", secureArea, alias, publicKey, unlockWith(null, true)))
            // The twin: no passphrase, user authentication required. Locked without unlock data, and with
            // unlock data whose userAuthenticated is false (the flag is the only difference from the
            // next attempt); the same unlock data with userAuthenticated true signs.
            add(attempt("twin_no_unlock_data", secureArea, twinInfo.alias, twinInfo.publicKey, null))
            add(attempt("twin_user_auth_false", secureArea, twinInfo.alias, twinInfo.publicKey, unlockWith(null, false)))
            add(attempt("twin_user_auth_only", secureArea, twinInfo.alias, twinInfo.publicKey, unlockWith(null, true)))
        })
    }
}

/** Multipaz's own verdict on a check: ok, or the exception it raised. */
private suspend fun verdict(check: suspend () -> Unit): JsonObject =
    try {
        check()
        buildJsonObject { put("ok", true) }
    } catch (e: Exception) {
        buildJsonObject {
            put("ok", false)
            put("error", "${e::class.simpleName}: ${e.message}" +
                (e.cause?.let { " (cause ${it::class.simpleName}: ${it.message})" } ?: ""))
        }
    }

private suspend fun row(
    label: String,
    alg: Algorithm,
    kind: String,
    secureArea: SecureArea,
    sessionTranscript: DataItem,
    now: Instant,
): JsonObject {
    // 1. The holder key, in the software secure area; for a mismatch row, a second key of the
    //    same algorithm that the credentials bind instead.
    //    The passphrase row's key is created with a passphrase required; Multipaz signs with it under
    //    the right passphrase (unlocked), as the sign calls below are made inside that unlock data.
    val holderInfo = if (kind == "passphrase") {
        secureArea.createKey(
            null,
            SoftwareCreateKeySettings.Builder()
                .setAlgorithm(alg)
                .setPassphraseRequired(true, TEST_PASSPHRASE, null)
                .build(),
        )
    } else {
        secureArea.createKey(null, CreateKeySettings(algorithm = alg))
    }
    val holder = AsymmetricKey.AnonymousSecureAreaBased(holderInfo.alias, secureArea, holderInfo)
    val unlock: KeyUnlockDataProvider? = if (kind == "passphrase") unlockWith(TEST_PASSPHRASE, false) else null
    suspend fun <T> unlocked(block: suspend () -> T): T = if (unlock != null) withContext(unlock) { block() } else block()
    val bound: PublicKey = if (kind != "mismatch") {
        holder.publicKey
    } else {
        secureArea.createKey(null, CreateKeySettings(algorithm = alg)).publicKey
    }

    // 2. The SD-JWT VC, issued under an ephemeral ES256 key, and its key binding JWT.
    val sdIssuer = AsymmetricKey.anonymous(Crypto.createEcPrivateKey(EcCurve.P256), Algorithm.ESP256)
    val claims = buildJsonObject { put("given_name", "Erika") }
    val nonSdClaims = buildJsonObject {
        put("iss", "https://issuer.probe.invalid")
        put("vct", "urn:polaris:probe:1")
    }
    val heldSdJwt = SdJwt.create(issuerKey = sdIssuer, kbKey = holder.publicKey, claims = claims, nonSdClaims = nonSdClaims)
    val presented = unlocked {
        heldSdJwt.present(signingKey = holder, nonce = NONCE, audience = AUDIENCE, creationTime = now)
    }.compactSerialization
    val sdJwtKb = if (kind != "mismatch") {
        presented
    } else {
        // present() refuses a signing key other than the one cnf names (SdJwt.kt l.1003), so the
        // holder's KB-JWT, made by present() over an SD-JWT bound to the holder key, is appended
        // to an SD-JWT the same issuer bound to the second key.
        val boundSdJwt = SdJwt.create(issuerKey = sdIssuer, kbKey = bound, claims = claims, nonSdClaims = nonSdClaims)
        boundSdJwt.compactSerialization + presented.substringAfterLast("~")
    }
    // Multipaz's verdict on the KB-JWT's signature, under the key the credential's cnf names.
    val cnfKey = SdJwt.fromCompactSerialization(sdJwtKb.substringBeforeLast("~") + "~").kbKey
    val kbVerdict = verdict { JsonWebSignature.verify(sdJwtKb.substringAfterLast("~"), cnfKey!!) }

    // 3. The mdoc: an ephemeral ES256 IACA and document signer, an MSO whose deviceKey is the
    //    bound key, and a DeviceResponse whose DeviceSignature the holder key makes.
    val validFrom = now - 1.days
    val validUntil = now + 30.days
    val iaca = AsymmetricKey.ephemeral(Algorithm.ESP256) as AsymmetricKey.AnonymousExplicit
    val iacaCert = MdocUtil.generateIacaCertificate(
        iacaKey = iaca,
        subject = X500Name.fromName("CN=Polaris probe IACA,C=US"),
        serial = ASN1Integer.fromRandom(128),
        validFrom = validFrom,
        validUntil = validUntil,
        issuerAltNameUrl = "https://issuer.probe.invalid",
        crlUrl = "https://issuer.probe.invalid/crl",
    )
    val ds = AsymmetricKey.ephemeral(Algorithm.ESP256) as AsymmetricKey.AnonymousExplicit
    val dsCert = MdocUtil.generateDsCertificate(
        iacaKey = AsymmetricKey.X509CertifiedExplicit(
            certChain = X509CertChain(listOf(iacaCert)),
            privateKey = iaca.privateKey,
            algorithm = Algorithm.ESP256,
        ),
        dsKey = ds.publicKey,
        subject = X500Name.fromName("CN=Polaris probe DS,C=US"),
        serial = ASN1Integer.fromRandom(128),
        validFrom = validFrom,
        validUntil = validUntil,
    )
    val dsCertified = AsymmetricKey.X509CertifiedExplicit(
        certChain = X509CertChain(listOf(dsCert, iacaCert)),
        privateKey = ds.privateKey,
        algorithm = Algorithm.ESP256,
    )
    val issuerNamespaces = buildIssuerNamespaces {
        addNamespace(NAMESPACE) { addDataElement("given_name", "Erika".toDataItem()) }
    }
    val mso = MobileSecurityObject(
        version = "1.0",
        docType = DOC_TYPE,
        signedAt = validFrom,
        validFrom = validFrom,
        validUntil = validUntil,
        expectedUpdate = null,
        digestAlgorithm = Algorithm.SHA256,
        valueDigests = issuerNamespaces.getValueDigests(Algorithm.SHA256),
        deviceKey = bound,
    )
    val issuerAuth = Cose.coseSign1Sign(
        signingKey = dsCertified,
        message = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem())))),
        includeMessageInPayload = true,
        protectedHeaders = mapOf(Cose.COSE_LABEL_ALG.toCoseLabel to Algorithm.ES256.coseAlgorithmIdentifier!!.toDataItem()),
        unprotectedHeaders = mapOf(Cose.COSE_LABEL_X5CHAIN.toCoseLabel to dsCertified.certChain.toCoseX5Chain()),
    )
    // No deviceSignatureAlgorithm: Multipaz chooses the DeviceSignature's alg from the key.
    val response = unlocked {
        buildDeviceResponse(sessionTranscript = sessionTranscript, status = DeviceResponse.STATUS_OK) {
            addDocument(
                docType = DOC_TYPE,
                issuerAuth = issuerAuth,
                issuerNamespaces = issuerNamespaces,
                deviceNamespaces = buildDeviceNamespaces {},
                deviceKey = holder,
            )
        }
    }
    val encodedResponse = Cbor.encode(response.toDataItem())

    // Multipaz's verdict on the DeviceSignature, read back from the encoded response, under the
    // MSO's deviceKey, as MdocDocument.verify checks it. (DeviceResponse.documents throws until
    // DeviceResponse.verify has run, so the one document is parsed on its own.)
    val doc = MdocDocument.fromDataItem(Cbor.decode(encodedResponse)["documents"].asArray.single())
    val deviceVerdict = verdict {
        val signature = (doc.deviceAuth as DeviceAuth.Signature).signature
        val deviceAuthentication = buildCborArray {
            add("DeviceAuthentication")
            add(sessionTranscript)
            add(doc.docType)
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(doc.deviceNamespaces.toDataItem()))))
        }
        Cose.coseSign1Check(
            publicKey = doc.mso.deviceKey!!,
            detachedData = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(deviceAuthentication)))),
            signature = signature,
            signatureAlgorithm = Algorithm.fromCoseAlgorithmIdentifier(
                signature.protectedHeaders[Cose.COSE_LABEL_ALG.toCoseLabel]!!.asNumber.toInt()
            ),
        )
    }

    return buildJsonObject {
        put("alg", label)
        put("kind", kind)
        put("holder_public_jwk", holder.publicKey.toJwk())
        put("sd_jwt_issuer_jwk", sdIssuer.publicKey.toJwk())
        put("sd_jwt_kb", sdJwtKb)
        put("multipaz_kb_jwt_verdict", kbVerdict)
        put("mdoc_issuer_jwk", ds.publicKey.toJwk())
        put("device_response", encodedResponse.toBase64Url())
        put("session_transcript", Cbor.encode(sessionTranscript).toBase64Url())
        put("doc_type", DOC_TYPE)
        put("multipaz_device_signature_verdict", deviceVerdict)
        if (kind == "passphrase") {
            put("unlock_attempts", unlockAttempts(secureArea, holderInfo.alias, holder.publicKey))
        }
    }
}
