// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.JsonObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.cert.X509v3CertificateBuilder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.multipaz.util.toBase64Url
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.temporal.ChronoUnit.DAYS
import java.time.temporal.ChronoUnit.SECONDS
import java.util.Base64
import java.util.Date

/** The wall clock, read once. Every certificate and time in the fixtures is set around it. */
val T0: Instant = Instant.now().truncatedTo(SECONDS)

fun ecKeys(curve: String = "secp256r1"): KeyPair =
    KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

/** A name and a key pair, made for this run and never written. */
class Party(name: String, val keys: KeyPair = ecKeys()) {
    val name = X500Name(name)
}

/** A certificate for [subject] signed by [signer], with key identifiers and what [extensions] adds. */
fun certificate(
    subject: Party,
    signer: Party,
    serial: Long,
    start: Instant = T0.minus(1, DAYS),
    end: Instant = T0.plus(30, DAYS),
    signingKey: PrivateKey = signer.keys.private,
    extensions: X509v3CertificateBuilder.() -> Unit,
): X509Certificate {
    val builder = JcaX509v3CertificateBuilder(
        signer.name, BigInteger.valueOf(serial), Date.from(start), Date.from(end), subject.name, subject.keys.public,
    )
    val ids = JcaX509ExtensionUtils()
    builder.addExtension(Extension.subjectKeyIdentifier, false, ids.createSubjectKeyIdentifier(subject.keys.public))
    builder.addExtension(
        Extension.authorityKeyIdentifier, false,
        AuthorityKeyIdentifier(ids.createSubjectKeyIdentifier(signer.keys.public).keyIdentifier),
    )
    builder.extensions()
    return JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(signingKey)))
}

fun X509v3CertificateBuilder.authority(pathLength: Int? = null, usage: Int = KeyUsage.keyCertSign or KeyUsage.cRLSign) {
    addExtension(Extension.basicConstraints, true, pathLength?.let(::BasicConstraints) ?: BasicConstraints(true))
    addExtension(Extension.keyUsage, true, KeyUsage(usage))
}

fun X509v3CertificateBuilder.signs(dnsName: String? = null) {
    addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
    if (dnsName != null) {
        addExtension(Extension.subjectAlternativeName, false, GeneralNames(GeneralName(GeneralName.dNSName, dnsName)))
    }
}

/** What ISO/IEC 18013-5 Annex B adds to an issuing authority's and a document signer's certificate. */
private fun X509v3CertificateBuilder.issuerContact() = addExtension(
    Extension.issuerAlternativeName, false,
    GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, "https://issuer.test.example")),
)

/** The authority key identifier of what [party] signs, as DCQL writes it. */
fun keyId(party: Party): String = JcaX509ExtensionUtils().createSubjectKeyIdentifier(party.keys.public).keyIdentifier.toBase64Url()

const val VERIFIER_HOST = "verifier.test.example"

/** The certificates of one run. */
object Pki {
    val verifierCa = Party("CN=Test Request CA")
    val verifier = Party("CN=Test Verifier Service, O=Test Verifier Organization")
    val verifierIntermediate = Party("CN=Test Request Intermediate")
    val encryption = ecKeys()

    val anchor = certificate(verifierCa, verifierCa, 1) { authority() }
    val leaf = leafFor(verifier)
    val intermediate = certificate(verifierIntermediate, verifierCa, 3) { authority() }
    val leafByIntermediate = certificate(verifier, verifierIntermediate, 4) { signs(VERIFIER_HOST) }

    fun leafFor(party: Party, signer: Party = verifierCa, end: Instant = T0.plus(30, DAYS)) =
        certificate(party, signer, 2, end = end) { signs(VERIFIER_HOST) }

    val sdJwtCa = Party("CN=Test PID CA")
    val sdJwtSigner = Party("CN=Test PID Signer")
    val sdJwtCertificate = certificate(sdJwtSigner, sdJwtCa, 6) { signs() }

    val iaca = Party("C=DE, CN=Test IACA")
    val documentSigner = Party("C=DE, CN=Test Document Signer")
    val documentSignerCertificate = certificate(documentSigner, iaca, 8) {
        signs()
        val mdlDocumentSigner = KeyPurposeId.getInstance(ASN1ObjectIdentifier("1.0.18013.5.1.2"))
        addExtension(Extension.extendedKeyUsage, true, ExtendedKeyUsage(mdlDocumentSigner))
        issuerContact()
    }

    /** What stands above both issuing authorities, and a certificate it signed for one of them. */
    val issuerRoot = Party("CN=Test Issuer Root")
    fun underRoot(authority: Party) = certificate(authority, issuerRoot, 10) { authority() }
}

// ---------------------------------------------------------------------- keys and signatures

fun x509Hash(certificate: X509Certificate) = sha256(certificate.encoded).toBase64Url()

fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

fun derBase64(certificate: X509Certificate): String = Base64.getEncoder().encodeToString(certificate.encoded)

private val bouncyCastle = BouncyCastleProvider()

/** ES256 as JOSE and COSE write it: r and s, 32 bytes each. Android has no such signature of its own. */
fun es256(key: PrivateKey, input: ByteArray): ByteArray =
    Signature.getInstance("SHA256withPLAIN-ECDSA", bouncyCastle).run { initSign(key); update(input); sign() }

fun mlDsa65Keys(): KeyPair = KeyPairGenerator.getInstance("ML-DSA-65", bouncyCastle).generateKeyPair()

fun mlDsa65(key: PrivateKey, input: ByteArray): ByteArray =
    Signature.getInstance("ML-DSA-65", bouncyCastle).run { initSign(key); update(input); sign() }

/** The members of an EC public key's JWK. */
fun ecJwk(keys: KeyPair, curve: String = "P-256", size: Int = 32): JsonObject {
    val point = (keys.public as ECPublicKey).w
    fun coordinate(value: BigInteger): String {
        val bytes = value.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return (ByteArray(size - bytes.size) + bytes).toBase64Url()
    }
    return obj("kty" to "EC", "crv" to curve, "x" to coordinate(point.affineX), "y" to coordinate(point.affineY))
}
